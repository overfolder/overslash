#!/usr/bin/env python3
"""Tests for idtoken-verify.py: `python3 -I infra/gateway-vm/test_idtoken_verify.py`.

Tokens are signed with a throwaway RSA key made by `openssl` (on every CI
runner and dev machine), so the verifier's own stdlib RSA code is checked
against an independent signer.
"""

import base64
import importlib.util
import json
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("idtoken_verify", HERE / "idtoken-verify.py")
iv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(iv)

AUD = "https://whatsapp.mcp.dev.overslash.com"
EMAIL = "api@example.iam.gserviceaccount.com"


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class Key:
    def __init__(self, tmp, name):
        self.pem = Path(tmp) / f"{name}.pem"
        subprocess.run(["openssl", "genrsa", "-out", str(self.pem), "2048"], check=True, capture_output=True)
        text = subprocess.run(
            ["openssl", "rsa", "-in", str(self.pem), "-noout", "-modulus"],
            check=True, capture_output=True, text=True,
        ).stdout
        self.n = int(text.strip().split("=", 1)[1], 16)
        self.e = 65537
        self.kid = name

    def sign(self, data):
        return subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(self.pem)],
            input=data, check=True, capture_output=True,
        ).stdout

    def jwk(self):
        return {
            "kty": "RSA", "alg": "RS256", "use": "sig", "kid": self.kid,
            "n": b64(self.n.to_bytes((self.n.bit_length() + 7) // 8, "big")),
            "e": b64(self.e.to_bytes(3, "big")),
        }


def token(key, header=None, **overrides):
    now = int(time.time())
    claims = {
        "iss": "https://accounts.google.com", "aud": AUD, "email": EMAIL,
        "email_verified": True, "iat": now, "exp": now + 3600, "sub": "1",
    }
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    head = header or {"alg": "RS256", "kid": key.kid, "typ": "JWT"}
    signing_input = f"{b64(json.dumps(head).encode())}.{b64(json.dumps(claims).encode())}"
    return f"{signing_input}.{b64(key.sign(signing_input.encode()))}"


class VerifyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.key = Key(cls.tmp.name, "k1")
        cls.other = Key(cls.tmp.name, "k2")
        cls.fetches = 0

        def fetch():
            cls.fetches += 1
            return {"keys": [cls.key.jwk()]}

        cls.jwks = iv.Jwks("unused", fetch=fetch)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def check(self, tok, aud=AUD):
        return iv.verify(tok, aud, {EMAIL}, self.jwks)

    def test_valid(self):
        self.assertIsNone(self.check(token(self.key)))

    def test_issuer_without_scheme(self):
        self.assertIsNone(self.check(token(self.key, iss="accounts.google.com")))

    def test_wrong_audience(self):
        self.assertEqual(self.check(token(self.key, aud="https://telegram.mcp.dev.overslash.com")), "wrong audience")
        self.assertEqual(self.check(token(self.key), aud="https://telegram.mcp.dev.overslash.com"), "wrong audience")

    def test_audience_list_refused(self):
        self.assertEqual(self.check(token(self.key, aud=[AUD])), "wrong audience")

    def test_expired(self):
        self.assertEqual(self.check(token(self.key, exp=int(time.time()) - 3600)), "expired")

    def test_future(self):
        self.assertEqual(self.check(token(self.key, iat=int(time.time()) + 3600)), "issued in the future")

    def test_wrong_issuer(self):
        self.assertEqual(self.check(token(self.key, iss="https://evil.example")), "wrong issuer")

    def test_wrong_email(self):
        self.assertEqual(self.check(token(self.key, email="someone@example.com")), "caller not allowed")

    def test_unverified_email(self):
        self.assertEqual(self.check(token(self.key, email_verified=False)), "caller not allowed")
        self.assertEqual(self.check(token(self.key, email_verified=None)), "caller not allowed")

    def test_signed_by_another_key_with_known_kid(self):
        forged = token(self.other, header={"alg": "RS256", "kid": self.key.kid})
        self.assertEqual(self.check(forged), "bad signature")

    def test_tampered_claims(self):
        good = token(self.key).split(".")
        claims = json.loads(base64.urlsafe_b64decode(good[1] + "=="))
        claims["email"] = "other@example.com"
        good[1] = b64(json.dumps(claims).encode())
        self.assertEqual(self.check(".".join(good)), "bad signature")

    def test_alg_none_and_hs256(self):
        for alg in ("none", "HS256"):
            tok = token(self.key, header={"alg": alg, "kid": self.key.kid})
            self.assertEqual(self.check(tok), "unsupported alg")

    def test_malformed(self):
        for tok in ("", "a.b", "a.b.c.d", "!!.!!.!!", "e30.e30"):
            self.assertIsNotNone(self.check(tok))

    def test_unknown_kid_refetch_is_rate_limited(self):
        before = self.fetches
        tok = token(self.other)
        self.assertEqual(self.check(tok), "unknown kid")
        self.assertEqual(self.check(tok), "unknown kid")
        self.assertLessEqual(self.fetches - before, 1)


class ServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.key = Key(cls.tmp.name, "k1")
        jwks = iv.Jwks("unused", fetch=lambda: {"keys": [cls.key.jwk()]})
        handler = iv.make_handler({EMAIL}, {AUD}, jwks)
        cls.server = iv.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}/verify"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.tmp.cleanup()

    def status(self, headers):
        req = urllib.request.Request(self.url, headers=headers)
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status
        except urllib.error.HTTPError as err:
            return err.code

    def test_ok(self):
        h = {"X-Ovs-Audience": AUD, "X-Serverless-Authorization": f"Bearer {token(self.key)}"}
        self.assertEqual(self.status(h), 200)

    def test_no_token(self):
        self.assertEqual(self.status({"X-Ovs-Audience": AUD}), 401)

    def test_unconfigured_audience(self):
        other = "https://evil.example"
        h = {"X-Ovs-Audience": other, "X-Serverless-Authorization": f"Bearer {token(self.key, aud=other)}"}
        self.assertEqual(self.status(h), 403)

    def test_bad_token(self):
        h = {"X-Ovs-Audience": AUD, "X-Serverless-Authorization": "Bearer a.b.c"}
        self.assertEqual(self.status(h), 403)


if __name__ == "__main__":
    unittest.main()
