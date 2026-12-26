#!/usr/bin/env python3
"""Cloud Run IAM's check, on the gateway VM (docs/design/gateway-vm-hosting.md).

Caddy asks this service, through `forward_auth`, before it proxies anything
to a gateway whose entry has `require_iam`. It does what Cloud Run's front
end did for that gateway (D159). The request must carry, in
`X-Serverless-Authorization: Bearer <jwt>`, a Google-signed ID token:

  - signed RS256 by a key in Google's published JWKS;
  - `iss` accounts.google.com;
  - `aud` exactly the audience Caddy names for the site (`https://<domain>`,
    the same value the API asks the metadata server for);
  - unexpired, and not issued in the future;
  - `email` one of ALLOWED_EMAILS (the API's service account), verified.

200 lets Caddy proxy the request; anything else is returned as is.

The expected audience comes from `X-Ovs-Audience`. Caddy sets that header
per site, overwriting whatever the client sent, and it must also be one of
ALLOWED_AUDIENCES, so a request can never choose its own audience.

Stdlib only, like the deploy loop: verifying one RSA PKCS#1 v1.5 signature
is a modular exponentiation and a constant-time comparison, so this needs
no crypto library.

Environment:
  ALLOWED_EMAILS     comma-separated service-account emails
  ALLOWED_AUDIENCES  comma-separated audiences (`https://<domain>`)
  PORT               listen port (default 9000)
  JWKS_URL           default https://www.googleapis.com/oauth2/v3/certs
"""

import base64
import hashlib
import hmac
import json
import os
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

JWKS_URL = os.environ.get("JWKS_URL", "https://www.googleapis.com/oauth2/v3/certs")
ISSUERS = {"accounts.google.com", "https://accounts.google.com"}
SKEW = 60  # seconds of clock skew tolerated on exp / iat
JWKS_MIN_REFRESH = 300  # never refetch more often than this on an unknown kid
JWKS_MAX_AGE = 6 * 3600

# DER prefix of a SHA-256 DigestInfo (RFC 8017 §9.2, note 1).
SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def b64url(data):
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def int_of(data):
    return int.from_bytes(b64url(data), "big")


def rsa_pkcs1_sha256_verify(n, e, message, signature):
    """RSASSA-PKCS1-v1_5 verification with SHA-256 (RFC 8017 §8.2.2).

    Rebuild the whole expected encoded message and compare it byte for byte,
    rather than parsing the decrypted block, so there is no padding or ASN.1
    parsing to get wrong.
    """
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    t = SHA256_DIGEST_INFO + hashlib.sha256(message).digest()
    if k < len(t) + 11:
        return False
    expected = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return hmac.compare_digest(em, expected)


class Jwks:
    """Google's signing keys, cached; refetched when old or on an unknown kid."""

    def __init__(self, url, fetch=None):
        self.url = url
        self.fetch = fetch or self._fetch
        self.keys = {}
        self.fetched_at = 0.0
        self.lock = threading.Lock()

    def _fetch(self):
        with urllib.request.urlopen(self.url, timeout=10) as resp:
            return json.load(resp)

    def _refresh(self, now):
        doc = self.fetch()
        keys = {}
        for k in doc.get("keys", []):
            if k.get("kty") == "RSA" and k.get("kid") and k.get("alg", "RS256") == "RS256":
                keys[k["kid"]] = (int_of(k["n"]), int_of(k["e"]))
        self.keys = keys
        self.fetched_at = now

    def get(self, kid, now=None):
        now = time.time() if now is None else now
        with self.lock:
            age = now - self.fetched_at
            if age > JWKS_MAX_AGE or (kid not in self.keys and age > JWKS_MIN_REFRESH):
                try:
                    self._refresh(now)
                except Exception as exc:  # keep the old keys on a failed fetch
                    log(f"jwks fetch failed: {exc}")
            return self.keys.get(kid)


def verify(token, audience, allowed_emails, jwks, now=None):
    """None if `token` is valid for `audience`, else the reason it is not."""
    now = time.time() if now is None else now
    parts = token.split(".")
    if len(parts) != 3:
        return "malformed token"
    try:
        header = json.loads(b64url(parts[0]))
        claims = json.loads(b64url(parts[1]))
        signature = b64url(parts[2])
    except (ValueError, TypeError):
        return "malformed token"
    if not isinstance(header, dict) or not isinstance(claims, dict):
        return "malformed token"
    if header.get("alg") != "RS256":
        return "unsupported alg"
    key = jwks.get(str(header.get("kid", "")), now)
    if key is None:
        return "unknown kid"
    if not rsa_pkcs1_sha256_verify(key[0], key[1], f"{parts[0]}.{parts[1]}".encode(), signature):
        return "bad signature"
    if claims.get("iss") not in ISSUERS:
        return "wrong issuer"
    # Google ID tokens carry one audience, as a string.
    if claims.get("aud") != audience:
        return "wrong audience"
    exp, iat = claims.get("exp"), claims.get("iat")
    if not isinstance(exp, (int, float)) or exp + SKEW < now:
        return "expired"
    if not isinstance(iat, (int, float)) or iat - SKEW > now:
        return "issued in the future"
    if claims.get("email") not in allowed_emails or claims.get("email_verified") is not True:
        return "caller not allowed"
    return None


def log(msg):
    print(json.dumps({"level": "info", "msg": msg}), file=sys.stderr, flush=True)


def make_handler(allowed_emails, allowed_audiences, jwks):
    class Handler(BaseHTTPRequestHandler):
        server_version = "idtoken-verify"
        sys_version = ""

        def _answer(self, code, reason=""):
            self.send_response(code)
            self.send_header("Content-Length", "0")
            if code == 401:
                self.send_header("WWW-Authenticate", 'Bearer realm="gateway"')
            self.end_headers()
            if reason:
                # Never the token: only why it was refused, and for which site.
                log(f"refused ({reason}) aud={self.headers.get('X-Ovs-Audience', '')!r}")

        def _check(self):
            if self.path == "/healthz":
                return self._answer(200)
            audience = self.headers.get("X-Ovs-Audience", "")
            if audience not in allowed_audiences:
                return self._answer(403, "audience not configured")
            value = self.headers.get("X-Serverless-Authorization", "")
            scheme, _, token = value.partition(" ")
            if scheme.lower() != "bearer" or not token:
                return self._answer(401, "no token")
            reason = verify(token.strip(), audience, allowed_emails, jwks)
            if reason:
                return self._answer(403, reason)
            return self._answer(200)

        # forward_auth sends GET by default; accept any method to be safe.
        do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _check

        def log_message(self, *args):  # no per-request access log
            pass

    return Handler


def main():
    emails = {e.strip() for e in os.environ.get("ALLOWED_EMAILS", "").split(",") if e.strip()}
    audiences = {a.strip() for a in os.environ.get("ALLOWED_AUDIENCES", "").split(",") if a.strip()}
    if not emails or not audiences:
        sys.exit("idtoken-verify: ALLOWED_EMAILS and ALLOWED_AUDIENCES are required")
    port = int(os.environ.get("PORT", "9000"))
    server = ThreadingHTTPServer(("0.0.0.0", port), make_handler(emails, audiences, Jwks(JWKS_URL)))
    log(f"listening on :{port} for {sorted(audiences)}")
    server.serve_forever()


if __name__ == "__main__":
    main()
