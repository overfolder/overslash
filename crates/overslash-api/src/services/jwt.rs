use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Canonical `aud` value for the dashboard session JWT (set via cookie).
pub const AUD_SESSION: &str = "session";

/// Canonical `aud` value for MCP/OAuth access tokens presented as Bearer.
/// Distinct from `AUD_SESSION` so a cookie JWT cannot be replayed against
/// `/mcp` and vice versa.
pub const AUD_MCP: &str = "mcp";

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    /// Identity id (the org-scoped actor). `sub` stays the identity so all
    /// existing extractors that build an `OrgScope` from `(org, sub)` keep
    /// working unchanged.
    pub sub: Uuid,
    pub org: Uuid,
    pub email: String,
    pub aud: String,
    pub iat: i64,
    pub exp: i64,
    /// The human behind the identity. Added for multi-org — a user can
    /// have one identity per org they belong to, so the session switcher
    /// re-keys on `(user_id, target_org)` to find the right `sub`. Legacy
    /// tokens minted before this field existed deserialize it as `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<Uuid>,
    /// Source MCP OAuth client (`oauth_mcp_clients.client_id`) when this
    /// token was minted by the MCP Authorization Server. Lets MCP-side
    /// handlers correlate the calling identity back to its registered
    /// client so capabilities/session state can be persisted on the
    /// right row. `None` for non-MCP tokens and for legacy MCP tokens
    /// minted before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_client_id: Option<String>,
    /// Session id (`user_sessions.id`) on a dashboard session token. The
    /// session gate refuses a token whose row is revoked, expired or gone
    /// (`services::user_sessions`). A session token without one is accepted
    /// only if it lives no longer than
    /// [`crate::services::user_sessions::STATELESS_MAX_LIFETIME_SECS`] —
    /// which is what turns away every pre-jti 7-day cookie. `None` on MCP
    /// tokens, which are revoked through their refresh chain instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<Uuid>,
}

#[derive(Debug, thiserror::Error)]
pub enum JwtError {
    #[error("token error: {0}")]
    Token(#[from] jsonwebtoken::errors::Error),
}

/// Mint a JWT signed with HMAC-SHA256.
pub fn mint(secret: &[u8], claims: &Claims) -> Result<String, JwtError> {
    let key = EncodingKey::from_secret(secret)?;
    let token = jsonwebtoken::encode(&Header::new(Algorithm::HS256), claims, &key)?;
    Ok(token)
}

/// Verify and decode a JWT, asserting the `aud` matches `expected_aud`.
/// Callers must pass the audience they expect — session handlers pass
/// `AUD_SESSION`, MCP bearer acceptance passes `AUD_MCP`.
///
/// Legacy tokens minted before the `aud` field was introduced lack it
/// entirely. For `AUD_SESSION` only, we fall back to a second decode
/// that skips the audience check so that active sessions survive a
/// rolling deployment. `AUD_MCP` tokens are always newly minted and
/// must carry `aud`.
pub fn verify(secret: &[u8], token: &str, expected_aud: &str) -> Result<Claims, JwtError> {
    let key = DecodingKey::from_secret(secret)?;
    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_required_spec_claims(&["exp", "sub", "aud"]);
    validation.set_audience(&[expected_aud]);
    match jsonwebtoken::decode::<Claims>(token, &key, &validation) {
        Ok(data) => Ok(data.claims),
        Err(e) if expected_aud == AUD_SESSION => {
            // Retry without aud requirement for legacy session tokens.
            let mut legacy = Validation::new(Algorithm::HS256);
            legacy.set_required_spec_claims(&["exp", "sub"]);
            legacy.validate_aud = false;
            let data =
                jsonwebtoken::decode::<Claims>(token, &key, &legacy).map_err(|_| e.clone())?;
            // Guard: if the token explicitly carries a *different* known
            // audience it's not a legacy session — it's a mis-routed MCP
            // token. Reject it rather than silently promoting it.
            if data.claims.aud == AUD_MCP {
                return Err(e.into());
            }
            Ok(Claims {
                aud: AUD_SESSION.into(),
                ..data.claims
            })
        }
        Err(e) => Err(e.into()),
    }
}

/// Convenience: mint an MCP access token (aud=mcp, HS256 with the configured
/// signing key). Intentionally minimal — callers populate `sub`/`org`/`email`
/// themselves from the resolved identity.
pub fn mint_mcp(
    secret: &[u8],
    sub: Uuid,
    org: Uuid,
    email: String,
    ttl_secs: i64,
    mcp_client_id: Option<String>,
) -> Result<String, JwtError> {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let claims = Claims {
        sub,
        org,
        email,
        aud: AUD_MCP.into(),
        iat: now,
        exp: now + ttl_secs,
        user_id: None,
        mcp_client_id,
        jti: None,
    };
    mint(secret, &claims)
}

/// Claims for the standalone "Provide Secret" page. Distinct from `Claims`
/// (user session) so a leaked session cookie cannot be used to satisfy a
/// secret-request URL — and vice versa. The `kind` field is asserted on
/// verify as a defense-in-depth check against future claim-shape collisions.
#[derive(Debug, Serialize, Deserialize)]
pub struct SecretRequestClaims {
    pub req: String, // "req_<uuid>"
    pub org: Uuid,
    pub iat: i64,
    pub exp: i64,
    pub kind: String, // always "secret_request"
}

pub const SECRET_REQUEST_KIND: &str = "secret_request";

pub fn mint_secret_request(
    secret: &[u8],
    claims: &SecretRequestClaims,
) -> Result<String, JwtError> {
    let key = EncodingKey::from_secret(secret)?;
    Ok(jsonwebtoken::encode(
        &Header::new(Algorithm::HS256),
        claims,
        &key,
    )?)
}

/// Decode the configured `signing_key` into raw bytes. Hex-encoded keys are
/// preferred (the `OVERSLASH_SIGNING_KEY` env var is documented as hex), but
/// callers may pass an arbitrary string for local dev — fall back to its
/// UTF-8 bytes in that case. Both the REST handler and the MCP kernel call
/// this so the JWT secret stays in lockstep.
pub fn signing_key_bytes(key: &str) -> Vec<u8> {
    hex::decode(key).unwrap_or_else(|_| key.as_bytes().to_vec())
}

pub fn verify_secret_request(secret: &[u8], token: &str) -> Result<SecretRequestClaims, JwtError> {
    let key = DecodingKey::from_secret(secret)?;
    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_required_spec_claims(&["exp"]);
    validation.validate_aud = false;
    let data = jsonwebtoken::decode::<SecretRequestClaims>(token, &key, &validation)?;
    if data.claims.kind != SECRET_REQUEST_KIND {
        // Map "wrong kind" into the same error type as a bad signature so
        // callers don't have to special-case it.
        return Err(JwtError::Token(
            jsonwebtoken::errors::ErrorKind::InvalidToken.into(),
        ));
    }
    Ok(data.claims)
}

/// Claims for the `requestState` of an MCP 2026-07-28 `input_required`
/// result — the server's half of a multi round-trip request, carried by the
/// client between the first `tools/call` and its retry.
///
/// The spec makes `requestState` attacker-controlled input that must be
/// integrity-protected and bound to the principal, a short expiry, and the
/// originating request. `agent` + `client` are the principal, `exp` the
/// expiry, `digest` the request. `envelope` is the `pending_approval` body the
/// first leg produced: the retry needs it to render the follow-up dialog and
/// the unanswered fallback, and carrying it here is what keeps the retry from
/// depending on anything but its own request.
///
/// Deliberately has no `sub` / `org` / `email` / `aud`, so it can never
/// deserialize as a session or MCP [`Claims`]; and `kind` is asserted on
/// verify, so no other token signed with the same key decodes as one of these.
#[derive(Debug, Serialize, Deserialize)]
pub struct McpRequestStateClaims {
    pub kind: String,
    /// The agent identity the elicitation belongs to.
    pub agent: Uuid,
    /// The MCP OAuth client the first leg arrived through.
    #[serde(default)]
    pub client: Option<String>,
    /// The `pending_mcp_elicitations` row this state continues.
    pub elicit_id: String,
    /// Which dialog the `inputRequests` asked: `decision` or `remember`.
    pub step: String,
    /// Hex SHA-256 of the tool name and its canonicalised arguments.
    pub digest: String,
    pub envelope: serde_json::Value,
    /// For a URL-mode elicitation (`step == "url"`): the browser hand-offs
    /// still to walk and what to do once they finish. Absent on the form
    /// dialogs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_plan: Option<serde_json::Value>,
    pub iat: i64,
    pub exp: i64,
}

pub const MCP_REQUEST_STATE_KIND: &str = "mcp_request_state";

pub fn mint_mcp_request_state(
    secret: &[u8],
    claims: &McpRequestStateClaims,
) -> Result<String, JwtError> {
    let key = EncodingKey::from_secret(secret)?;
    Ok(jsonwebtoken::encode(
        &Header::new(Algorithm::HS256),
        claims,
        &key,
    )?)
}

pub fn verify_mcp_request_state(
    secret: &[u8],
    token: &str,
) -> Result<McpRequestStateClaims, JwtError> {
    let key = DecodingKey::from_secret(secret)?;
    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_required_spec_claims(&["exp"]);
    validation.validate_aud = false;
    let data = jsonwebtoken::decode::<McpRequestStateClaims>(token, &key, &validation)?;
    if data.claims.kind != MCP_REQUEST_STATE_KIND {
        return Err(JwtError::Token(
            jsonwebtoken::errors::ErrorKind::InvalidToken.into(),
        ));
    }
    Ok(data.claims)
}

/// How long past its expiry a request state is still recognised — only to
/// give a late retry back what the first leg would have answered.
pub const MCP_REQUEST_STATE_STALE_LIMIT_SECS: i64 = 24 * 60 * 60;

/// [`verify_mcp_request_state`] for a state that may have expired, within
/// [`MCP_REQUEST_STATE_STALE_LIMIT_SECS`]. The signature and `kind` are
/// checked exactly as before. A caller must never *act* on a stale state —
/// resolve, execute, advance a dialog — only answer with what it carries.
pub fn verify_mcp_request_state_stale(
    secret: &[u8],
    token: &str,
) -> Result<McpRequestStateClaims, JwtError> {
    let key = DecodingKey::from_secret(secret)?;
    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_required_spec_claims(&["exp"]);
    validation.validate_aud = false;
    validation.validate_exp = false;
    let data = jsonwebtoken::decode::<McpRequestStateClaims>(token, &key, &validation)?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    if data.claims.kind != MCP_REQUEST_STATE_KIND
        || data.claims.exp < now - MCP_REQUEST_STATE_STALE_LIMIT_SECS
    {
        return Err(JwtError::Token(
            jsonwebtoken::errors::ErrorKind::InvalidToken.into(),
        ));
    }
    Ok(data.claims)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_secret() -> Vec<u8> {
        vec![0u8; 32]
    }

    fn test_claims() -> Claims {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        Claims {
            sub: Uuid::new_v4(),
            org: Uuid::new_v4(),
            email: "test@example.com".into(),
            aud: AUD_SESSION.into(),
            iat: now,
            exp: now + 3600,
            user_id: None,
            mcp_client_id: None,
            jti: None,
        }
    }

    #[test]
    fn roundtrip() {
        let secret = test_secret();
        let claims = test_claims();
        let token = mint(&secret, &claims).unwrap();
        let decoded = verify(&secret, &token, AUD_SESSION).unwrap();
        assert_eq!(decoded.sub, claims.sub);
        assert_eq!(decoded.org, claims.org);
        assert_eq!(decoded.email, claims.email);
    }

    #[test]
    fn expired_token_rejected() {
        let secret = test_secret();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let claims = Claims {
            sub: Uuid::new_v4(),
            org: Uuid::new_v4(),
            email: "test@example.com".into(),
            aud: AUD_SESSION.into(),
            iat: now - 7200,
            exp: now - 3600,
            user_id: None,
            mcp_client_id: None,
            jti: None,
        };
        let token = mint(&secret, &claims).unwrap();
        assert!(verify(&secret, &token, AUD_SESSION).is_err());
    }

    #[test]
    fn wrong_key_rejected() {
        let secret = test_secret();
        let claims = test_claims();
        let token = mint(&secret, &claims).unwrap();
        let wrong_secret = vec![1u8; 32];
        assert!(verify(&wrong_secret, &token, AUD_SESSION).is_err());
    }

    #[test]
    fn session_token_not_accepted_as_mcp() {
        let secret = test_secret();
        let claims = test_claims(); // aud=session
        let token = mint(&secret, &claims).unwrap();
        assert!(verify(&secret, &token, AUD_MCP).is_err());
    }

    #[test]
    fn mcp_token_not_accepted_as_session() {
        let secret = test_secret();
        let token = mint_mcp(
            &secret,
            Uuid::new_v4(),
            Uuid::new_v4(),
            "u@example.com".into(),
            3600,
            None,
        )
        .unwrap();
        assert!(verify(&secret, &token, AUD_SESSION).is_err());
        assert!(verify(&secret, &token, AUD_MCP).is_ok());
    }

    fn request_state_claims() -> McpRequestStateClaims {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        McpRequestStateClaims {
            kind: MCP_REQUEST_STATE_KIND.into(),
            agent: Uuid::new_v4(),
            client: Some("osc_x".into()),
            elicit_id: "elicit_x".into(),
            step: "decision".into(),
            digest: "00".into(),
            envelope: serde_json::json!({ "status": "pending_approval" }),
            url_plan: None,
            iat: now,
            exp: now + 300,
        }
    }

    /// The request state rides through the client and is signed with the
    /// same key as every other token here, so it must not be spendable as
    /// one of them — nor they as it.
    #[test]
    fn request_state_is_not_interchangeable_with_other_tokens() {
        let secret = test_secret();
        let state = mint_mcp_request_state(&secret, &request_state_claims()).unwrap();
        assert!(verify_mcp_request_state(&secret, &state).is_ok());
        assert!(verify(&secret, &state, AUD_SESSION).is_err());
        assert!(verify(&secret, &state, AUD_MCP).is_err());
        assert!(verify_secret_request(&secret, &state).is_err());

        let session = mint(&secret, &test_claims()).unwrap();
        assert!(verify_mcp_request_state(&secret, &session).is_err());
        let mcp = mint_mcp(
            &secret,
            Uuid::new_v4(),
            Uuid::new_v4(),
            "u@example.com".into(),
            3600,
            None,
        )
        .unwrap();
        assert!(verify_mcp_request_state(&secret, &mcp).is_err());
    }

    #[test]
    fn expired_request_state_rejected() {
        let secret = test_secret();
        let mut claims = request_state_claims();
        claims.exp = time::OffsetDateTime::now_utc().unix_timestamp() - 3600;
        let state = mint_mcp_request_state(&secret, &claims).unwrap();
        assert!(verify_mcp_request_state(&secret, &state).is_err());
        // Still recognisable as stale, so a late retry can get its answer.
        assert!(verify_mcp_request_state_stale(&secret, &state).is_ok());
    }

    #[test]
    fn a_stale_state_is_only_recognised_for_a_day_and_never_forged() {
        let secret = test_secret();
        let mut claims = request_state_claims();
        claims.exp = time::OffsetDateTime::now_utc().unix_timestamp()
            - MCP_REQUEST_STATE_STALE_LIMIT_SECS
            - 60;
        let state = mint_mcp_request_state(&secret, &claims).unwrap();
        assert!(verify_mcp_request_state_stale(&secret, &state).is_err());

        let fresh = mint_mcp_request_state(&secret, &request_state_claims()).unwrap();
        assert!(verify_mcp_request_state_stale(&[1u8; 32], &fresh).is_err());
        let session = mint(&secret, &test_claims()).unwrap();
        assert!(verify_mcp_request_state_stale(&secret, &session).is_err());
    }
}
