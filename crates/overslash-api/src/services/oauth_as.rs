//! Shared helpers for the MCP OAuth Authorization Server:
//!
//! - Authorization-code store (60s TTL, single-use) and pending-consent store
//!   (longer `CONSENT_TTL` for the interactive step).
//! - PKCE S256 verification.
//! - Refresh-token random generation and hashing.
//!
//! The two stores hold the AS's only in-flight state, and every step of a flow
//! (authorize → consent → finish → token) may land on a different replica, or
//! straddle a deploy. So when `REDIS_URL` is set both live in Valkey, shared by
//! every replica; the process-local map is the fallback for a single-process
//! deployment and for the test harness. One backend per process, chosen at
//! boot — mirroring the rate limiter and resolver cache. Unlike those, a
//! Valkey error here is an error (a 5xx), never a silent fall-through to the
//! local map: a code parked where the next replica can't see it is exactly
//! the bug this module exists to avoid.

use std::collections::HashMap;
use std::marker::PhantomData;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngExt;
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::config::Config;

/// One-shot authorization code produced by `GET /oauth/authorize` and
/// redeemed at `POST /oauth/token`. Lives for `AUTH_CODE_TTL` (60 seconds per
/// RFC 6749 §4.1.2 recommendations); the store enforces the expiry.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AuthCodeRecord {
    pub client_id: String,
    pub identity_id: Uuid,
    pub org_id: Uuid,
    pub email: String,
    pub redirect_uri: String,
    pub code_challenge: String,
}

/// A paused `/oauth/authorize` request awaiting the user's consent at
/// `/oauth/consent`. Lives for `CONSENT_TTL` (longer than the 60s auth-code
/// TTL): the consent screen is an interactive surface — the user reads which
/// org the agent lands in and may switch orgs before clicking Connect — so it
/// needs more headroom than a machine-redeemed auth code.
///
/// All client + session validation has already happened at authorize time;
/// consent_finish only needs to replay the session cookie check for
/// defence-in-depth and then mint an auth code bound to the chosen agent.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PendingAuthorize {
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub state_param: Option<String>,
    pub user_identity_id: Uuid,
    pub org_id: Uuid,
    pub email: String,
}

pub const AUTH_CODE_TTL: Duration = Duration::from_secs(60);
/// TTL for a paused consent request. Longer than `AUTH_CODE_TTL` because a
/// human reads the consent card and may switch orgs before finishing; the
/// redeemable auth code minted *after* consent stays on the 60s TTL.
pub const CONSENT_TTL: Duration = Duration::from_secs(300);
pub const REFRESH_TOKEN_TTL_SECS: i64 = 30 * 24 * 3600; // 30 days
pub const ACCESS_TOKEN_TTL_SECS: i64 = 3600; // 1 hour

/// Bound on one Valkey round trip. These calls sit on an interactive login,
/// so a wedged backend should fail the step rather than hang it.
const REDIS_TIMEOUT: Duration = Duration::from_secs(2);

/// What a record type needs to live in an [`EphemeralStore`]: where its keys
/// go and how long it lives.
pub trait Ephemeral: Serialize + DeserializeOwned + Clone + Send + Sync + 'static {
    /// Namespaced Valkey key prefix.
    const KEY_PREFIX: &'static str;
    const TTL: Duration;
}

impl Ephemeral for AuthCodeRecord {
    const KEY_PREFIX: &'static str = "overslash:oauth_as:code:";
    const TTL: Duration = AUTH_CODE_TTL;
}

impl Ephemeral for PendingAuthorize {
    const KEY_PREFIX: &'static str = "overslash:oauth_as:consent:";
    const TTL: Duration = CONSENT_TTL;
}

/// One-shot authorization codes, keyed by the code itself.
pub type AuthCodeStore = EphemeralStore<AuthCodeRecord>;
/// `/oauth/authorize` requests paused at consent, keyed by `request_id`.
pub type PendingAuthorizeStore = EphemeralStore<PendingAuthorize>;

/// The backend failed or returned something unreadable. Surfaces as a 5xx:
/// treating it as "not found" would tell a user their request expired when
/// it is the store that is down.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("oauth store backend error: {0}")]
    Backend(#[from] redis::RedisError),
    #[error("oauth store backend timed out")]
    Timeout,
    #[error("oauth store record is malformed: {0}")]
    Codec(#[from] serde_json::Error),
}

impl From<StoreError> for crate::error::AppError {
    fn from(e: StoreError) -> Self {
        crate::error::AppError::Internal(e.to_string())
    }
}

/// A short-lived, single-use keyed record store: Valkey when configured,
/// process memory otherwise. Cheap to clone; clones share the backend.
pub struct EphemeralStore<T: Ephemeral> {
    backend: Backend<T>,
    ttl: Duration,
}

enum Backend<T> {
    Memory(Arc<Mutex<HashMap<String, (T, Instant)>>>),
    Redis(redis::aio::ConnectionManager, PhantomData<fn() -> T>),
}

impl<T: Ephemeral> Clone for EphemeralStore<T> {
    fn clone(&self) -> Self {
        let backend = match &self.backend {
            Backend::Memory(m) => Backend::Memory(m.clone()),
            Backend::Redis(c, _) => Backend::Redis(c.clone(), PhantomData),
        };
        Self {
            backend,
            ttl: self.ttl,
        }
    }
}

impl<T: Ephemeral> Default for EphemeralStore<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Ephemeral> EphemeralStore<T> {
    /// A process-local store.
    pub fn new() -> Self {
        Self {
            backend: Backend::Memory(Arc::default()),
            ttl: T::TTL,
        }
    }

    /// A store in the given Valkey. Every replica built on the same server
    /// sees the same records.
    pub fn redis(conn: redis::aio::ConnectionManager) -> Self {
        Self {
            backend: Backend::Redis(conn, PhantomData),
            ttl: T::TTL,
        }
    }

    /// Override the record lifetime. For tests that need expiry inside a
    /// test's runtime; production always uses `T::TTL`.
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// `redis` or `memory`.
    pub fn backend(&self) -> &'static str {
        match self.backend {
            Backend::Memory(_) => "memory",
            Backend::Redis(..) => "redis",
        }
    }

    /// The Valkey key for `id`. Hashed so a read of the keyspace (a `SCAN`, a
    /// snapshot) never yields a redeemable code or request id.
    fn redis_key(id: &str) -> String {
        format!(
            "{}{}",
            T::KEY_PREFIX,
            hex::encode(Sha256::digest(id.as_bytes()))
        )
    }

    pub async fn insert(&self, id: String, record: T) -> Result<(), StoreError> {
        match &self.backend {
            Backend::Memory(map) => {
                let mut map = map.lock().expect("oauth store poisoned");
                let now = Instant::now();
                map.retain(|_, (_, expires_at)| *expires_at > now);
                map.insert(id, (record, now + self.ttl));
                Ok(())
            }
            Backend::Redis(conn, _) => {
                let mut cmd = redis::cmd("SET");
                cmd.arg(Self::redis_key(&id))
                    .arg(serde_json::to_vec(&record)?)
                    .arg("PX")
                    .arg(self.ttl.as_millis().max(1) as u64);
                run(conn, cmd).await
            }
        }
    }

    /// Peek without consuming — used by `GET /oauth/consent` to render the
    /// form multiple times without invalidating the request mid-flight.
    /// `None` if unknown or expired.
    pub async fn get(&self, id: &str) -> Result<Option<T>, StoreError> {
        match &self.backend {
            Backend::Memory(map) => {
                let mut map = map.lock().expect("oauth store poisoned");
                match map.get(id) {
                    Some((rec, expires_at)) if *expires_at > Instant::now() => {
                        Ok(Some(rec.clone()))
                    }
                    Some(_) => {
                        map.remove(id);
                        Ok(None)
                    }
                    None => Ok(None),
                }
            }
            Backend::Redis(conn, _) => {
                let mut cmd = redis::cmd("GET");
                cmd.arg(Self::redis_key(id));
                decode(run::<Option<Vec<u8>>>(conn, cmd).await?)
            }
        }
    }

    /// Consume atomically — succeeds at most once across every replica.
    /// `None` if unknown, expired, or already taken. Valkey's `GETDEL` makes
    /// read-and-delete a single command, so two replicas racing on one code
    /// cannot both get it.
    pub async fn take(&self, id: &str) -> Result<Option<T>, StoreError> {
        match &self.backend {
            Backend::Memory(map) => {
                let mut map = map.lock().expect("oauth store poisoned");
                Ok(map
                    .remove(id)
                    .filter(|(_, expires_at)| *expires_at > Instant::now())
                    .map(|(rec, _)| rec))
            }
            Backend::Redis(conn, _) => {
                let mut cmd = redis::cmd("GETDEL");
                cmd.arg(Self::redis_key(id));
                decode(run::<Option<Vec<u8>>>(conn, cmd).await?)
            }
        }
    }
}

async fn run<R: redis::FromRedisValue>(
    conn: &redis::aio::ConnectionManager,
    cmd: redis::Cmd,
) -> Result<R, StoreError> {
    let mut conn = conn.clone();
    match tokio::time::timeout(REDIS_TIMEOUT, cmd.query_async::<R>(&mut conn)).await {
        Ok(r) => Ok(r?),
        Err(_) => Err(StoreError::Timeout),
    }
}

fn decode<T: Ephemeral>(raw: Option<Vec<u8>>) -> Result<Option<T>, StoreError> {
    raw.map(|b| serde_json::from_slice(&b))
        .transpose()
        .map_err(StoreError::from)
}

/// Both stores, on Valkey when `REDIS_URL` is set and reachable at boot,
/// otherwise in process memory. Mirrors `rate_limit::create_store_with_eviction`,
/// including the boot-time fallback; the two stores share one connection.
pub async fn create_stores(config: &Config) -> (AuthCodeStore, PendingAuthorizeStore) {
    if let Some(client) = crate::services::valkey::client(config) {
        match client {
            Ok(client) => match client.connection_manager().await {
                Ok(conn) => {
                    tracing::info!("OAuth AS stores: using Redis/Valkey");
                    return (
                        AuthCodeStore::redis(conn.clone()),
                        PendingAuthorizeStore::redis(conn),
                    );
                }
                Err(e) => tracing::warn!(
                    "Redis connection failed, falling back to in-memory OAuth AS stores: {e}"
                ),
            },
            Err(e) => tracing::warn!(
                "Invalid Valkey config, falling back to in-memory OAuth AS stores: {e}"
            ),
        }
    }
    tracing::info!("OAuth AS stores: using in-memory store (single replica only)");
    (AuthCodeStore::new(), PendingAuthorizeStore::new())
}

/// Compute the S256 PKCE challenge from a verifier per RFC 7636:
/// `BASE64URL-NOPAD(SHA256(ASCII(verifier)))`.
pub fn pkce_s256(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Generate a single-use authorization code (URL-safe, 32 bytes of entropy).
pub fn generate_auth_code() -> String {
    let mut buf = [0u8; 32];
    rand::rng().fill(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// Generate a refresh token (raw). Return raw + sha256 hash — the hash is
/// what's persisted in `mcp_refresh_tokens`, and the raw value is only
/// handed to the client once.
pub fn generate_refresh_token() -> (String, Vec<u8>) {
    let mut buf = [0u8; 32];
    rand::rng().fill(&mut buf);
    let raw = URL_SAFE_NO_PAD.encode(buf);
    let hash = Sha256::digest(raw.as_bytes()).to_vec();
    (raw, hash)
}

/// Hash an arbitrary token string for lookup in the persisted table.
pub fn hash_refresh_token(raw: &str) -> Vec<u8> {
    Sha256::digest(raw.as_bytes()).to_vec()
}

/// Generate a DCR client_id. Shape: `osc_` + 32 URL-safe chars.
pub fn generate_client_id() -> String {
    let mut buf = [0u8; 24];
    rand::rng().fill(&mut buf);
    format!("osc_{}", URL_SAFE_NO_PAD.encode(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_matches_rfc_vector() {
        // RFC 7636 Appendix B test vector.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(pkce_s256(verifier), expected);
    }

    fn record() -> AuthCodeRecord {
        AuthCodeRecord {
            client_id: "c".into(),
            identity_id: Uuid::nil(),
            org_id: Uuid::nil(),
            email: "e".into(),
            redirect_uri: "r".into(),
            code_challenge: "x".into(),
        }
    }

    #[tokio::test]
    async fn auth_code_take_is_single_use() {
        let store = AuthCodeStore::new();
        store.insert("abc".into(), record()).await.unwrap();
        assert!(store.take("abc").await.unwrap().is_some());
        assert!(store.take("abc").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn in_memory_records_expire() {
        let store = AuthCodeStore::new().with_ttl(Duration::from_millis(20));
        store.insert("a".into(), record()).await.unwrap();
        store.insert("b".into(), record()).await.unwrap();
        assert!(store.get("a").await.unwrap().is_some());
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(store.get("a").await.unwrap().is_none());
        assert!(store.take("b").await.unwrap().is_none());
    }

    #[test]
    fn redis_keys_are_namespaced_and_hide_the_id() {
        let k = AuthCodeStore::redis_key("secret-code");
        assert!(k.starts_with("overslash:oauth_as:code:"));
        assert!(!k.contains("secret-code"));
        assert!(PendingAuthorizeStore::redis_key("x").starts_with("overslash:oauth_as:consent:"));
    }
}
