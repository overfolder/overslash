//! Cloud Run IAM in front of the platform-hosted gateways.
//!
//! A gateway whose `hosted_mcp_gateways` entry keeps `require_iam` on only
//! admits requests carrying a Google-signed ID token for the API's service
//! account; Google rejects everything else before it reaches the container.
//! The token rides in `X-Serverless-Authorization`, because `Authorization`
//! already carries the per-instance session token and Cloud Run passes it
//! through untouched when the IAM check is satisfied by this header instead.
//!
//! It is a second layer, not a replacement for `X-Gateway-Key`, and it follows
//! the key exactly: it is attached only where the platform gateway key is —
//! a credential the resolver admitted (`platform_gate`) and pinned to the
//! request's host, re-checked on every send — and only when that credential
//! names an audience ([`PlatformCredential::iam_audience`]). A tenant-chosen
//! URL never matches the pin, so it never gets a token. A caller or template
//! cannot set the header either: every send path strips it before deciding.
//!
//! Tokens come from the metadata server with the gateway's audience, cached
//! until [`REFRESH_MARGIN`] before their `exp`. If one cannot be fetched the
//! request fails with a clear error rather than going out without it.

use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::Mutex;
use tokio::time::Instant;

use crate::config::{Config, PlatformCredential};
use crate::error::AppError;

/// The header Cloud Run reads the IAM token from when `Authorization` is the
/// application's own. Lowercase: compared case-insensitively everywhere.
pub const HEADER: &str = "x-serverless-authorization";

/// Fetch a new token once the cached one has less than this left.
const REFRESH_MARGIN: Duration = Duration::from_secs(5 * 60);
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const IDENTITY_PATH: &str = "/computeMetadata/v1/instance/service-accounts/default/identity";

#[derive(Clone)]
struct Cached {
    token: String,
    refresh_at: Instant,
}

/// (metadata base URL, audience) → token. Process-wide: the service account
/// is the process's, and there is one entry per gateway.
static CACHE: LazyLock<Mutex<HashMap<(String, String), Cached>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

static HTTP: LazyLock<reqwest::Client> = LazyLock::new(|| {
    // The metadata server is link-local; never route it through a proxy.
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(FETCH_TIMEOUT)
        .build()
        .expect("static reqwest config")
});

/// `Bearer <ID token>` for `cred`, or `None` when it names no audience.
pub async fn header_value(
    config: &Config,
    cred: &PlatformCredential,
) -> Result<Option<String>, AppError> {
    let Some(audience) = cred.iam_audience.as_deref() else {
        return Ok(None);
    };
    let token = id_token(&config.gcp_metadata_url, audience)
        .await
        .map_err(|detail| {
            AppError::BadGateway(format!(
                "could not get a Google ID token for the platform gateway `{}` (Cloud Run IAM, \
                 audience `{audience}`): {detail}; the request was not sent",
                cred.host
            ))
        })?;
    Ok(Some(format!("Bearer {token}")))
}

/// On a request to a platform gateway's host, remove any
/// `X-Serverless-Authorization` a caller or template put there; then add ours
/// for every platform credential in `creds` that names an audience. `creds`
/// are the platform credentials whose value this request actually carries
/// (see `action_caller::resolve_credentials`), already pinned to `url`.
///
/// The header is left alone on any other host: a tenant calling its own
/// Cloud Run service may need it, and nothing of ours is involved there.
pub async fn apply(
    config: &Config,
    creds: &[&PlatformCredential],
    url: &str,
    headers: &mut HashMap<String, String>,
) -> Result<(), AppError> {
    if !creds.is_empty() || is_platform_host(config, url) {
        headers.retain(|k, _| !k.trim().eq_ignore_ascii_case(HEADER));
    }
    for cred in creds {
        if let Some(v) = header_value(config, cred).await? {
            headers.insert(HEADER.to_string(), v);
        }
    }
    Ok(())
}

/// Whether `url` lands on the host of any platform credential. Unparseable
/// counts as yes: stripping is the safe side.
fn is_platform_host(config: &Config, url: &str) -> bool {
    let Some(host) = url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
    else {
        return true;
    };
    config.platform_credentials.iter().any(|c| c.host == host)
}

/// An ID token for `audience` with at least [`REFRESH_MARGIN`] left.
async fn id_token(metadata_url: &str, audience: &str) -> Result<String, String> {
    let key = (metadata_url.to_string(), audience.to_string());
    let mut cache = CACHE.lock().await;
    if let Some(c) = cache.get(&key)
        && Instant::now() < c.refresh_at
    {
        return Ok(c.token.clone());
    }
    let fresh = fetch(metadata_url, audience).await?;
    let token = fresh.token.clone();
    cache.insert(key, fresh);
    Ok(token)
}

async fn fetch(metadata_url: &str, audience: &str) -> Result<Cached, String> {
    let url = format!(
        "{}{IDENTITY_PATH}?audience={}&format=full",
        metadata_url.trim_end_matches('/'),
        urlencoding::encode(audience)
    );
    let resp = HTTP
        .get(&url)
        .header("Metadata-Flavor", "Google")
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|e| format!("metadata server: {e}"))?;
    let token = resp
        .text()
        .await
        .map_err(|e| format!("metadata server: {e}"))?
        .trim()
        .to_string();
    let exp = jwt_exp(&token)
        .ok_or_else(|| "the metadata server did not return a signed ID token".to_string())?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let lifetime = Duration::from_secs(exp.saturating_sub(now));
    tracing::debug!(
        audience,
        expires_in = lifetime.as_secs(),
        "fetched Cloud Run IAM ID token"
    );
    Ok(Cached {
        token,
        refresh_at: Instant::now() + lifetime.saturating_sub(REFRESH_MARGIN),
    })
}

/// The `exp` claim of a compact JWS, unverified: we only need to know when to
/// fetch the next one. `None` for anything that is not three base64url parts
/// with a numeric `exp` — an HTML error page, an empty body.
fn jwt_exp(token: &str) -> Option<u64> {
    use base64::Engine;
    let mut parts = token.split('.');
    let (_, payload, _, None) = (parts.next()?, parts.next()?, parts.next()?, parts.next()) else {
        return None;
    };
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    claims.get("exp")?.as_u64()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::{Router, extract::Query, http::HeaderMap, http::StatusCode, routing::get};
    use base64::Engine;

    fn jwt(aud: &str, n: usize, exp: u64) -> String {
        let b = |v: serde_json::Value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string())
        };
        format!(
            "{}.{}.sig",
            b(serde_json::json!({ "alg": "RS256" })),
            b(serde_json::json!({ "aud": aud, "n": n, "exp": exp }))
        )
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// A metadata server handing out ID tokens that expire `lifetime` from
    /// now, refusing requests without `Metadata-Flavor` like the real one.
    async fn fake_metadata(lifetime: u64) -> (String, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let app = Router::new().route(
            IDENTITY_PATH,
            get(
                move |headers: HeaderMap, Query(q): Query<HashMap<String, String>>| {
                    let counter = counter.clone();
                    async move {
                        if headers.get("Metadata-Flavor").map(|v| v.as_bytes()) != Some(b"Google") {
                            return Err(StatusCode::FORBIDDEN);
                        }
                        let aud = q.get("audience").cloned().unwrap_or_default();
                        let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                        Ok(jwt(&aud, n, now() + lifetime))
                    }
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{addr}"), calls)
    }

    fn claims(header: &str) -> serde_json::Value {
        let token = header.strip_prefix("Bearer ").expect("bearer");
        let payload = token.split('.').nth(1).unwrap();
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn cred(audience: Option<&str>) -> PlatformCredential {
        PlatformCredential {
            secret_name: "whatsapp_gateway_key".into(),
            host: "whatsapp-mcp.example".into(),
            value: "k".into(),
            template: "whatsapp".into(),
            iam_audience: audience.map(str::to_string),
        }
    }

    fn config(metadata: &str) -> Config {
        let mut cfg = crate::config::tests::empty_test_config();
        cfg.gcp_metadata_url = metadata.to_string();
        cfg
    }

    #[tokio::test]
    async fn token_carries_the_audience_and_is_cached() {
        let (url, calls) = fake_metadata(3600).await;
        let cfg = config(&url);
        let c = cred(Some("https://whatsapp-mcp.example"));
        let a = header_value(&cfg, &c).await.unwrap().unwrap();
        let b = header_value(&cfg, &c).await.unwrap().unwrap();
        assert_eq!(a, b);
        assert_eq!(claims(&a)["aud"], "https://whatsapp-mcp.example");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_token_close_to_expiry_is_refreshed() {
        // 60s left is already inside the 5-minute margin.
        let (url, calls) = fake_metadata(60).await;
        let cfg = config(&url);
        let c = cred(Some("https://whatsapp-mcp.example"));
        let a = header_value(&cfg, &c).await.unwrap().unwrap();
        let b = header_value(&cfg, &c).await.unwrap().unwrap();
        assert_eq!(claims(&a)["n"], 1);
        assert_eq!(claims(&b)["n"], 2);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn no_audience_fetches_nothing() {
        let (url, calls) = fake_metadata(3600).await;
        assert!(
            header_value(&config(&url), &cred(None))
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn an_unreachable_metadata_server_is_a_clear_error() {
        let err = header_value(
            &config("http://127.0.0.1:9"),
            &cred(Some("https://whatsapp-mcp.example")),
        )
        .await
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("Google ID token"), "{msg}");
        assert!(msg.contains("not sent"), "{msg}");
    }

    #[tokio::test]
    async fn apply_replaces_a_caller_supplied_header_and_strips_it_when_off() {
        let (url, _) = fake_metadata(3600).await;
        let mut cfg = config(&url);
        let on = cred(Some("https://whatsapp-mcp.example"));
        cfg.platform_credentials = vec![cred(None)];
        let gw = "https://whatsapp-mcp.example/mcp";

        let mut h = HashMap::from([
            (
                "X-Serverless-Authorization".to_string(),
                "Bearer forged".to_string(),
            ),
            ("Authorization".to_string(), "Bearer session".to_string()),
        ]);
        apply(&cfg, &[&on], gw, &mut h).await.unwrap();
        assert_eq!(h.len(), 2);
        assert_eq!(h["Authorization"], "Bearer session");
        assert_eq!(claims(&h[HEADER])["aud"], "https://whatsapp-mcp.example");

        // IAM off on this gateway: nothing of ours, and the forged one goes.
        let mut h = HashMap::from([(
            "x-serverless-authorization".to_string(),
            "Bearer forged".to_string(),
        )]);
        apply(&cfg, &[&cred(None)], gw, &mut h).await.unwrap();
        assert!(h.is_empty());
        // No platform key on the request, but still the gateway's host.
        let mut h = HashMap::from([(
            "X-SERVERLESS-AUTHORIZATION".to_string(),
            "Bearer forged".to_string(),
        )]);
        apply(&cfg, &[], "https://WhatsApp-MCP.example:443/x", &mut h)
            .await
            .unwrap();
        assert!(h.is_empty());

        // A tenant's own Cloud Run service keeps the header it set.
        let mut h = HashMap::from([(
            "X-Serverless-Authorization".to_string(),
            "Bearer theirs".to_string(),
        )]);
        apply(&cfg, &[], "https://svc-abc.a.run.app/x", &mut h)
            .await
            .unwrap();
        assert_eq!(h["X-Serverless-Authorization"], "Bearer theirs");
    }

    #[test]
    fn jwt_exp_reads_only_well_formed_tokens() {
        assert_eq!(jwt_exp(&jwt("a", 1, 42)), Some(42));
        assert_eq!(jwt_exp(""), None);
        assert_eq!(jwt_exp("<html>oops</html>"), None);
        assert_eq!(jwt_exp("a.b"), None);
        assert_eq!(jwt_exp("a.b.c.d"), None);
    }
}
