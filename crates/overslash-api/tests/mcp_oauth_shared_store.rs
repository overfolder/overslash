//! The MCP OAuth AS across replicas (#927).
//!
//! Prod runs several API instances, and the authorize → consent → token steps
//! of one flow land on whichever one the load balancer picks. These tests start
//! two API servers on one Postgres whose OAuth AS stores share one Valkey —
//! two replicas, in other words — and walk a flow back and forth between them.
//!
//! They need a real Valkey, so they run only where `REDIS_URL` points at one
//! (CI, `make local-db`) and skip otherwise, like the session-cache test.

use std::time::Duration;

use crate::common;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use overslash_api::services::oauth_as::{AuthCodeRecord, AuthCodeStore, PendingAuthorizeStore};
use reqwest::StatusCode;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// A fresh connection to the test Valkey — a distinct connection per call, so
/// two stores built from two calls share nothing but the server.
async fn valkey() -> Option<redis::aio::ConnectionManager> {
    let Ok(url) = std::env::var("REDIS_URL") else {
        eprintln!("REDIS_URL unset; skipping");
        return None;
    };
    let client = redis::Client::open(url.as_str()).expect("valid REDIS_URL");
    Some(
        client
            .get_connection_manager()
            .await
            .expect("REDIS_URL reachable"),
    )
}

/// One "replica": an API server whose OAuth stores live in the shared Valkey.
async fn replica(
    pool: sqlx::PgPool,
    codes: AuthCodeStore,
    pending: PendingAuthorizeStore,
) -> String {
    common::start_api_with_dev_auth_and_oauth_stores(pool, codes, pending)
        .await
        .0
}

fn pkce() -> (String, String) {
    let verifier = URL_SAFE_NO_PAD.encode(Uuid::new_v4().as_bytes().repeat(2));
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

/// Everything the flow needs that was set up before `/oauth/authorize`.
struct Client {
    http: reqwest::Client,
    client_id: String,
    redirect: String,
    verifier: String,
    challenge: String,
    session_cookie: String,
}

async fn register_and_sign_in(base: &str) -> Client {
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let redirect = "http://127.0.0.1:9997/callback".to_string();
    let resp = http
        .post(format!("{base}/oauth/register"))
        .json(&json!({
            "client_name": "replica-test",
            "redirect_uris": [redirect],
            "token_endpoint_auth_method": "none",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let client_id = resp.json::<Value>().await.unwrap()["client_id"]
        .as_str()
        .unwrap()
        .to_string();

    let login = http
        .get(format!("{base}/auth/dev/token"))
        .send()
        .await
        .unwrap();
    let session_cookie = login
        .headers()
        .get_all("set-cookie")
        .iter()
        .find_map(|v| {
            v.to_str()
                .ok()
                .filter(|s| s.starts_with("__Host-oss_session="))
        })
        .and_then(|c| c.split(';').next())
        .expect("dev login sets a session cookie")
        .to_string();

    let (verifier, challenge) = pkce();
    Client {
        http,
        client_id,
        redirect,
        verifier,
        challenge,
        session_cookie,
    }
}

impl Client {
    /// `GET /oauth/authorize` on `base`; returns the parked `request_id`.
    async fn authorize(&self, base: &str) -> String {
        let url = format!(
            "{base}/oauth/authorize?response_type=code&client_id={}\
             &redirect_uri={}&code_challenge={}&code_challenge_method=S256&scope=mcp&state=st",
            urlencoding::encode(&self.client_id),
            urlencoding::encode(&self.redirect),
            urlencoding::encode(&self.challenge),
        );
        let resp = self
            .http
            .get(&url)
            .header("cookie", &self.session_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let loc = resp.headers()[reqwest::header::LOCATION].to_str().unwrap();
        assert!(
            loc.contains("/oauth/consent"),
            "expected consent, got {loc}"
        );
        let id = loc
            .split(&['?', '&'][..])
            .find_map(|p| p.strip_prefix("request_id="))
            .expect("consent redirect carries request_id");
        urlencoding::decode(id).unwrap().into_owned()
    }

    async fn consent_context(&self, base: &str, request_id: &str) -> reqwest::Response {
        self.http
            .get(format!(
                "{base}/v1/oauth/consent/{}",
                urlencoding::encode(request_id)
            ))
            .header("cookie", &self.session_cookie)
            .send()
            .await
            .unwrap()
    }

    async fn finish(&self, base: &str, request_id: &str) -> reqwest::Response {
        self.http
            .post(format!(
                "{base}/v1/oauth/consent/{}/finish",
                urlencoding::encode(request_id)
            ))
            .header("cookie", &self.session_cookie)
            .json(&json!({
                "mode": "new",
                "agent_name": format!("replica-agent-{}", Uuid::new_v4().simple()),
                "inherit_permissions": false,
                "group_names": [],
            }))
            .send()
            .await
            .unwrap()
    }

    /// Finish consent on `base` and pull the auth code out of the redirect.
    async fn finish_for_code(&self, base: &str, request_id: &str) -> String {
        let resp = self.finish(base, request_id).await;
        assert_eq!(resp.status(), StatusCode::OK, "consent finish");
        let body: Value = resp.json().await.unwrap();
        let loc = body["redirect_uri"].as_str().unwrap();
        assert!(loc.starts_with(&self.redirect));
        let code = loc
            .split(&['?', '&'][..])
            .find_map(|p| p.strip_prefix("code="))
            .expect("redirect carries code");
        urlencoding::decode(code).unwrap().into_owned()
    }

    async fn redeem(&self, base: &str, code: &str) -> reqwest::Response {
        self.http
            .post(format!("{base}/oauth/token"))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", self.redirect.as_str()),
                ("client_id", self.client_id.as_str()),
                ("code_verifier", self.verifier.as_str()),
            ])
            .send()
            .await
            .unwrap()
    }
}

async fn error_code(resp: reqwest::Response) -> String {
    let body: Value = resp.json().await.unwrap();
    body["error"].as_str().unwrap_or_default().to_string()
}

/// Every step of the flow on the replica that did *not* perform the previous
/// one: authorize on A, consent on B, token on A. With per-process stores this
/// fails at the consent step with "authorization request expired".
#[tokio::test]
async fn a_flow_completes_when_every_step_lands_on_another_replica() {
    let (Some(conn_a), Some(conn_b)) = (valkey().await, valkey().await) else {
        return;
    };
    let pool = common::test_pool().await;
    let a = replica(
        pool.clone(),
        AuthCodeStore::redis(conn_a.clone()),
        PendingAuthorizeStore::redis(conn_a),
    )
    .await;
    let b = replica(
        pool,
        AuthCodeStore::redis(conn_b.clone()),
        PendingAuthorizeStore::redis(conn_b),
    )
    .await;

    let c = register_and_sign_in(&a).await;
    let request_id = c.authorize(&a).await;

    // The consent screen renders from B, twice — a peek must not consume.
    for _ in 0..2 {
        let ctx = c.consent_context(&b, &request_id).await;
        assert_eq!(ctx.status(), StatusCode::OK, "consent context on B");
    }

    let code = c.finish_for_code(&b, &request_id).await;
    // The consent request is single-use across replicas as well.
    let again = c.finish(&a, &request_id).await;
    assert_eq!(again.status(), StatusCode::BAD_REQUEST);

    let tok = c.redeem(&a, &code).await;
    assert_eq!(tok.status(), StatusCode::OK, "token exchange on A");
    let tok: Value = tok.json().await.unwrap();
    assert_eq!(tok["token_type"], "Bearer");
    assert!(tok["access_token"].as_str().unwrap().len() > 20);
}

/// A code redeemed on one replica is gone on the other.
#[tokio::test]
async fn an_auth_code_redeems_once_across_replicas() {
    let (Some(conn_a), Some(conn_b)) = (valkey().await, valkey().await) else {
        return;
    };
    let pool = common::test_pool().await;
    let a = replica(
        pool.clone(),
        AuthCodeStore::redis(conn_a.clone()),
        PendingAuthorizeStore::redis(conn_a),
    )
    .await;
    let b = replica(
        pool,
        AuthCodeStore::redis(conn_b.clone()),
        PendingAuthorizeStore::redis(conn_b),
    )
    .await;

    let c = register_and_sign_in(&a).await;
    let request_id = c.authorize(&a).await;
    let code = c.finish_for_code(&a, &request_id).await;

    assert_eq!(c.redeem(&b, &code).await.status(), StatusCode::OK);
    let replay = c.redeem(&a, &code).await;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    assert_eq!(error_code(replay).await, "invalid_grant");
    let replay = c.redeem(&b, &code).await;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    assert_eq!(error_code(replay).await, "invalid_grant");
}

/// Replicas racing to redeem the same code: exactly one wins. This is the
/// property `GETDEL` buys over a `GET` followed by a `DEL`.
#[tokio::test]
async fn concurrent_takes_on_separate_connections_yield_one_winner() {
    let mut conns = Vec::new();
    for _ in 0..4 {
        let Some(c) = valkey().await else { return };
        conns.push(AuthCodeStore::redis(c));
    }
    for _ in 0..10 {
        let code = format!("race-{}", Uuid::new_v4());
        conns[0]
            .insert(
                code.clone(),
                AuthCodeRecord {
                    client_id: "c".into(),
                    identity_id: Uuid::new_v4(),
                    org_id: Uuid::new_v4(),
                    email: "e@example.com".into(),
                    redirect_uri: "http://127.0.0.1/cb".into(),
                    code_challenge: "x".into(),
                },
            )
            .await
            .unwrap();
        let takes = conns.iter().flat_map(|store| {
            let code = code.clone();
            (0..4).map(move |_| {
                let store = store.clone();
                let code = code.clone();
                tokio::spawn(async move { store.take(&code).await.unwrap() })
            })
        });
        let mut winners = 0;
        for t in takes.collect::<Vec<_>>() {
            if t.await.unwrap().is_some() {
                winners += 1;
            }
        }
        assert_eq!(winners, 1, "exactly one replica may redeem a code");
    }
}

/// A consent request parked on A past its TTL is rejected on B.
#[tokio::test]
async fn an_expired_consent_request_is_rejected_on_another_replica() {
    let (Some(conn_a), Some(conn_b)) = (valkey().await, valkey().await) else {
        return;
    };
    let pool = common::test_pool().await;
    // The writer's TTL is what Valkey enforces, so only A's needs shortening.
    let a = replica(
        pool.clone(),
        AuthCodeStore::redis(conn_a.clone()),
        PendingAuthorizeStore::redis(conn_a).with_ttl(Duration::from_millis(300)),
    )
    .await;
    let b = replica(
        pool,
        AuthCodeStore::redis(conn_b.clone()),
        PendingAuthorizeStore::redis(conn_b),
    )
    .await;

    let c = register_and_sign_in(&a).await;
    let request_id = c.authorize(&a).await;
    tokio::time::sleep(Duration::from_millis(800)).await;

    let ctx = c.consent_context(&b, &request_id).await;
    assert_eq!(ctx.status(), StatusCode::NOT_FOUND);
    let finish = c.finish(&b, &request_id).await;
    assert_eq!(finish.status(), StatusCode::BAD_REQUEST);
    let body: Value = finish.json().await.unwrap();
    assert!(
        body.to_string().contains("authorization request expired"),
        "unexpected body: {body}"
    );
}

/// An auth code minted on B past its TTL does not redeem on A.
#[tokio::test]
async fn an_expired_auth_code_is_rejected_on_another_replica() {
    let (Some(conn_a), Some(conn_b)) = (valkey().await, valkey().await) else {
        return;
    };
    let pool = common::test_pool().await;
    let a = replica(
        pool.clone(),
        AuthCodeStore::redis(conn_a.clone()),
        PendingAuthorizeStore::redis(conn_a),
    )
    .await;
    let b = replica(
        pool,
        AuthCodeStore::redis(conn_b.clone()).with_ttl(Duration::from_millis(300)),
        PendingAuthorizeStore::redis(conn_b),
    )
    .await;

    let c = register_and_sign_in(&a).await;
    let request_id = c.authorize(&a).await;
    let code = c.finish_for_code(&b, &request_id).await;
    tokio::time::sleep(Duration::from_millis(800)).await;

    let resp = c.redeem(&a, &code).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(error_code(resp).await, "invalid_grant");
}
