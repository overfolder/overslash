//! Integration tests: full API flows against real Postgres + in-process mock target.
// Test setup requires dynamic SQL for provider endpoint overrides and DB seeding.
#![allow(clippy::disallowed_methods)]

use crate::common;

use std::net::SocketAddr;

use std::sync::Arc;

use reqwest::Client;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::net::TcpListener;
use uuid::Uuid;

/// Start the Overslash API server in-process on a random port.
async fn start_api(pool: PgPool) -> (SocketAddr, Client) {
    // Bind first so `public_url` reflects the real port — MCP loopback calls
    // use `public_url` as the base and would fail against a wrong address.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let config = overslash_api::config::Config {
        google_directory: Default::default(),
        gcp_metadata_url: "http://metadata.google.internal".into(),
        call_result_max_bytes: 1024 * 1024,
        async_execution: Default::default(),
        staged_uploads: Default::default(),
        call_stream_idle_timeout_ms: 30_000,
        call_timeout_max_ms: 110_000,
        call_timeout_ms: 30_000,
        host: "127.0.0.1".into(),
        port: 0,
        database_url: String::new(), // unused, we pass pool directly
        db_max_connections: 5,
        db_min_connections: 1,
        db_acquire_timeout_secs: 10,
        events_stream_max_connection_secs: 30,
        live_map_enabled: false,
        db_background_max_connections: 2,
        secrets_encryption_key: "ab".repeat(32),
        secrets_encryption_key_previous: None,
        secrets_encryption_key_active_id: 1,
        secrets_encryption_key_previous_id: 0,
        signing_key: "cd".repeat(32),
        approval_expiry_secs: 1800,
        execution_pending_ttl_secs: 900,
        execution_replay_timeout_secs: 30,
        sweep_grace_secs: 60,
        services_dir: "services".into(),
        google_auth_client_id: None,
        google_auth_client_secret: None,
        github_auth_client_id: None,
        github_auth_client_secret: None,
        public_url: format!("http://{addr}"),
        dev_auth_enabled: false,
        magic_link_enabled: true,
        admin_step_up_max_age_secs: 3600,
        admin_step_up_callback_time_providers: vec!["github".into()],
        max_response_body_bytes: 5_242_880,
        audit_response_body_max_bytes: 65_536,
        filter_timeout_ms: 2000,
        download_token_ttl_secs: 900,
        upload_token_ttl_secs: 900,
        upload_max_bytes: 100 * 1024 * 1024,
        dashboard_url: "/".into(),
        dashboard_origin: "*localhost*".into(),
        mcp_extra_origins: String::new(),
        redis_url: None,
        redis_auth: Default::default(),
        redis_ca_cert: None,
        resolve_cache_ttl_secs: 300,
        resolve_cache_negative_ttl_secs: 30,
        resolve_cache_scope_ttl_max_secs: 300,
        resolve_cache_timeout_ms: 100,
        resolve_cache_max_entries: 10_000,
        resolve_cache_namespace: None,
        default_rate_limit: 10000,
        default_rate_window_secs: 60,
        ingress_rate_limits: overslash_api::config::IngressRateLimits::disabled(),
        allow_org_creation: true,
        trial_default_duration_days: 30,
        single_org_mode: None,
        app_host_suffix: None,
        api_host_suffix: None,
        session_cookie_domain: None,
        cloud_billing: false,
        stripe_secret_key: None,
        stripe_webhook_secret: None,
        stripe_eur_price_id: None,
        stripe_usd_price_id: None,
        stripe_eur_lookup_key: "overslash_seat_eur".into(),
        stripe_usd_lookup_key: "overslash_seat_usd".into(),
        stripe_api_base: "https://api.stripe.com/v1".into(),
        service_base_overrides: std::collections::HashMap::new(),
        platform_credentials: Vec::new(),
        oversla_sh_base_url: None,
        oversla_sh_api_key: None,
        email_provider: None,
        email_from: None,
        email_reply_to: None,
        email_api_key: None,
        preview_origin_allowlist: None,
        deployment_env: Default::default(),
        connection_return_url_allowed_hosts: Vec::new(),
        trusted_proxies: Default::default(),
        loopback: Default::default(),
    };

    // Build the app with the test pool directly
    let state = overslash_api::AppState {
        db: pool,
        config,
        http_client: reqwest::Client::new(),
        registry: Arc::new(overslash_core::registry::ServiceRegistry::with_builtins()),
        rate_limiter: std::sync::Arc::new(
            overslash_api::services::rate_limit::InMemoryRateLimitStore::new(),
        ),
        rate_limit_cache: std::sync::Arc::new(
            overslash_api::services::rate_limit::RateLimitConfigCache::new(
                std::time::Duration::from_secs(30),
            ),
        ),
        free_unlimited_cache: std::sync::Arc::new(
            overslash_api::services::billing_tier::FreeUnlimitedCache::new(
                std::time::Duration::from_secs(30),
            ),
        ),
        auth_code_store: overslash_api::services::oauth_as::AuthCodeStore::new(),
        pending_authorize_store: overslash_api::services::oauth_as::PendingAuthorizeStore::new(),
        embedder: std::sync::Arc::new(overslash_core::embeddings::DisabledEmbedder),
        embeddings_available: false,
        platform_registry: std::sync::Arc::new(
            overslash_api::services::platform_registry::build_registry(),
        ),
        mailer: std::sync::Arc::new(overslash_core::email::NoopMailer),
        event_bus: overslash_api::services::events::EventBus::new(),
        resolve_cache: overslash_api::services::resolve_cache::in_memory(10_000),
        session_cache: overslash_api::services::user_sessions::cache::in_memory(),
        test_resources: None,
        background_db: None,
    };

    let app = axum::Router::new()
        .merge(overslash_api::routes::health::router())
        .merge(overslash_api::routes::orgs::router())
        .merge(overslash_api::routes::identities::router())
        .merge(overslash_api::routes::api_keys::router())
        .merge(overslash_api::routes::secrets::router())
        .merge(overslash_api::routes::permissions::router())
        .merge(overslash_api::routes::actions::router())
        .merge(overslash_api::routes::approvals::router())
        .merge(overslash_api::routes::audit::router())
        .merge(overslash_api::routes::webhooks::router())
        .merge(overslash_api::routes::services::router())
        .merge(overslash_api::routes::templates::router())
        .merge(overslash_api::routes::connections::router())
        .merge(overslash_api::routes::byoc_credentials::router())
        .merge(overslash_api::routes::mcp::router())
        .with_state(state);

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (addr, Client::new())
}

/// Start the mock target in-process on a random port.
/// Includes: echo, webhook receiver, and mock OAuth token endpoint.
async fn start_mock() -> SocketAddr {
    use axum::{
        Form, Json, Router,
        body::Bytes,
        extract::State,
        http::HeaderMap,
        routing::{get, post},
    };
    use std::sync::Arc;
    use tokio::sync::Mutex;

    #[derive(Default)]
    struct MockState {
        webhooks: Vec<Value>,
        webhook_headers: Vec<Value>,
    }

    type S = Arc<Mutex<MockState>>;

    async fn echo(uri: axum::http::Uri, headers: HeaderMap, body: Bytes) -> Json<Value> {
        let h: serde_json::Map<String, Value> = headers
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), json!(v.to_str().unwrap_or(""))))
            .collect();
        Json(json!({
            "headers": h,
            "body": String::from_utf8_lossy(&body).to_string(),
            "uri": uri.to_string(),
        }))
    }

    async fn receive_webhook(
        State(s): State<S>,
        headers: HeaderMap,
        Json(p): Json<Value>,
    ) -> axum::response::Response {
        use axum::response::IntoResponse;
        // Pass the endpoint-ownership handshake; record events only.
        if let Some(echo) = overslash_fakes::openapi::verification_echo(&p) {
            return echo.into_response();
        }
        let h: serde_json::Map<String, Value> = headers
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), json!(v.to_str().unwrap_or(""))))
            .collect();
        let mut state = s.lock().await;
        state.webhooks.push(p);
        state.webhook_headers.push(json!(h));
        "ok".into_response()
    }

    async fn list_webhooks(State(s): State<S>) -> Json<Value> {
        let state = s.lock().await;
        Json(json!({
            "webhooks": state.webhooks.clone(),
            "headers": state.webhook_headers.clone(),
        }))
    }

    // Mock OAuth token endpoint — returns fake tokens for any code/refresh_token
    async fn oauth_token(Form(params): Form<Vec<(String, String)>>) -> Json<Value> {
        let grant_type = params
            .iter()
            .find(|(k, _)| k == "grant_type")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");

        match grant_type {
            "authorization_code" => {
                let code = params
                    .iter()
                    .find(|(k, _)| k == "code")
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("unknown");
                Json(json!({
                    "access_token": format!("mock_access_{code}"),
                    "refresh_token": format!("mock_refresh_{code}"),
                    "expires_in": 3600,
                    "token_type": "Bearer",
                }))
            }
            "refresh_token" => Json(json!({
                "access_token": "mock_refreshed_access_token",
                "refresh_token": "mock_refreshed_refresh_token",
                "expires_in": 3600,
                "token_type": "Bearer",
            })),
            _ => Json(json!({"error": "unsupported_grant_type"})),
        }
    }

    // Returns the requested status code — lets tests exercise upstream
    // 4xx/5xx responses (e.g. the `is_error` / `upstream_error` paths).
    async fn status_code(
        axum::extract::Path(code): axum::extract::Path<u16>,
    ) -> (axum::http::StatusCode, &'static str) {
        (
            axum::http::StatusCode::from_u16(code).unwrap_or(axum::http::StatusCode::IM_A_TEAPOT),
            "upstream says no",
        )
    }

    // Returns a body containing a raw NUL byte — Postgres rejects  
    // inside jsonb strings, so this exercises the audit response-body
    // sanitizer (an unsanitized body would silently drop the audit row).
    async fn nul_body() -> impl axum::response::IntoResponse {
        (
            [(axum::http::header::CONTENT_TYPE, "text/plain")],
            b"a\x00b".to_vec(),
        )
    }

    let state: S = Arc::new(Mutex::new(MockState::default()));
    let app = Router::new()
        .route("/echo", get(echo).post(echo).put(echo).delete(echo))
        .route(
            "/status/{code}",
            get(status_code).post(status_code).put(status_code),
        )
        .route("/nul", get(nul_body))
        .route("/webhooks/receive", post(receive_webhook))
        .route("/webhooks/received", get(list_webhooks))
        .route("/oauth/token", post(oauth_token))
        .fallback(echo)
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

/// Helper: create org + identity + api key.
/// Returns (api_base_url, agent_key, org_id, identity_id, admin_key).
/// `admin_key` is an org-scoped (no-identity) key suitable for resolving
/// approvals — agents are not allowed to resolve their own.
async fn setup(pool: PgPool) -> (String, String, Uuid, Uuid, String) {
    let (api_addr, client) = start_api(pool).await;
    let base = format!("http://{api_addr}");

    // Create org
    let org: Value = client
        .post(format!("{base}/v1/orgs"))
        .json(&json!({"name": "TestOrg", "slug": format!("test-{}", Uuid::new_v4())}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let org_id: Uuid = org["id"].as_str().unwrap().parse().unwrap();

    // Create API key (org-level bootstrap)
    let raw_key = org["api_key"].as_str().unwrap().to_string();

    // Create user identity (agents require a parent)
    let user: Value = client
        .post(format!("{base}/v1/identities"))
        .header("Authorization", format!("Bearer {raw_key}"))
        .json(&json!({"name": "test-user", "kind": "user"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let user_id = user["id"].as_str().unwrap();

    // Create agent identity under user
    let ident: Value = client
        .post(format!("{base}/v1/identities"))
        .header("Authorization", format!("Bearer {raw_key}"))
        .json(&json!({"name": "test-agent", "kind": "agent", "parent_id": user_id}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ident_id: Uuid = ident["id"].as_str().unwrap().parse().unwrap();

    // Disable auto-call-on-approve so the suite's manual `/call` tests
    // continue to win the execution claim. The universal default (true)
    // would race the manual call with a background auto-call after every
    // `/resolve`. New auto-call coverage lives in `auto_call_on_approve.rs`
    // and re-enables it explicitly.
    client
        .patch(format!(
            "{base}/v1/identities/{ident_id}/auto-call-on-approve"
        ))
        .header("Authorization", format!("Bearer {raw_key}"))
        .json(&json!({"enabled": false}))
        .send()
        .await
        .unwrap();

    // Create identity-bound API key
    let agent_key: Value = client
        .post(format!("{base}/v1/api-keys"))
        .header("Authorization", format!("Bearer {raw_key}"))
        .json(&json!({"org_id": org_id, "identity_id": ident_id, "name": "agent"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let agent_raw = agent_key["key"].as_str().unwrap().to_string();

    (base, agent_raw, org_id, ident_id, raw_key)
}

fn auth(key: &str) -> (&'static str, String) {
    ("Authorization", format!("Bearer {key}"))
}

// ============================================================================
// Tests
// ============================================================================

#[tokio::test]
async fn test_whoami_returns_caller_identity_for_bearer_key() {
    // /v1/whoami is the Bearer-friendly self-introspection endpoint that
    // `mcp setup` uses to discover its own identity_id (so it can supply
    // parent_id when creating an agent). The dashboard's /auth/me* paths
    // are session-cookie-only and unusable from a CLI.
    let pool = common::test_pool().await;
    let (base, agent_key, org_id, ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    // Calling with the agent-bound key should report that agent identity.
    let resp: Value = client
        .get(format!("{base}/v1/whoami"))
        .header(auth(&agent_key).0, auth(&agent_key).1)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resp["org_id"].as_str().unwrap(), org_id.to_string());
    assert_eq!(resp["identity_id"].as_str().unwrap(), ident_id.to_string());
    assert_eq!(resp["kind"], "agent");
    // The agent was created under a user, so parent_id is present and not null.
    assert!(resp["parent_id"].is_string(), "parent_id={:?}", resp);

    // The org bootstrap key is identity-bound to the freshly-minted admin user.
    let admin_resp: Value = client
        .get(format!("{base}/v1/whoami"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(admin_resp["org_id"].as_str().unwrap(), org_id.to_string());
    assert_eq!(admin_resp["kind"], "user");

    // Unauthenticated request is rejected.
    let unauth = client
        .get(format!("{base}/v1/whoami"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);
}

#[tokio::test]
async fn test_happy_path_call_with_permission() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    // Store secret
    let resp = client
        .put(format!("{base}/v1/secrets/my_token"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"value": "secret-value-123"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Create permission rule
    let resp = client
        .post(format!("{base}/v1/permissions"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({
            "identity_id": ident_id,
            "action_pattern": "http:**",
            "effect": "allow"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Execute action — should auto-approve
    let resp = client.post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "POST",
            "url": format!("http://{mock_addr}/echo"),
            "headers": {"Content-Type": "application/json"},
            "body": "{\"test\":true}",
            "secrets": [{"name": "my_token", "inject_as": "header", "header_name": "X-Token", "prefix": "tok_"}]
        }))
        .send().await.unwrap();
    assert_eq!(resp.status(), 200);

    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "called");

    // Verify secret injection in echo response. The gateway scrubs the
    // injected value back out of what it returns, so the prefix survives and
    // the secret reads as the marker (this mock keeps no request log).
    let echo_body: Value = serde_json::from_str(body["result"]["body"].as_str().unwrap()).unwrap();
    assert_eq!(echo_body["headers"]["x-token"], "tok_[REDACTED]");
    assert!(!body.to_string().contains("secret-value-123"), "{body}");
}

/// An upstream 4xx/5xx still executes (gateway 200, `status: "called"`) but
/// must be flagged: `is_error: true` on the response envelope, the
/// normalized `detail.is_error` on the `action.executed` audit row, and the
/// `/v1/audit?is_error=` filter splitting failures from successes.
#[tokio::test]
async fn test_upstream_http_error_flagged_in_envelope_and_audit() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    let resp = client
        .post(format!("{base}/v1/permissions"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({
            "identity_id": ident_id,
            "action_pattern": "http:**",
            "effect": "allow"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Upstream 500 — executed, mirrored on the result, flagged on the envelope.
    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "GET",
            "url": format!("http://{mock_addr}/status/500"),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "called");
    assert_eq!(body["is_error"], true);
    assert_eq!(body["result"]["status_code"], 500);

    // Success for contrast — `is_error: false`.
    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "GET",
            "url": format!("http://{mock_addr}/echo"),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "called");
    assert_eq!(body["is_error"], false);

    // Audit rows carry the normalized flag.
    let audit: Vec<Value> = client
        .get(format!("{base}/v1/audit?action=action.executed"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let failed = audit
        .iter()
        .find(|e| e["detail"]["status_code"] == 500)
        .expect("failed execution audit row");
    assert_eq!(failed["detail"]["is_error"], true);
    let succeeded = audit
        .iter()
        .find(|e| e["detail"]["status_code"] == 200)
        .expect("successful execution audit row");
    assert_eq!(succeeded["detail"]["is_error"], false);

    // `is_error=` filter splits the two; rows without the flag match neither.
    let errors: Vec<Value> = client
        .get(format!("{base}/v1/audit?is_error=true"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!errors.is_empty());
    assert!(errors.iter().all(|e| e["detail"]["is_error"] == true));
    assert!(errors.iter().any(|e| e["detail"]["status_code"] == 500));

    let successes: Vec<Value> = client
        .get(format!("{base}/v1/audit?is_error=false"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!successes.is_empty());
    assert!(successes.iter().all(|e| e["detail"]["is_error"] == false));
    assert!(successes.iter().any(|e| e["detail"]["status_code"] == 200));
}

/// `GET/PATCH /v1/orgs/{id}/audit-settings`: default `off`, round-trips
/// every valid mode, rejects unknown modes at the boundary (400), and
/// enforces admin + same-org access.
#[tokio::test]
async fn test_audit_settings_endpoint() {
    let pool = common::test_pool().await;
    let (base, key, org_id, _ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    // Default is off.
    let settings: Value = client
        .get(format!("{base}/v1/orgs/{org_id}/audit-settings"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(settings["response_body_mode"], "off");

    // Round-trip every valid mode.
    for mode in ["errors_only", "all", "off"] {
        let updated: Value = client
            .patch(format!("{base}/v1/orgs/{org_id}/audit-settings"))
            .header(auth(&admin_key).0, auth(&admin_key).1)
            .json(&json!({"response_body_mode": mode}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(updated["response_body_mode"], mode);

        let settings: Value = client
            .get(format!("{base}/v1/orgs/{org_id}/audit-settings"))
            .header(auth(&admin_key).0, auth(&admin_key).1)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(settings["response_body_mode"], mode);
    }

    // Unknown mode is rejected at the boundary, not by the DB CHECK.
    let resp = client
        .patch(format!("{base}/v1/orgs/{org_id}/audit-settings"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({"response_body_mode": "everything"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    // Agent-bound keys are not admins.
    let resp = client
        .patch(format!("{base}/v1/orgs/{org_id}/audit-settings"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"response_body_mode": "all"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);

    // Cross-org id is rejected.
    let other = Uuid::new_v4();
    let resp = client
        .get(format!("{base}/v1/orgs/{other}/audit-settings"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
}

/// Response-body capture follows the org's `audit_response_body_mode`:
/// `off` stores nothing, `errors_only` stores only upstream-error bodies,
/// `all` stores every body — truncated at the configured cap and with NUL
/// bytes sanitized (Postgres rejects ` ` in jsonb; the row must still
/// be written).
#[tokio::test]
async fn test_audit_response_body_capture_modes() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, org_id, ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    let resp = client
        .post(format!("{base}/v1/permissions"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({
            "identity_id": ident_id,
            "action_pattern": "http:**",
            "effect": "allow"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let call = |url: String| {
        let client = client.clone();
        let base = base.clone();
        let key = key.clone();
        async move {
            let resp = client
                .post(format!("{base}/v1/actions/call"))
                .header(auth(&key).0, auth(&key).1)
                .json(&json!({"service": "http", "method": "GET", "url": url}))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
        }
    };
    let set_mode = |mode: &'static str| {
        let client = client.clone();
        let base = base.clone();
        let admin_key = admin_key.clone();
        async move {
            let resp = client
                .patch(format!("{base}/v1/orgs/{org_id}/audit-settings"))
                .header(auth(&admin_key).0, auth(&admin_key).1)
                .json(&json!({"response_body_mode": mode}))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
        }
    };
    let audit_row = |url_suffix: &'static str| {
        let client = client.clone();
        let base = base.clone();
        let admin_key = admin_key.clone();
        async move {
            let rows: Vec<Value> = client
                .get(format!("{base}/v1/audit?action=action.executed"))
                .header(auth(&admin_key).0, auth(&admin_key).1)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            rows.into_iter()
                .find(|e| {
                    e["detail"]["url"]
                        .as_str()
                        .is_some_and(|u| u.ends_with(url_suffix))
                })
                .unwrap_or_else(|| panic!("no audit row for {url_suffix}"))
        }
    };

    // ── off (default): nothing captured, success or error ──
    call(format!("http://{mock_addr}/echo?phase=off")).await;
    call(format!("http://{mock_addr}/status/500?phase=off")).await;
    assert!(audit_row("/echo?phase=off").await["detail"]["response"].is_null());
    assert!(audit_row("/status/500?phase=off").await["detail"]["response"].is_null());

    // ── errors_only: 200 skipped, 404 captured ──
    set_mode("errors_only").await;
    call(format!("http://{mock_addr}/echo?phase=eo")).await;
    call(format!("http://{mock_addr}/status/404?phase=eo")).await;
    assert!(audit_row("/echo?phase=eo").await["detail"]["response"].is_null());
    let row = audit_row("/status/404?phase=eo").await;
    assert_eq!(row["detail"]["is_error"], true);
    assert_eq!(row["detail"]["response"]["body"], "upstream says no");
    assert_eq!(row["detail"]["response"]["truncated"], false);

    // ── all: success captured too, with content type ──
    set_mode("all").await;
    call(format!("http://{mock_addr}/echo?phase=all")).await;
    let row = audit_row("/echo?phase=all").await;
    assert_eq!(row["detail"]["is_error"], false);
    let body = row["detail"]["response"]["body"].as_str().unwrap();
    assert!(body.contains("phase=all"), "echo body captured: {body}");
    assert_eq!(row["detail"]["response"]["truncated"], false);
    assert!(
        row["detail"]["response"]["content_type"]
            .as_str()
            .unwrap()
            .starts_with("application/json")
    );

    // ── truncation at the configured cap (64 KB in the test config) ──
    let big = "x".repeat(70_000);
    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "POST",
            "url": format!("http://{mock_addr}/echo?phase=big"),
            "body": big,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let row = audit_row("/echo?phase=big").await;
    assert_eq!(row["detail"]["response"]["truncated"], true);
    assert!(row["detail"]["response"]["body"].as_str().unwrap().len() <= 65_536);

    // ── NUL byte in the upstream body: sanitized, row still written ──
    call(format!("http://{mock_addr}/nul?phase=nul")).await;
    let row = audit_row("/nul?phase=nul").await;
    assert_eq!(row["detail"]["response"]["body"], "a\u{FFFD}b");
}

/// A transport-level failure (connection refused here) now writes an
/// `action.executed` audit row with `is_error: true` and a secret-safe
/// `error` summary — regardless of the response-body setting. Before,
/// these failures recorded nothing at all.
#[tokio::test]
async fn test_transport_error_writes_audit_row() {
    let pool = common::test_pool().await;
    let (base, key, _org_id, ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    let resp = client
        .post(format!("{base}/v1/permissions"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({
            "identity_id": ident_id,
            "action_pattern": "http:**",
            "effect": "allow"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Port 1 on loopback refuses connections.
    let target = "http://127.0.0.1:1/unreachable";
    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"service": "http", "method": "GET", "url": target}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 502);

    let rows: Vec<Value> = client
        .get(format!("{base}/v1/audit?action=action.executed"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let row = rows
        .iter()
        .find(|e| e["detail"]["url"] == target)
        .expect("transport-error audit row");
    assert_eq!(row["detail"]["is_error"], true);
    assert!(row["detail"]["status_code"].is_null());
    assert_eq!(row["detail"]["error"]["kind"], "connect");
    // Fixed per-kind message — never reqwest's Display, which can carry
    // the resolved URL (and injected secrets) for other call shapes.
    let msg = row["detail"]["error"]["message"].as_str().unwrap();
    assert_eq!(msg, "could not connect to upstream");

    // The transport-error row rides the existing is_error filter.
    let errors: Vec<Value> = client
        .get(format!("{base}/v1/audit?is_error=true"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(errors.iter().any(|e| e["detail"]["url"] == target));
}

#[tokio::test]
async fn test_approval_flow() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, _ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    // Store secret
    client
        .put(format!("{base}/v1/secrets/tk"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"value": "v"}))
        .send()
        .await
        .unwrap();

    // Execute without permission — should get 202
    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "GET",
            "url": format!("http://{mock_addr}/echo"),
            "secrets": [{"name": "tk", "inject_as": "header", "header_name": "X-Auth"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);

    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "pending_approval");
    let approval_id = body["approval_id"].as_str().unwrap();

    // Regression: `approval_url` must point at the dashboard deep-link page
    // (`/approvals/{id}`), not the old placeholder `/approve/{token}` that
    // agents were suggesting to users and 404'd. It also carries the approval's
    // org as a `?org=` param so the dashboard can switch the recipient into that
    // org before loading the approval (avoids the org-scoped "deleted" 404).
    let approval_url = body["approval_url"].as_str().unwrap();
    assert!(
        approval_url.contains(&format!("/approvals/{approval_id}?org=")),
        "approval_url {approval_url:?} should contain /approvals/{approval_id}?org="
    );
    assert!(
        !approval_url.contains("/approve/"),
        "approval_url {approval_url:?} should not use the legacy /approve/{{token}} path"
    );

    // Regression: `expires_at` on pending_approval must be RFC 3339.
    // The `time` crate's default Display ("2026-04-19 08:16:35 +00:00:00")
    // is not parseable by JavaScript's `new Date(...)` and previously
    // broke the dashboard approvals view.
    let pending_expires = body["expires_at"].as_str().unwrap();
    time::OffsetDateTime::parse(
        pending_expires,
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap_or_else(|e| {
        panic!("pending_approval.expires_at {pending_expires:?} not RFC 3339: {e}")
    });

    // `suggested_tiers` is inlined on the 202 so callers can offer
    // "remember at a broader scope" without a follow-up GET. Matches the
    // same shape as GET /v1/approvals/{id} (see
    // test_approval_response_includes_derived_keys_and_tiers).
    let pending_tiers = body["suggested_tiers"].as_array().unwrap();
    assert!(
        pending_tiers.len() >= 2 && pending_tiers.len() <= 4,
        "pending_approval.suggested_tiers length {} out of 2..=4",
        pending_tiers.len()
    );
    for tier in pending_tiers {
        assert!(!tier["keys"].as_array().unwrap().is_empty());
        assert!(!tier["description"].as_str().unwrap().is_empty());
    }

    // Resolve with allow (admin key, not the agent's own)
    let resp = client
        .post(format!("{base}/v1/approvals/{approval_id}/resolve"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({"resolution": "allow"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let resolved: Value = resp.json().await.unwrap();
    assert_eq!(resolved["status"], "allowed");

    // Regression: ApprovalResponse.{expires_at, created_at} must be RFC 3339.
    for field in ["expires_at", "created_at"] {
        let s = resolved[field].as_str().unwrap();
        time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|e| panic!("ApprovalResponse.{field} {s:?} not RFC 3339: {e}"));
    }

    // /resolve does NOT run the action — it creates a pending execution row.
    // The approval must carry that row on response, status='pending'.
    let execution = &resolved["execution"];
    assert_eq!(execution["status"], "pending");
    assert!(execution["id"].as_str().is_some());

    // Now trigger the replay from the agent side.
    let resp = client
        .post(format!("{base}/v1/approvals/{approval_id}/call"))
        .header(auth(&key).0, auth(&key).1)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let executed: Value = resp.json().await.unwrap();
    assert_eq!(executed["execution"]["status"], "executed");
    assert_eq!(executed["execution"]["triggered_by"], "agent");
    // Replay result is carried inline on the response.
    assert!(
        executed["execution"]["result"]["status_code"]
            .as_u64()
            .is_some()
    );
}

#[tokio::test]
async fn test_allow_remember_creates_rule() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, _ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    client
        .put(format!("{base}/v1/secrets/tk"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"value": "v"}))
        .send()
        .await
        .unwrap();

    // First execute — needs approval
    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "POST",
            "url": format!("http://{mock_addr}/echo"),
            "secrets": [{"name": "tk", "inject_as": "header", "header_name": "X-Auth"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    let approval_id = resp.json::<Value>().await.unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Resolve with allow_remember (admin context). Under the new two-stage
    // model this does NOT create a permission rule yet — it only queues a
    // pending execution. The rule is stored after a successful /execute.
    let resp = client
        .post(format!("{base}/v1/approvals/{approval_id}/resolve"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({"resolution": "allow_remember"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let resolved: Value = resp.json().await.unwrap();
    assert_eq!(resolved["execution"]["status"], "pending");

    // A second top-level execute BEFORE the /execute fires would still 202
    // because no rule exists yet. (We don't assert it here to keep the happy
    // path test focused.) Trigger the pending execution.
    let resp = client
        .post(format!("{base}/v1/approvals/{approval_id}/call"))
        .header(auth(&key).0, auth(&key).1)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.json::<Value>().await.unwrap()["execution"]["status"],
        "executed"
    );

    // Now the rule exists. A second top-level execute auto-approves and
    // runs without creating a new approval.
    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "POST",
            "url": format!("http://{mock_addr}/echo"),
            "secrets": [{"name": "tk", "inject_as": "header", "header_name": "X-Auth"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.json::<Value>().await.unwrap()["status"], "called");
}

#[tokio::test]
async fn test_call_is_at_most_once() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, _ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    client
        .put(format!("{base}/v1/secrets/tk"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"value": "v"}))
        .send()
        .await
        .unwrap();

    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "GET",
            "url": format!("http://{mock_addr}/echo"),
            "secrets": [{"name": "tk", "inject_as": "header", "header_name": "X-Auth"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    let approval_id = resp.json::<Value>().await.unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .to_string();

    client
        .post(format!("{base}/v1/approvals/{approval_id}/resolve"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({"resolution": "allow"}))
        .send()
        .await
        .unwrap();

    // First /execute succeeds
    let resp = client
        .post(format!("{base}/v1/approvals/{approval_id}/call"))
        .header(auth(&key).0, auth(&key).1)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Second /execute on the same approval: terminal state, 409 conflict.
    let resp = client
        .post(format!("{base}/v1/approvals/{approval_id}/call"))
        .header(auth(&key).0, auth(&key).1)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 409);
}

#[tokio::test]
async fn test_user_cancels_pending_execution_blocks_agent() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, _ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    client
        .put(format!("{base}/v1/secrets/tk"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"value": "v"}))
        .send()
        .await
        .unwrap();

    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "GET",
            "url": format!("http://{mock_addr}/echo"),
            "secrets": [{"name": "tk", "inject_as": "header", "header_name": "X-Auth"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    let approval_id = resp.json::<Value>().await.unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .to_string();

    client
        .post(format!("{base}/v1/approvals/{approval_id}/resolve"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({"resolution": "allow"}))
        .send()
        .await
        .unwrap();

    // User cancels.
    let resp = client
        .post(format!("{base}/v1/approvals/{approval_id}/cancel"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.json::<Value>().await.unwrap()["execution"]["status"],
        "cancelled"
    );

    // Agent's subsequent /execute is rejected; the approval is terminal
    // from the agent's perspective.
    let resp = client
        .post(format!("{base}/v1/approvals/{approval_id}/call"))
        .header(auth(&key).0, auth(&key).1)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 409);
}

#[tokio::test]
async fn test_agent_can_cancel_own_pending_execution() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, _ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    client
        .put(format!("{base}/v1/secrets/tk"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"value": "v"}))
        .send()
        .await
        .unwrap();

    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "GET",
            "url": format!("http://{mock_addr}/echo"),
            "secrets": [{"name": "tk", "inject_as": "header", "header_name": "X-Auth"}]
        }))
        .send()
        .await
        .unwrap();
    let approval_id = resp.json::<Value>().await.unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .to_string();

    client
        .post(format!("{base}/v1/approvals/{approval_id}/resolve"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({"resolution": "allow"}))
        .send()
        .await
        .unwrap();

    // Agent (the requester) can now cancel their own pending execution (200).
    let resp = client
        .post(format!("{base}/v1/approvals/{approval_id}/cancel"))
        .header(auth(&key).0, auth(&key).1)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn test_deny_creates_no_execution_row() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, _ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    client
        .put(format!("{base}/v1/secrets/tk"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"value": "v"}))
        .send()
        .await
        .unwrap();

    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "GET",
            "url": format!("http://{mock_addr}/echo"),
            "secrets": [{"name": "tk", "inject_as": "header", "header_name": "X-Auth"}]
        }))
        .send()
        .await
        .unwrap();
    let approval_id = resp.json::<Value>().await.unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Deny: no execution row should be created.
    let resp = client
        .post(format!("{base}/v1/approvals/{approval_id}/resolve"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({"resolution": "deny"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let resolved: Value = resp.json().await.unwrap();
    assert!(
        resolved.get("execution").is_none() || resolved["execution"].is_null(),
        "denied approvals must not carry an execution row; got {resolved:?}"
    );

    // GET /execution → 404
    let resp = client
        .get(format!("{base}/v1/approvals/{approval_id}/execution"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);

    // /execute → 409 (approval not allowed)
    let resp = client
        .post(format!("{base}/v1/approvals/{approval_id}/call"))
        .header(auth(&key).0, auth(&key).1)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 409);
}

#[tokio::test]
async fn test_allow_remember_failed_call_does_not_create_rule() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, _ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    client
        .put(format!("{base}/v1/secrets/tk"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"value": "v"}))
        .send()
        .await
        .unwrap();

    // Point the stored URL at an unreachable address so /execute fails.
    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "GET",
            "url": "http://127.0.0.1:1/definitely-not-listening",
            "secrets": [{"name": "tk", "inject_as": "header", "header_name": "X-Auth"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    let approval_id = resp.json::<Value>().await.unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .to_string();

    client
        .post(format!("{base}/v1/approvals/{approval_id}/resolve"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({"resolution": "allow_remember"}))
        .send()
        .await
        .unwrap();

    // /execute fails at replay time.
    let resp = client
        .post(format!("{base}/v1/approvals/{approval_id}/call"))
        .header(auth(&key).0, auth(&key).1)
        .send()
        .await
        .unwrap();
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["execution"]["status"], "failed");

    // Second top-level execute hitting the mock should still require approval
    // (the rule wasn't stored because the replay failed).
    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "GET",
            "url": format!("http://{mock_addr}/echo"),
            "secrets": [{"name": "tk", "inject_as": "header", "header_name": "X-Auth"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
}

#[tokio::test]
async fn test_get_execution_endpoint_shape() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, _ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    client
        .put(format!("{base}/v1/secrets/tk"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"value": "v"}))
        .send()
        .await
        .unwrap();

    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "GET",
            "url": format!("http://{mock_addr}/echo"),
            "secrets": [{"name": "tk", "inject_as": "header", "header_name": "X-Auth"}]
        }))
        .send()
        .await
        .unwrap();
    let approval_id = resp.json::<Value>().await.unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Before resolve: no execution row, 404.
    let resp = client
        .get(format!("{base}/v1/approvals/{approval_id}/execution"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);

    // After resolve: pending execution visible.
    client
        .post(format!("{base}/v1/approvals/{approval_id}/resolve"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({"resolution": "allow"}))
        .send()
        .await
        .unwrap();
    let resp = client
        .get(format!("{base}/v1/approvals/{approval_id}/execution"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "pending");
    assert!(body["id"].as_str().is_some());
    assert!(body["expires_at"].as_str().is_some());
}

#[tokio::test]
async fn test_resolve_rejects_invalid_remember_keys() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, _ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    client
        .put(format!("{base}/v1/secrets/tk"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"value": "v"}))
        .send()
        .await
        .unwrap();

    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "GET",
            "url": format!("http://{mock_addr}/echo"),
            "secrets": [{"name": "tk", "inject_as": "header", "header_name": "X-Auth"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    let approval_id = resp.json::<Value>().await.unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Resolve with remember_keys not in the approval's permission_keys → 400
    let resp = client
        .post(format!("{base}/v1/approvals/{approval_id}/resolve"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({
            "resolution": "allow_remember",
            "remember_keys": ["admin:*:*"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
}

#[tokio::test]
async fn test_resolve_rejects_invalid_ttl() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, _ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    client
        .put(format!("{base}/v1/secrets/tk"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"value": "v"}))
        .send()
        .await
        .unwrap();

    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "GET",
            "url": format!("http://{mock_addr}/echo"),
            "secrets": [{"name": "tk", "inject_as": "header", "header_name": "X-Auth"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    let approval_id = resp.json::<Value>().await.unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Resolve with invalid ttl → 400
    let resp = client
        .post(format!("{base}/v1/approvals/{approval_id}/resolve"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({
            "resolution": "allow_remember",
            "ttl": "not_a_duration"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
}

#[tokio::test]
async fn test_secret_versioning() {
    let pool = common::test_pool().await;
    let (base, key, _org_id, _ident_id, _admin_key) = setup(pool).await;
    let client = Client::new();

    // v1
    let r = client
        .put(format!("{base}/v1/secrets/s1"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"value": "version-1"}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(r["version"], 1);

    // v2
    let r = client
        .put(format!("{base}/v1/secrets/s1"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"value": "version-2"}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(r["version"], 2);

    // GET /v1/secrets/{name} (detail) is still session-only. Detail
    // would surface `versions[].provisioned_by_user_id` which leaks
    // human identities, so agent bearers are rejected.
    let resp = client
        .get(format!("{base}/v1/secrets/s1"))
        .header(auth(&key).0, auth(&key).1)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    // GET /v1/secrets (list) accepts bearer auth and returns the narrow
    // {name, version_count, last_rotated_at} shape for agent callers,
    // scoped to the calling identity's parent_id subtree. The agent
    // here owns `s1` (it wrote v1 and v2), so it sees that one row —
    // and crucially no value field.
    let resp = client
        .get(format!("{base}/v1/secrets"))
        .header(auth(&key).0, auth(&key).1)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Vec<Value> = resp.json().await.unwrap();
    assert_eq!(body.len(), 1, "agent should see exactly one owned secret");
    assert_eq!(body[0]["name"], "s1");
    assert_eq!(body[0]["version_count"], 2);
    assert!(body[0]["last_rotated_at"].is_string());
    let obj = body[0].as_object().unwrap();
    for forbidden in ["value", "encrypted_value", "secret", "ciphertext"] {
        assert!(
            !obj.contains_key(forbidden),
            "list response leaked {forbidden:?}"
        );
    }
}

#[tokio::test]
async fn test_deny_keeps_gating() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, _ident_id, _admin_key) = setup(pool).await;
    let client = Client::new();

    client
        .put(format!("{base}/v1/secrets/tk"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"value": "v"}))
        .send()
        .await
        .unwrap();

    // First — needs approval
    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "GET",
            "url": format!("http://{mock_addr}/echo"),
            "secrets": [{"name": "tk", "inject_as": "header", "header_name": "X-Auth"}]
        }))
        .send()
        .await
        .unwrap();
    let approval_id = resp.json::<Value>().await.unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Deny
    client
        .post(format!("{base}/v1/approvals/{approval_id}/resolve"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"resolution": "deny"}))
        .send()
        .await
        .unwrap();

    // Second — still needs approval (deny doesn't create allow rule)
    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "GET",
            "url": format!("http://{mock_addr}/echo"),
            "secrets": [{"name": "tk", "inject_as": "header", "header_name": "X-Auth"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
}

#[tokio::test]
async fn test_unauthenticated_request_no_gate() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, _ident_id, _admin_key) = setup(pool).await;
    let client = Client::new();

    // Execute without secrets — should go through without permission check
    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "POST",
            "url": format!("http://{mock_addr}/echo"),
            "headers": {"Content-Type": "application/json"},
            "body": "hello"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.json::<Value>().await.unwrap()["status"], "called");
}

#[tokio::test]
async fn test_audit_trail() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    // Create permission + execute an action
    client
        .post(format!("{base}/v1/permissions"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({"identity_id": ident_id, "action_pattern": "http:**"}))
        .send()
        .await
        .unwrap();

    client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "GET",
            "url": format!("http://{mock_addr}/echo")
        }))
        .send()
        .await
        .unwrap();

    // Query audit
    let resp = client
        .get(format!("{base}/v1/audit"))
        .header(auth(&key).0, auth(&key).1)
        .send()
        .await
        .unwrap();
    let entries: Vec<Value> = resp.json().await.unwrap();
    assert!(!entries.is_empty());
    assert!(entries.iter().any(|e| e["action"] == "action.executed"));
}

#[tokio::test]
async fn test_mode_c_service_action() {
    let pool = common::test_pool().await;
    // This test uses a mock that happens to match a custom "service" definition.
    // We test Mode C by pointing the service host at our mock target.
    let mock_addr = start_mock().await;
    let (base, key, _org_id, ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    // Create a broad permission rule
    client
        .post(format!("{base}/v1/permissions"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({"identity_id": ident_id, "action_pattern": "http:**"}))
        .send()
        .await
        .unwrap();

    // Mode A works as before (raw HTTP pointing at mock)
    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "POST",
            "url": format!("http://{mock_addr}/echo"),
            "body": "{\"test\": true}"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.json::<Value>().await.unwrap()["status"], "called");
}

#[tokio::test]
async fn test_service_registry_api() {
    let pool = common::test_pool().await;
    // Start API with real service registry loaded
    let config = overslash_api::config::Config {
        google_directory: Default::default(),
        gcp_metadata_url: "http://metadata.google.internal".into(),
        call_result_max_bytes: 1024 * 1024,
        async_execution: Default::default(),
        staged_uploads: Default::default(),
        call_stream_idle_timeout_ms: 30_000,
        call_timeout_max_ms: 110_000,
        call_timeout_ms: 30_000,
        host: "127.0.0.1".into(),
        port: 0,
        database_url: String::new(),
        db_max_connections: 5,
        db_min_connections: 1,
        db_acquire_timeout_secs: 10,
        events_stream_max_connection_secs: 30,
        live_map_enabled: false,
        db_background_max_connections: 2,
        secrets_encryption_key: "ab".repeat(32),
        secrets_encryption_key_previous: None,
        secrets_encryption_key_active_id: 1,
        secrets_encryption_key_previous_id: 0,
        signing_key: "cd".repeat(32),
        approval_expiry_secs: 1800,
        execution_pending_ttl_secs: 900,
        execution_replay_timeout_secs: 30,
        sweep_grace_secs: 60,
        services_dir: "services".into(),
        google_auth_client_id: None,
        google_auth_client_secret: None,
        github_auth_client_id: None,
        github_auth_client_secret: None,
        public_url: "http://localhost:3000".into(),
        dev_auth_enabled: false,
        magic_link_enabled: true,
        admin_step_up_max_age_secs: 3600,
        admin_step_up_callback_time_providers: vec!["github".into()],
        max_response_body_bytes: 5_242_880,
        audit_response_body_max_bytes: 65_536,
        filter_timeout_ms: 2000,
        download_token_ttl_secs: 900,
        upload_token_ttl_secs: 900,
        upload_max_bytes: 100 * 1024 * 1024,
        dashboard_url: "/".into(),
        dashboard_origin: "*localhost*".into(),
        mcp_extra_origins: String::new(),
        redis_url: None,
        redis_auth: Default::default(),
        redis_ca_cert: None,
        resolve_cache_ttl_secs: 300,
        resolve_cache_negative_ttl_secs: 30,
        resolve_cache_scope_ttl_max_secs: 300,
        resolve_cache_timeout_ms: 100,
        resolve_cache_max_entries: 10_000,
        resolve_cache_namespace: None,
        default_rate_limit: 10000,
        default_rate_window_secs: 60,
        ingress_rate_limits: overslash_api::config::IngressRateLimits::disabled(),
        allow_org_creation: true,
        trial_default_duration_days: 30,
        single_org_mode: None,
        app_host_suffix: None,
        api_host_suffix: None,
        session_cookie_domain: None,
        cloud_billing: false,
        stripe_secret_key: None,
        stripe_webhook_secret: None,
        stripe_eur_price_id: None,
        stripe_usd_price_id: None,
        stripe_eur_lookup_key: "overslash_seat_eur".into(),
        stripe_usd_lookup_key: "overslash_seat_usd".into(),
        stripe_api_base: "https://api.stripe.com/v1".into(),
        service_base_overrides: std::collections::HashMap::new(),
        platform_credentials: Vec::new(),
        oversla_sh_base_url: None,
        oversla_sh_api_key: None,
        email_provider: None,
        email_from: None,
        email_reply_to: None,
        email_api_key: None,
        preview_origin_allowlist: None,
        deployment_env: Default::default(),
        connection_return_url_allowed_hosts: Vec::new(),
        trusted_proxies: Default::default(),
        loopback: Default::default(),
    };

    // services/ is at workspace root; tests run from crate dir
    let ws_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let registry = overslash_core::registry::ServiceRegistry::load_from_dir(
        &ws_root.join("services"),
        overslash_core::template_vars::Vars::for_tests(),
    )
    .unwrap_or_default();

    let state = overslash_api::AppState {
        db: pool,
        config,
        http_client: reqwest::Client::new(),
        registry: Arc::new(registry),
        rate_limiter: std::sync::Arc::new(
            overslash_api::services::rate_limit::InMemoryRateLimitStore::new(),
        ),
        rate_limit_cache: std::sync::Arc::new(
            overslash_api::services::rate_limit::RateLimitConfigCache::new(
                std::time::Duration::from_secs(30),
            ),
        ),
        free_unlimited_cache: std::sync::Arc::new(
            overslash_api::services::billing_tier::FreeUnlimitedCache::new(
                std::time::Duration::from_secs(30),
            ),
        ),
        auth_code_store: overslash_api::services::oauth_as::AuthCodeStore::new(),
        pending_authorize_store: overslash_api::services::oauth_as::PendingAuthorizeStore::new(),
        embedder: std::sync::Arc::new(overslash_core::embeddings::DisabledEmbedder),
        embeddings_available: false,
        platform_registry: std::sync::Arc::new(
            overslash_api::services::platform_registry::build_registry(),
        ),
        mailer: std::sync::Arc::new(overslash_core::email::NoopMailer),
        event_bus: overslash_api::services::events::EventBus::new(),
        resolve_cache: overslash_api::services::resolve_cache::in_memory(10_000),
        session_cache: overslash_api::services::user_sessions::cache::in_memory(),
        test_resources: None,
        background_db: None,
    };

    let app = axum::Router::new()
        .merge(overslash_api::routes::health::router())
        .merge(overslash_api::routes::orgs::router())
        .merge(overslash_api::routes::api_keys::router())
        .merge(overslash_api::routes::identities::router())
        .merge(overslash_api::routes::services::router())
        .merge(overslash_api::routes::templates::router())
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let client = Client::new();
    let base = format!("http://{addr}");

    // Bootstrap: create org + key
    let org: Value = client
        .post(format!("{base}/v1/orgs"))
        .json(&json!({"name": "TestOrg", "slug": format!("test-{}", Uuid::new_v4())}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let api_key = org["api_key"].as_str().unwrap();

    // List templates — should have at least github, stripe, slack (global tier)
    let resp: Vec<Value> = client
        .get(format!("{base}/v1/templates"))
        .header("Authorization", format!("Bearer {api_key}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let keys: Vec<&str> = resp.iter().filter_map(|s| s["key"].as_str()).collect();
    assert!(keys.contains(&"github"), "expected github in templates");
    assert!(keys.contains(&"stripe"), "expected stripe in templates");

    // Search
    let resp: Vec<Value> = client
        .get(format!("{base}/v1/templates/search?q=pull+request"))
        .header("Authorization", format!("Bearer {api_key}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !resp.is_empty(),
        "search for 'pull request' should match github"
    );

    // Get template detail
    let resp: Value = client
        .get(format!("{base}/v1/templates/github"))
        .header("Authorization", format!("Bearer {api_key}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resp["key"], "github");
    assert!(
        resp["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["key"] == "create_pull_request")
    );

    // List template actions
    let actions: Vec<Value> = client
        .get(format!("{base}/v1/templates/github/actions"))
        .header("Authorization", format!("Bearer {api_key}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(actions.iter().any(|a| a["key"] == "create_pull_request"));
}

// ============================================================================
// Webhook Tests
// ============================================================================

#[tokio::test]
async fn test_webhook_dispatch_on_approval_resolve() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, _ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    // Create webhook subscription for approval.resolved events
    let _wh: Value = client
        .post(format!("{base}/v1/webhooks"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({
            "url": format!("http://{mock_addr}/webhooks/receive"),
            "events": ["approval.resolved"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Store secret + trigger approval
    client
        .put(format!("{base}/v1/secrets/tk"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"value": "v"}))
        .send()
        .await
        .unwrap();

    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "GET",
            "url": format!("http://{mock_addr}/echo"),
            "secrets": [{"name": "tk", "inject_as": "header", "header_name": "X-Auth"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    let approval_id = resp.json::<Value>().await.unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Resolve approval — should trigger webhook
    client
        .post(format!("{base}/v1/approvals/{approval_id}/resolve"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({"resolution": "allow"}))
        .send()
        .await
        .unwrap();

    // Give webhook dispatch a moment (it's fire-and-forget via tokio::spawn)
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    // Check mock received the webhook
    let received: Value = client
        .get(format!("http://{mock_addr}/webhooks/received"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let webhooks = received["webhooks"].as_array().unwrap();
    assert!(
        !webhooks.is_empty(),
        "expected at least one webhook delivery"
    );

    // Envelope: { id, type, created_at, data: <inner payload> }
    assert_eq!(webhooks[0]["type"], "approval.resolved");
    let delivery_id = webhooks[0]["id"].as_str().expect("envelope.id");
    assert!(uuid::Uuid::parse_str(delivery_id).is_ok());
    assert!(webhooks[0]["created_at"].is_string());
    assert_eq!(webhooks[0]["data"]["status"], "allowed");
    assert!(webhooks[0]["data"]["approval_id"].is_string());

    // Verify routing + signature headers
    let headers = received["headers"].as_array().unwrap();
    assert_eq!(
        headers[0]["x-overslash-event"].as_str().unwrap(),
        "approval.resolved"
    );
    assert_eq!(
        headers[0]["x-overslash-delivery"].as_str().unwrap(),
        delivery_id
    );
    let sig_header = headers[0]["x-overslash-signature-v1"].as_str().unwrap();
    assert!(
        sig_header.starts_with("v1="),
        "signature should start with v1="
    );
}

#[tokio::test]
async fn test_list_webhook_deliveries_empty_for_new_subscription() {
    let pool = common::test_pool().await;
    let (base, _key, _org_id, _ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    let wh: Value = client
        .post(format!("{base}/v1/webhooks"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({
            "url": "https://example.invalid/hook",
            "events": ["approval.resolved"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        wh["secret"].is_string(),
        "create response must include the signing secret"
    );
    let id = wh["id"].as_str().unwrap();

    let resp = client
        .get(format!("{base}/v1/webhooks/{id}/deliveries"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert!(body.is_array());
    assert_eq!(body.as_array().unwrap().len(), 0);

    // Cross-org / unknown id → 404
    let bogus = uuid::Uuid::new_v4();
    let resp = client
        .get(format!("{base}/v1/webhooks/{bogus}/deliveries"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
}

// ============================================================================
// OAuth Tests
// ============================================================================

#[tokio::test]
async fn test_oauth_callback_exchanges_code_and_stores_connection() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;

    // Set env vars for OAuth client credentials (the callback route reads these)
    // SAFETY: test-only, single-threaded at this point before server starts
    unsafe {
        std::env::set_var("OVERSLASH_DANGER_READ_AUTH_SECRET_FROM_ENVVARS", "1");
        std::env::set_var("OAUTH_GITHUB_CLIENT_ID", "test_client_id");
        std::env::set_var("OAUTH_GITHUB_CLIENT_SECRET", "test_client_secret");
    }

    // Point the "github" provider's token_endpoint at our mock.
    sqlx::query("UPDATE oauth_providers SET token_endpoint = $1 WHERE key = 'github'")
        .bind(format!("http://{mock_addr}/oauth/token"))
        .execute(&pool)
        .await
        .unwrap();

    let (api_addr, client) = start_api(pool.clone()).await;
    let base = format!("http://{api_addr}");

    // Bootstrap org + identity
    let org: Value = client
        .post(format!("{base}/v1/orgs"))
        .json(&json!({"name": "OAuthOrg", "slug": format!("oauth-{}", Uuid::new_v4())}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let org_id: Uuid = org["id"].as_str().unwrap().parse().unwrap();

    let api_key = org["api_key"].as_str().unwrap().to_string();

    let user: Value = client
        .post(format!("{base}/v1/identities"))
        .header("Authorization", format!("Bearer {api_key}"))
        .json(&json!({"name": "oauth-user", "kind": "user"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let user_id = user["id"].as_str().unwrap();

    let ident: Value = client
        .post(format!("{base}/v1/identities"))
        .header("Authorization", format!("Bearer {api_key}"))
        .json(&json!({"name": "oauth-agent", "kind": "agent", "parent_id": user_id}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ident_id: Uuid = ident["id"].as_str().unwrap().parse().unwrap();

    // Simulate OAuth callback with a code. `state` is the opaque flow row id;
    // every other field (org/identity/provider/byoc/…) is read from the row.
    let state_param = common::seed_oauth_flow(&pool, org_id, ident_id, "github", None).await;
    let callback_resp: Value = client
        .get(format!(
            "{base}/v1/oauth/callback?code=test_auth_code_123&state={state_param}"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(callback_resp["status"], "connected");
    assert_eq!(callback_resp["provider"], "github");
    let conn_id = callback_resp["connection_id"].as_str().unwrap();
    assert!(!conn_id.is_empty());

    // Verify connection is listed
    let agent_key: Value = client
        .post(format!("{base}/v1/api-keys"))
        .header("Authorization", format!("Bearer {api_key}"))
        .json(&json!({"org_id": org_id, "identity_id": ident_id, "name": "agent"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let agent_api_key = agent_key["key"].as_str().unwrap();

    let conns: Vec<Value> = client
        .get(format!("{base}/v1/connections"))
        .header("Authorization", format!("Bearer {agent_api_key}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(conns.len(), 1);
    assert_eq!(conns[0]["provider_key"], "github");
}

#[tokio::test]
async fn test_oauth_resolve_access_token_refreshes_when_expired() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;

    // Point github provider at mock token endpoint
    sqlx::query("UPDATE oauth_providers SET token_endpoint = $1 WHERE key = 'github'")
        .bind(format!("http://{mock_addr}/oauth/token"))
        .execute(&pool)
        .await
        .unwrap();

    let enc_key_hex = "ab".repeat(32);
    let enc_key = overslash_core::crypto::Keyring::single(
        1,
        overslash_core::crypto::parse_hex_key(&enc_key_hex).unwrap(),
    )
    .unwrap();

    // Create org + identity
    let org = overslash_db::repos::org::create(&pool, "RefreshOrg", "refresh-test", "standard")
        .await
        .unwrap();
    let ident = overslash_db::repos::identity::create(&pool, org.id, "agent", "agent", None)
        .await
        .unwrap();

    // Store a connection with an EXPIRED access token
    let expired_access = overslash_core::crypto::encrypt(&enc_key, b"old_expired_token").unwrap();
    let refresh_tok = overslash_core::crypto::encrypt(&enc_key, b"valid_refresh_token").unwrap();
    let expired_time = time::OffsetDateTime::now_utc() - time::Duration::hours(1);

    let scope = overslash_db::scopes::OrgScope::new(org.id, pool.clone());
    let conn = scope
        .create_connection(overslash_db::repos::connection::CreateConnection {
            org_id: org.id,
            identity_id: ident.id,
            provider_key: "github",
            encrypted_access_token: &expired_access,
            encrypted_refresh_token: Some(&refresh_tok),
            token_expires_at: Some(expired_time),
            scopes: Some(&[]),
            account_email: None,
            account_picture: None,
            byoc_credential_id: None,
        })
        .await
        .unwrap();

    // resolve_access_token should detect expiry and refresh
    let new_token = overslash_api::services::oauth::resolve_access_token(
        &scope,
        &enc_key,
        &conn,
        "fake_client_id",
        "fake_client_secret",
    )
    .await
    .unwrap();

    assert_eq!(new_token, "mock_refreshed_access_token");

    // Verify the DB was updated with new tokens
    let updated_conn = scope
        .get_connection_any_owner(conn.id)
        .await
        .unwrap()
        .unwrap();
    let decrypted_new =
        overslash_core::crypto::decrypt(&enc_key, &updated_conn.encrypted_access_token).unwrap();
    assert_eq!(
        String::from_utf8(decrypted_new).unwrap(),
        "mock_refreshed_access_token"
    );
    // Token should now have a future expiry
    assert!(updated_conn.token_expires_at.unwrap() > time::OffsetDateTime::now_utc());
}

#[tokio::test]
async fn test_oauth_resolve_access_token_returns_valid_without_refresh() {
    let pool = common::test_pool().await;
    let enc_key_hex = "ab".repeat(32);
    let enc_key = overslash_core::crypto::Keyring::single(
        1,
        overslash_core::crypto::parse_hex_key(&enc_key_hex).unwrap(),
    )
    .unwrap();

    let org = overslash_db::repos::org::create(&pool, "ValidOrg", "valid-test", "standard")
        .await
        .unwrap();
    let ident = overslash_db::repos::identity::create(&pool, org.id, "agent", "agent", None)
        .await
        .unwrap();

    // Store a connection with a VALID (non-expired) access token
    let valid_access = overslash_core::crypto::encrypt(&enc_key, b"still_valid_token").unwrap();
    let future_time = time::OffsetDateTime::now_utc() + time::Duration::hours(1);

    let scope = overslash_db::scopes::OrgScope::new(org.id, pool.clone());
    let conn = scope
        .create_connection(overslash_db::repos::connection::CreateConnection {
            org_id: org.id,
            identity_id: ident.id,
            provider_key: "github",
            encrypted_access_token: &valid_access,
            encrypted_refresh_token: None,
            token_expires_at: Some(future_time),
            scopes: Some(&[]),
            account_email: None,
            account_picture: None,
            byoc_credential_id: None,
        })
        .await
        .unwrap();

    // Should return the existing token without refreshing
    let token = overslash_api::services::oauth::resolve_access_token(
        &scope, &enc_key, &conn, "unused", "unused",
    )
    .await
    .unwrap();

    assert_eq!(token, "still_valid_token");
}

// Regression: Google (and most OAuth2 providers) do not return a new
// refresh_token on routine refresh responses. The refresh path must preserve
// the existing refresh_token when `None` is passed, otherwise the first
// refresh wipes it and every subsequent access-token expiry is terminal.
#[tokio::test]
async fn test_update_tokens_preserves_refresh_token_when_none() {
    let pool = common::test_pool().await;
    let enc_key_hex = "ab".repeat(32);
    let enc_key = overslash_core::crypto::Keyring::single(
        1,
        overslash_core::crypto::parse_hex_key(&enc_key_hex).unwrap(),
    )
    .unwrap();

    let org =
        overslash_db::repos::org::create(&pool, "PreserveOrg", "preserve-refresh-test", "standard")
            .await
            .unwrap();
    let ident = overslash_db::repos::identity::create(&pool, org.id, "agent", "agent", None)
        .await
        .unwrap();

    let initial_access = overslash_core::crypto::encrypt(&enc_key, b"access_v1").unwrap();
    let initial_refresh = overslash_core::crypto::encrypt(&enc_key, b"refresh_v1").unwrap();
    let scope = overslash_db::scopes::OrgScope::new(org.id, pool.clone());
    let conn = scope
        .create_connection(overslash_db::repos::connection::CreateConnection {
            org_id: org.id,
            identity_id: ident.id,
            provider_key: "google",
            encrypted_access_token: &initial_access,
            encrypted_refresh_token: Some(&initial_refresh),
            token_expires_at: Some(time::OffsetDateTime::now_utc() - time::Duration::hours(1)),
            scopes: Some(&[]),
            account_email: None,
            account_picture: None,
            byoc_credential_id: None,
        })
        .await
        .unwrap();

    // Simulate a refresh response that includes a new access_token but no
    // new refresh_token — the common Google case.
    let rotated_access = overslash_core::crypto::encrypt(&enc_key, b"access_v2").unwrap();
    scope
        .update_connection_tokens(
            conn.id,
            &rotated_access,
            None,
            Some(time::OffsetDateTime::now_utc() + time::Duration::hours(1)),
        )
        .await
        .unwrap();

    let reloaded = scope
        .get_connection_any_owner(conn.id)
        .await
        .unwrap()
        .unwrap();
    let refresh_still_there = reloaded
        .encrypted_refresh_token
        .expect("refresh_token must be preserved when update passes None");
    let decrypted_refresh =
        overslash_core::crypto::decrypt(&enc_key, &refresh_still_there).unwrap();
    assert_eq!(String::from_utf8(decrypted_refresh).unwrap(), "refresh_v1");

    // Also verify a subsequent update with Some(new) does rotate it.
    let rotated_refresh = overslash_core::crypto::encrypt(&enc_key, b"refresh_v2").unwrap();
    scope
        .update_connection_tokens(
            conn.id,
            &rotated_access,
            Some(&rotated_refresh),
            Some(time::OffsetDateTime::now_utc() + time::Duration::hours(1)),
        )
        .await
        .unwrap();
    let reloaded = scope
        .get_connection_any_owner(conn.id)
        .await
        .unwrap()
        .unwrap();
    let decrypted_refresh = overslash_core::crypto::decrypt(
        &enc_key,
        reloaded.encrypted_refresh_token.as_ref().unwrap(),
    )
    .unwrap();
    assert_eq!(String::from_utf8(decrypted_refresh).unwrap(), "refresh_v2");
}

// ============================================================================
// BYOC Credential Tests
// ============================================================================

use crate::common::bootstrap_org_identity;

// --- Test 1: BYOC CRUD API ---

#[tokio::test]
async fn test_byoc_credential_crud() {
    let pool = common::test_pool().await;
    let (api_addr, client) = start_api(pool.clone()).await;
    let base = format!("http://{api_addr}");
    let (_org_id, ident_id, api_key, admin_key) = bootstrap_org_identity(&base, &client).await;

    // Create identity-bound BYOC credential
    let created: Value = client
        .post(format!("{base}/v1/byoc-credentials"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({
            "provider": "github",
            "client_id": "ident_gh_client",
            "client_secret": "ident_gh_secret",
            "identity_id": ident_id,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert!(created["id"].is_string());
    assert_eq!(created["provider_key"], "github");
    assert_eq!(created["identity_id"], ident_id.to_string());
    // Secrets must never be returned
    assert!(created.get("client_id").is_none());
    assert!(created.get("client_secret").is_none());
    assert!(created.get("encrypted_client_id").is_none());

    // List — should return one
    let list: Vec<Value> = client
        .get(format!("{base}/v1/byoc-credentials"))
        .header("Authorization", format!("Bearer {api_key}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list.len(), 1);

    // Duplicate (same org+identity+provider) should fail with 409
    let dup_resp = client
        .post(format!("{base}/v1/byoc-credentials"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({
            "provider": "github",
            "client_id": "dup",
            "client_secret": "dup",
            "identity_id": ident_id,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup_resp.status(), 409);

    // Delete the credential
    let del_id = created["id"].as_str().unwrap();
    let del: Value = client
        .delete(format!("{base}/v1/byoc-credentials/{del_id}"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del["deleted"], true);

    // List should have 1 remaining
    let list2: Vec<Value> = client
        .get(format!("{base}/v1/byoc-credentials"))
        .header("Authorization", format!("Bearer {api_key}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list2.len(), 0);
}

// (Removed) test_oauth_callback_with_org_byoc_credential
// Org-level BYOC (identity_id IS NULL) was removed in migration 028.
// Identity-bound BYOC + OAuth callback is exercised by
// test_oauth_callback_identity_byoc_takes_priority below.

#[tokio::test]
#[ignore = "removed: org-level BYOC concept no longer exists"]
async fn test_oauth_callback_with_org_byoc_credential() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;

    sqlx::query("UPDATE oauth_providers SET token_endpoint = $1 WHERE key = 'github'")
        .bind(format!("http://{mock_addr}/oauth/token"))
        .execute(&pool)
        .await
        .unwrap();

    let (api_addr, client) = start_api(pool.clone()).await;
    let base = format!("http://{api_addr}");
    let (org_id, ident_id, _api_key, admin_key) = bootstrap_org_identity(&base, &client).await;

    // Create org-level BYOC credential (no identity_id)
    let byoc: Value = client
        .post(format!("{base}/v1/byoc-credentials"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({
            "provider": "github",
            "client_id": "org_byoc_client_id",
            "client_secret": "org_byoc_client_secret",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let byoc_id = byoc["id"].as_str().unwrap();

    // OAuth callback should resolve org-level BYOC — no env vars, no danger flag
    let state_param = common::seed_oauth_flow(&pool, org_id, ident_id, "github", None).await;
    let callback_resp: Value = client
        .get(format!(
            "{base}/v1/oauth/callback?code=byoc_test_code&state={state_param}"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(callback_resp["status"], "connected");
    assert_eq!(callback_resp["provider"], "github");

    // Verify the connection has the BYOC credential pinned
    let conn_id: Uuid = callback_resp["connection_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let conn = overslash_db::scopes::OrgScope::new(org_id, pool.clone())
        .get_connection_any_owner(conn_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(conn.byoc_credential_id.unwrap().to_string(), byoc_id);
}

// --- Test 3: Identity-level BYOC takes priority over org-level ---

#[tokio::test]
async fn test_oauth_callback_identity_byoc_takes_priority() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;

    sqlx::query("UPDATE oauth_providers SET token_endpoint = $1 WHERE key = 'github'")
        .bind(format!("http://{mock_addr}/oauth/token"))
        .execute(&pool)
        .await
        .unwrap();

    let (api_addr, client) = start_api(pool.clone()).await;
    let base = format!("http://{api_addr}");
    let (org_id, ident_id, _api_key, admin_key) = bootstrap_org_identity(&base, &client).await;

    // Create identity-level BYOC
    let ident_byoc: Value = client
        .post(format!("{base}/v1/byoc-credentials"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({
            "provider": "github",
            "client_id": "ident_client",
            "client_secret": "ident_secret",
            "identity_id": ident_id,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ident_byoc_id = ident_byoc["id"].as_str().unwrap();

    // OAuth callback — identity-level should be selected
    let state_param = common::seed_oauth_flow(&pool, org_id, ident_id, "github", None).await;
    let callback_resp: Value = client
        .get(format!(
            "{base}/v1/oauth/callback?code=priority_code&state={state_param}"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(callback_resp["status"], "connected");

    // Verify the connection pinned the identity-level credential, not org-level
    let conn_id: Uuid = callback_resp["connection_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let conn = overslash_db::scopes::OrgScope::new(org_id, pool.clone())
        .get_connection_any_owner(conn_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(conn.byoc_credential_id.unwrap().to_string(), ident_byoc_id);
}

// --- Test 4: Pinned BYOC credential via state parameter ---

#[tokio::test]
async fn test_oauth_callback_pinned_byoc_credential() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;

    sqlx::query("UPDATE oauth_providers SET token_endpoint = $1 WHERE key = 'github'")
        .bind(format!("http://{mock_addr}/oauth/token"))
        .execute(&pool)
        .await
        .unwrap();

    let (api_addr, client) = start_api(pool.clone()).await;
    let base = format!("http://{api_addr}");
    let (org_id, ident_id, _api_key, admin_key) = bootstrap_org_identity(&base, &client).await;

    // Create identity-bound BYOC for github
    let byoc: Value = client
        .post(format!("{base}/v1/byoc-credentials"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({
            "provider": "github",
            "client_id": "pinned_client",
            "client_secret": "pinned_secret",
            "identity_id": ident_id,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let byoc_id = byoc["id"].as_str().unwrap();

    // Explicitly pin the BYOC credential on the flow row
    let byoc_uuid: Uuid = byoc_id.parse().unwrap();
    let state_param =
        common::seed_oauth_flow(&pool, org_id, ident_id, "github", Some(byoc_uuid)).await;
    let callback_resp: Value = client
        .get(format!(
            "{base}/v1/oauth/callback?code=pinned_code&state={state_param}"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(callback_resp["status"], "connected");

    let conn_id: Uuid = callback_resp["connection_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let conn = overslash_db::scopes::OrgScope::new(org_id, pool.clone())
        .get_connection_any_owner(conn_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(conn.byoc_credential_id.unwrap().to_string(), byoc_id);
}

// --- Test 5: No BYOC credentials and no env vars → error ---
// Uses "spotify" provider which has no env vars set (only github has them in tests)

#[tokio::test]
async fn test_oauth_callback_fails_without_credentials() {
    let pool = common::test_pool().await;
    let (api_addr, client) = start_api(pool.clone()).await;
    let base = format!("http://{api_addr}");
    let (org_id, ident_id, _api_key, _) = bootstrap_org_identity(&base, &client).await;

    // Use "spotify" provider — no BYOC credentials exist, and no OAUTH_SPOTIFY_* env vars set.
    // Even if OVERSLASH_DANGER_READ_AUTH_SECRET_FROM_ENVVARS is set by another test,
    // there are no OAUTH_SPOTIFY_* env vars, so env fallback also fails.
    let state_param = common::seed_oauth_flow(&pool, org_id, ident_id, "spotify", None).await;
    let resp = client
        .get(format!(
            "{base}/v1/oauth/callback?code=will_fail&state={state_param}"
        ))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 400);
    let body: Value = resp.json().await.unwrap();
    let err = body["error"].as_str().unwrap();
    assert!(
        err.contains("no OAuth client"),
        "expected credential error, got: {err}"
    );
}

// ============================================================================
// Google Calendar — mock test (CI-safe, all three execution modes)
// ============================================================================

/// Helper: start API with real service registry, optionally overriding a service's host.
async fn start_api_with_registry(
    pool: PgPool,
    host_override: Option<(&str, String)>,
) -> (String, Client) {
    let enc_key_hex = "ab".repeat(32);
    let ws_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let mut registry = overslash_core::registry::ServiceRegistry::load_from_dir(
        &ws_root.join("services"),
        overslash_core::template_vars::Vars::for_tests(),
    )
    .unwrap_or_default();

    if let Some((service_key, new_host)) = host_override
        && let Some(svc) = registry.get(service_key)
    {
        let mut svc = svc.clone();
        svc.hosts = vec![new_host];
        registry.insert(svc);
    }

    let config = overslash_api::config::Config {
        google_directory: Default::default(),
        gcp_metadata_url: "http://metadata.google.internal".into(),
        call_result_max_bytes: 1024 * 1024,
        async_execution: Default::default(),
        staged_uploads: Default::default(),
        call_stream_idle_timeout_ms: 30_000,
        call_timeout_max_ms: 110_000,
        call_timeout_ms: 30_000,
        host: "127.0.0.1".into(),
        port: 0,
        database_url: String::new(),
        db_max_connections: 5,
        db_min_connections: 1,
        db_acquire_timeout_secs: 10,
        events_stream_max_connection_secs: 30,
        live_map_enabled: false,
        db_background_max_connections: 2,
        secrets_encryption_key: enc_key_hex,
        secrets_encryption_key_previous: None,
        secrets_encryption_key_active_id: 1,
        secrets_encryption_key_previous_id: 0,
        signing_key: "cd".repeat(32),
        approval_expiry_secs: 1800,
        execution_pending_ttl_secs: 900,
        execution_replay_timeout_secs: 30,
        sweep_grace_secs: 60,
        services_dir: "services".into(),
        google_auth_client_id: None,
        google_auth_client_secret: None,
        github_auth_client_id: None,
        github_auth_client_secret: None,
        public_url: "http://localhost:3000".into(),
        dev_auth_enabled: false,
        magic_link_enabled: true,
        admin_step_up_max_age_secs: 3600,
        admin_step_up_callback_time_providers: vec!["github".into()],
        max_response_body_bytes: 5_242_880,
        audit_response_body_max_bytes: 65_536,
        filter_timeout_ms: 2000,
        download_token_ttl_secs: 900,
        upload_token_ttl_secs: 900,
        upload_max_bytes: 100 * 1024 * 1024,
        dashboard_url: "/".into(),
        dashboard_origin: "*localhost*".into(),
        mcp_extra_origins: String::new(),
        redis_url: None,
        redis_auth: Default::default(),
        redis_ca_cert: None,
        resolve_cache_ttl_secs: 300,
        resolve_cache_negative_ttl_secs: 30,
        resolve_cache_scope_ttl_max_secs: 300,
        resolve_cache_timeout_ms: 100,
        resolve_cache_max_entries: 10_000,
        resolve_cache_namespace: None,
        default_rate_limit: 10000,
        default_rate_window_secs: 60,
        ingress_rate_limits: overslash_api::config::IngressRateLimits::disabled(),
        allow_org_creation: true,
        trial_default_duration_days: 30,
        single_org_mode: None,
        app_host_suffix: None,
        api_host_suffix: None,
        session_cookie_domain: None,
        cloud_billing: false,
        stripe_secret_key: None,
        stripe_webhook_secret: None,
        stripe_eur_price_id: None,
        stripe_usd_price_id: None,
        stripe_eur_lookup_key: "overslash_seat_eur".into(),
        stripe_usd_lookup_key: "overslash_seat_usd".into(),
        stripe_api_base: "https://api.stripe.com/v1".into(),
        service_base_overrides: std::collections::HashMap::new(),
        platform_credentials: Vec::new(),
        oversla_sh_base_url: None,
        oversla_sh_api_key: None,
        email_provider: None,
        email_from: None,
        email_reply_to: None,
        email_api_key: None,
        preview_origin_allowlist: None,
        deployment_env: Default::default(),
        connection_return_url_allowed_hosts: Vec::new(),
        trusted_proxies: Default::default(),
        loopback: Default::default(),
    };

    let state = overslash_api::AppState {
        db: pool,
        config,
        http_client: reqwest::Client::new(),
        registry: Arc::new(registry),
        rate_limiter: std::sync::Arc::new(
            overslash_api::services::rate_limit::InMemoryRateLimitStore::new(),
        ),
        rate_limit_cache: std::sync::Arc::new(
            overslash_api::services::rate_limit::RateLimitConfigCache::new(
                std::time::Duration::from_secs(30),
            ),
        ),
        free_unlimited_cache: std::sync::Arc::new(
            overslash_api::services::billing_tier::FreeUnlimitedCache::new(
                std::time::Duration::from_secs(30),
            ),
        ),
        auth_code_store: overslash_api::services::oauth_as::AuthCodeStore::new(),
        pending_authorize_store: overslash_api::services::oauth_as::PendingAuthorizeStore::new(),
        embedder: std::sync::Arc::new(overslash_core::embeddings::DisabledEmbedder),
        embeddings_available: false,
        platform_registry: std::sync::Arc::new(
            overslash_api::services::platform_registry::build_registry(),
        ),
        mailer: std::sync::Arc::new(overslash_core::email::NoopMailer),
        event_bus: overslash_api::services::events::EventBus::new(),
        resolve_cache: overslash_api::services::resolve_cache::in_memory(10_000),
        session_cache: overslash_api::services::user_sessions::cache::in_memory(),
        test_resources: None,
        background_db: None,
    };

    let app = axum::Router::new()
        .merge(overslash_api::routes::health::router())
        .merge(overslash_api::routes::orgs::router())
        .merge(overslash_api::routes::identities::router())
        .merge(overslash_api::routes::api_keys::router())
        .merge(overslash_api::routes::secrets::router())
        .merge(overslash_api::routes::permissions::router())
        .merge(overslash_api::routes::actions::router())
        .merge(overslash_api::routes::approvals::router())
        .merge(overslash_api::routes::audit::router())
        .merge(overslash_api::routes::webhooks::router())
        .merge(overslash_api::routes::services::router())
        .merge(overslash_api::routes::templates::router())
        .merge(overslash_api::routes::connections::router())
        .merge(overslash_api::routes::byoc_credentials::router())
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    (format!("http://{addr}"), Client::new())
}

// ============================================================================
// E2E Tests — Real External Services (gated on env vars)
// ============================================================================

#[ignore] // Write test: sends real email via Resend. Run with --ignored.
#[tokio::test]
async fn test_e2e_resend_send_email() {
    let pool = common::test_pool().await;
    let resend_api_key = match std::env::var("RESEND_API_KEY") {
        Ok(k) if !k.is_empty() => k,
        _ => {
            eprintln!("RESEND_API_KEY not set, skipping E2E Resend send_email test");
            return;
        }
    };

    // Use start_api_with_registry (no host override — hits real Resend)
    let (base, client) = start_api_with_registry(pool, None).await;
    let (_org_id, ident_id, key, admin_key) = bootstrap_org_identity(&base, &client).await;

    // Store the real Resend API key (matches default_secret_name in resend.yaml)
    client
        .put(format!("{base}/v1/secrets/resend_key"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"value": resend_api_key}))
        .send()
        .await
        .unwrap();

    // Create permission rules: http:** for raw HTTP, resend:*:* for Mode C
    client
        .post(format!("{base}/v1/permissions"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({"identity_id": ident_id, "action_pattern": "http:**"}))
        .send()
        .await
        .unwrap();
    client
        .post(format!("{base}/v1/permissions"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({"identity_id": ident_id, "action_pattern": "resend:*:*"}))
        .send()
        .await
        .unwrap();

    // Execute Mode C: service=resend, action=send_email
    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "resend",
            "action": "send_email",
            "params": {
                "from": "onboarding@resend.dev",
                "to": "amanuelmartincanto@gmail.com",
                "subject": "Overslash E2E Test",
                "html": "<h1>It works!</h1><p>This email was sent via Overslash Mode C → Resend API.</p>"
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let result: Value = resp.json().await.unwrap();
    assert_eq!(result["status"], "called");

    // Resend returns {"id": "..."} on successful send
    let body: Value = serde_json::from_str(result["result"]["body"].as_str().unwrap()).unwrap();
    assert!(
        body["id"].is_string(),
        "expected 'id' in Resend send response, got: {body}"
    );
}

// ── derived_keys / suggested_tiers tests ──────────────────────────────

#[tokio::test]
async fn test_approval_response_includes_derived_keys_and_tiers() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, _ident_id, _admin_key) = setup(pool).await;
    let client = Client::new();

    // Store a secret so the execute triggers gating
    client
        .put(format!("{base}/v1/secrets/tk"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"value": "v"}))
        .send()
        .await
        .unwrap();

    // Execute without permission → 202 pending approval
    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "POST",
            "url": format!("http://{mock_addr}/echo"),
            "secrets": [{"name": "tk", "inject_as": "header", "header_name": "X-Auth"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    let exec_body: Value = resp.json().await.unwrap();
    let approval_id = exec_body["approval_id"].as_str().unwrap();

    // GET the approval — verify derived_keys and suggested_tiers are present
    let resp = client
        .get(format!("{base}/v1/approvals/{approval_id}"))
        .header(auth(&key).0, auth(&key).1)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let approval: Value = resp.json().await.unwrap();

    // derived_keys should be a non-empty array of objects with key/service/action/arg
    let derived_keys = approval["derived_keys"].as_array().unwrap();
    assert!(!derived_keys.is_empty());
    for dk in derived_keys {
        assert!(dk["key"].is_string());
        assert!(dk["service"].is_string());
        assert!(dk["action"].is_string());
        assert!(dk["arg"].is_string());
    }

    // suggested_tiers should have 2-4 entries with keys and description
    let tiers = approval["suggested_tiers"].as_array().unwrap();
    assert!(tiers.len() >= 2 && tiers.len() <= 4);
    for tier in tiers {
        assert!(tier["keys"].is_array());
        assert!(!tier["keys"].as_array().unwrap().is_empty());
        assert!(tier["description"].is_string());
        assert!(!tier["description"].as_str().unwrap().is_empty());
    }

    // First tier should be the most specific (exact keys)
    assert_eq!(
        tiers[0]["keys"].as_array().unwrap(),
        approval["permission_keys"].as_array().unwrap()
    );

    // permission_keys should still be present for backward compat
    assert!(approval["permission_keys"].is_array());

    // 202 and GET return byte-identical tiers — that's the consistency
    // guarantee from computing `suggest_tiers` from the same
    // `permission_keys` at both sites.
    assert_eq!(
        &exec_body["suggested_tiers"], &approval["suggested_tiers"],
        "POST /v1/actions/call 202 suggested_tiers must equal GET /v1/approvals/{{id}} suggested_tiers"
    );
}

#[tokio::test]
async fn test_resolve_with_broader_remember_keys_succeeds() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, _ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    client
        .put(format!("{base}/v1/secrets/tk"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"value": "v"}))
        .send()
        .await
        .unwrap();

    // Execute → 202
    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "POST",
            "url": format!("http://{mock_addr}/echo"),
            "secrets": [{"name": "tk", "inject_as": "header", "header_name": "X-Auth"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    let approval_id = resp.json::<Value>().await.unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .to_string();

    // GET the approval to read the suggested tiers
    let resp = client
        .get(format!("{base}/v1/approvals/{approval_id}"))
        .header(auth(&key).0, auth(&key).1)
        .send()
        .await
        .unwrap();
    let approval: Value = resp.json().await.unwrap();
    let tiers = approval["suggested_tiers"].as_array().unwrap();
    assert!(tiers.len() >= 2, "should have at least 2 tiers");

    // Use the broadest tier's keys (last tier) as remember_keys
    let broadest_tier_keys: Vec<String> = tiers.last().unwrap()["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();

    // Verify the broadest tier is actually broader than the exact keys
    assert_ne!(
        tiers.first().unwrap()["keys"],
        tiers.last().unwrap()["keys"],
        "broadest tier should differ from exact tier"
    );

    // Resolve with the broadest suggested tier — should succeed
    let resp = client
        .post(format!("{base}/v1/approvals/{approval_id}/resolve"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({
            "resolution": "allow_remember",
            "remember_keys": broadest_tier_keys
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        200,
        "broader remember_key from suggested tier should be accepted"
    );
}

#[tokio::test]
async fn test_resolve_with_unrelated_broader_keys_still_fails() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, _ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    client
        .put(format!("{base}/v1/secrets/tk"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"value": "v"}))
        .send()
        .await
        .unwrap();

    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "GET",
            "url": format!("http://{mock_addr}/echo"),
            "secrets": [{"name": "tk", "inject_as": "header", "header_name": "X-Auth"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    let approval_id = resp.json::<Value>().await.unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Resolve with an unrelated broader key — should still fail
    let resp = client
        .post(format!("{base}/v1/approvals/{approval_id}/resolve"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({
            "resolution": "allow_remember",
            "remember_keys": ["slack:*:*"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        400,
        "unrelated broader key should be rejected"
    );
}

#[tokio::test]
async fn test_members_list_includes_extended_fields_and_api_keys() {
    let pool = common::test_pool().await;
    let (base, key, _org_id, _ident_id, _) = setup(pool).await;
    let client = Client::new();

    // Identities list should include the user created in setup, with extended fields present
    let identities: Value = client
        .get(format!("{base}/v1/identities"))
        .header(auth(&key).0, auth(&key).1)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let arr = identities.as_array().expect("array");
    let user = arr
        .iter()
        .find(|i| i["kind"] == "user")
        .expect("user identity present");

    // Extended fields exist on the response (may be null but the keys must be present)
    for k in [
        "email",
        "provider",
        "picture",
        "created_at",
        "external_id",
        "owner_id",
    ] {
        assert!(user.get(k).is_some(), "missing field {k}");
    }
    assert!(user["created_at"].is_string(), "created_at serialized");

    // API keys list endpoint returns the org's keys without exposing raw secrets
    let keys_resp: Value = client
        .get(format!("{base}/v1/api-keys"))
        .header(auth(&key).0, auth(&key).1)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let keys = keys_resp.as_array().expect("array");
    assert!(!keys.is_empty(), "should have at least the bootstrap key");
    for k in keys {
        assert!(k.get("key").is_none(), "raw key must never be returned");
        assert!(
            k.get("key_hash").is_none(),
            "key_hash must never be returned"
        );
        assert!(k["key_prefix"].is_string());
        assert!(k["created_at"].is_string());
    }
}

/// The 15-minute pending-execution sweep should move timed-out pending rows
/// to `expired` and clear them out of the dashboard's default view.
#[tokio::test]
async fn test_sweeper_expires_pending_executions() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, org_id, _ident_id, admin_key) = setup(pool.clone()).await;
    let client = Client::new();

    client
        .put(format!("{base}/v1/secrets/tk"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"value": "v"}))
        .send()
        .await
        .unwrap();

    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "GET",
            "url": format!("http://{mock_addr}/echo"),
            "secrets": [{"name": "tk", "inject_as": "header", "header_name": "X-Auth"}]
        }))
        .send()
        .await
        .unwrap();
    let approval_id: Uuid = resp.json::<Value>().await.unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    client
        .post(format!("{base}/v1/approvals/{approval_id}/resolve"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({"resolution": "allow"}))
        .send()
        .await
        .unwrap();

    // Backdate the pending row so the sweeper considers it expired.
    sqlx::query!(
        "UPDATE executions SET expires_at = now() - interval '1 second'
         WHERE approval_id = $1 AND org_id = $2",
        approval_id,
        org_id,
    )
    .execute(&pool)
    .await
    .unwrap();

    let system = overslash_db::scopes::SystemScope::new_internal(pool.clone());
    let swept = system.expire_stale_executions().await.unwrap();
    assert_eq!(swept, 1);

    // State is now expired, agent's /execute returns 410 Gone.
    let resp = client
        .post(format!("{base}/v1/approvals/{approval_id}/call"))
        .header(auth(&key).0, auth(&key).1)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 410);
}

/// An `executing` row abandoned by a process crash should be reaped to
/// `failed` with `error='orphaned'` once the grace window elapses.
#[tokio::test]
async fn test_sweeper_reaps_orphaned_executing_rows() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, org_id, _ident_id, admin_key) = setup(pool.clone()).await;
    let client = Client::new();

    client
        .put(format!("{base}/v1/secrets/tk"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"value": "v"}))
        .send()
        .await
        .unwrap();

    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "GET",
            "url": format!("http://{mock_addr}/echo"),
            "secrets": [{"name": "tk", "inject_as": "header", "header_name": "X-Auth"}]
        }))
        .send()
        .await
        .unwrap();
    let approval_id: Uuid = resp.json::<Value>().await.unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    client
        .post(format!("{base}/v1/approvals/{approval_id}/resolve"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({"resolution": "allow"}))
        .send()
        .await
        .unwrap();

    // Manually transition to 'executing' and backdate started_at to simulate
    // a process crash partway through a replay.
    sqlx::query!(
        "UPDATE executions
            SET status = 'executing',
                started_at = now() - interval '10 minutes'
         WHERE approval_id = $1 AND org_id = $2",
        approval_id,
        org_id,
    )
    .execute(&pool)
    .await
    .unwrap();

    let system = overslash_db::scopes::SystemScope::new_internal(pool.clone());
    // Grace window of 60s — our backdated row is well past it.
    let reaped = system.expire_orphaned_executions(60).await.unwrap();
    assert_eq!(reaped, 1);

    let resp = client
        .get(format!("{base}/v1/approvals/{approval_id}/execution"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "failed");
    assert_eq!(body["error"], "orphaned");
}

/// Regression for the Sentry finding on action_caller.rs — the original
/// `filter` must survive through approval → resolve → execute and shape the
/// replay's response body. Without the `replay_payload` column, the wrapped
/// filter was being lost on replay.
#[tokio::test]
async fn test_filter_preserved_across_approval_and_replay() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, _ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    client
        .put(format!("{base}/v1/secrets/tk"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({"value": "v"}))
        .send()
        .await
        .unwrap();

    // First execute carries a jq filter that reshapes the response. The
    // mock's /echo endpoint returns { headers, body, uri } — filter to
    // `.uri` so we can tell from the replay body whether the filter ran.
    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "service": "http",
            "method": "GET",
            "url": format!("http://{mock_addr}/echo"),
            "secrets": [{"name": "tk", "inject_as": "header", "header_name": "X-Auth"}],
            "filter": {"lang": "jq", "expr": ".uri"}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    let approval_id = resp.json::<Value>().await.unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .to_string();

    client
        .post(format!("{base}/v1/approvals/{approval_id}/resolve"))
        .header(auth(&admin_key).0, auth(&admin_key).1)
        .json(&json!({"resolution": "allow"}))
        .send()
        .await
        .unwrap();

    let resp = client
        .post(format!("{base}/v1/approvals/{approval_id}/call"))
        .header(auth(&key).0, auth(&key).1)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["execution"]["status"], "executed");
    // The filtered_body on the replay's result must be populated — proof that
    // the stored `filter` travelled through the approval → /execute path.
    let filtered = &body["execution"]["result"]["filtered_body"];
    assert!(
        !filtered.is_null(),
        "replay must carry filtered_body when the original request had a filter; got {body}"
    );
}

// ---------------------------------------------------------------------------
// Pending calls monitor — scope=mine&status=allowed + MCP platform actions
// ---------------------------------------------------------------------------

/// Helper: create a secret, trigger a raw-HTTP action (gets approved because
/// secrets are used), have admin allow it, return the approval_id.
async fn create_allowed_approval(
    base: &str,
    mock_addr: &SocketAddr,
    agent_key: &str,
    admin_key: &str,
) -> String {
    let client = Client::new();
    client
        .put(format!("{base}/v1/secrets/pending-tk"))
        .header(auth(agent_key).0, auth(agent_key).1)
        .json(&json!({"value": "v"}))
        .send()
        .await
        .unwrap();

    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header(auth(agent_key).0, auth(agent_key).1)
        .json(&json!({
            "service": "http",
            "method": "GET",
            "url": format!("http://{mock_addr}/echo"),
            "secrets": [{"name": "pending-tk", "inject_as": "header", "header_name": "X-Auth"}]
        }))
        .send()
        .await
        .unwrap();
    let approval_id = resp.json::<Value>().await.unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .to_string();

    client
        .post(format!("{base}/v1/approvals/{approval_id}/resolve"))
        .header(auth(admin_key).0, auth(admin_key).1)
        .json(&json!({"resolution": "allow"}))
        .send()
        .await
        .unwrap();

    approval_id
}

#[tokio::test]
async fn test_scope_mine_status_allowed_returns_allowed_approvals() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, _ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    // Before any approval: list is empty.
    let pre: Vec<Value> = client
        .get(format!("{base}/v1/approvals?scope=mine&status=allowed"))
        .header(auth(&key).0, auth(&key).1)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(pre.is_empty(), "expected empty before any approval");

    let approval_id = create_allowed_approval(&base, &mock_addr, &key, &admin_key).await;

    // After allow: scope=mine&status=allowed returns the approval with pending execution.
    let post: Vec<Value> = client
        .get(format!("{base}/v1/approvals?scope=mine&status=allowed"))
        .header(auth(&key).0, auth(&key).1)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(post.len(), 1, "expected one allowed approval; got {post:?}");
    assert_eq!(post[0]["id"], approval_id);
    assert_eq!(post[0]["status"], "allowed");
    assert_eq!(post[0]["execution"]["status"], "pending");
}

#[tokio::test]
async fn test_mcp_overslash_list_pending() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, _ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    let approval_id = create_allowed_approval(&base, &mock_addr, &key, &admin_key).await;

    let frame: Value = client
        .post(format!("{base}/mcp"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "overslash_call",
                "arguments": {"service": "overslash", "action": "list_pending"}
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert!(frame["error"].is_null(), "MCP error: {frame}");
    let text = frame["result"]["content"][0]["text"].as_str().unwrap();
    let items: Vec<Value> = serde_json::from_str(text).unwrap();
    assert_eq!(items.len(), 1, "expected one pending item; got {items:?}");
    assert_eq!(items[0]["id"], approval_id);
    assert_eq!(items[0]["status"], "allowed");
    assert_eq!(items[0]["execution"]["status"], "pending");

    // Dispatching it by hand returns the body in-band and stamps it read, so
    // it drops straight out. What must NOT happen is the pre-fix behaviour on
    // the *auto*-executed path, where a terminal execution vanished from every
    // MCP surface with its output never delivered — covered in mcp_inbox.rs.
    client
        .post(format!("{base}/v1/approvals/{approval_id}/call"))
        .header(auth(&key).0, auth(&key).1)
        .send()
        .await
        .unwrap();
    let list_pending = || async {
        let frame: Value = client
            .post(format!("{base}/mcp"))
            .header(auth(&key).0, auth(&key).1)
            .json(&json!({
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {
                    "name": "overslash_call",
                    "arguments": {"service": "overslash", "action": "list_pending"}
                }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(frame["error"].is_null(), "MCP error after call: {frame}");
        let text = frame["result"]["content"][0]["text"].as_str().unwrap();
        serde_json::from_str::<Vec<Value>>(text).unwrap()
    };

    let items2 = list_pending().await;
    assert!(
        items2.is_empty(),
        "a self-dispatched execution is delivered in-band and marked read, so \
         it must not linger as unread work; got {items2:?}"
    );
}

#[tokio::test]
async fn test_mcp_overslash_call_pending() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, _ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    let approval_id = create_allowed_approval(&base, &mock_addr, &key, &admin_key).await;

    let frame: Value = client
        .post(format!("{base}/mcp"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {
                "name": "overslash_call",
                "arguments": {
                    "service": "overslash",
                    "action": "call_pending",
                    "params": {"approval_id": approval_id}
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert!(frame["error"].is_null(), "MCP error: {frame}");
    let text = frame["result"]["content"][0]["text"].as_str().unwrap();
    let inner: Value = serde_json::from_str(text).unwrap();
    assert_eq!(inner["execution"]["status"], "executed");
    assert_eq!(inner["execution"]["triggered_by"], "agent");
}

#[tokio::test]
async fn test_mcp_overslash_cancel_pending() {
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, _ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    let approval_id = create_allowed_approval(&base, &mock_addr, &key, &admin_key).await;

    let frame: Value = client
        .post(format!("{base}/mcp"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {
                "name": "overslash_call",
                "arguments": {
                    "service": "overslash",
                    "action": "cancel_pending",
                    "params": {"approval_id": approval_id}
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert!(frame["error"].is_null(), "MCP error: {frame}");
    let text = frame["result"]["content"][0]["text"].as_str().unwrap();
    let inner: Value = serde_json::from_str(text).unwrap();
    assert_eq!(inner["execution"]["status"], "cancelled");
}

#[tokio::test]
async fn test_mcp_stringified_params_object_is_decoded() {
    // The claude.ai connector (and some Claude Desktop builds) sometimes
    // ships the `params` argument as a JSON-encoded string instead of an
    // object — see anthropics/claude-code#5504, #24599, #26094. Without the
    // normalize_stringified_params workaround, `dispatch_overslash_platform`
    // sees `params` as a string, `.get("approval_id")` returns None, and the
    // call fails with "call_pending requires params.approval_id". With the
    // workaround the string is parsed and the call succeeds.
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, _ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    let approval_id = create_allowed_approval(&base, &mock_addr, &key, &admin_key).await;
    let stringified = format!("{{\"approval_id\":\"{approval_id}\"}}");

    let frame: Value = client
        .post(format!("{base}/mcp"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "overslash_call",
                "arguments": {
                    "service": "overslash",
                    "action": "call_pending",
                    "params": stringified
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert!(frame["error"].is_null(), "MCP error: {frame}");
    let text = frame["result"]["content"][0]["text"].as_str().unwrap();
    let inner: Value = serde_json::from_str(text).unwrap();
    assert_eq!(inner["execution"]["status"], "executed");
}

#[tokio::test]
async fn test_mcp_stringified_empty_params_object_succeeds() {
    // Variant that exercises the most common shape claude.ai sends:
    // `"params": "{}"`. Routed to `list_pending` which doesn't read params
    // at all — the bug surface here is purely "does the dispatcher choke on
    // a string-typed `params` field on the way through?".
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let (base, key, _org_id, _ident_id, admin_key) = setup(pool).await;
    let client = Client::new();

    let _ = create_allowed_approval(&base, &mock_addr, &key, &admin_key).await;

    let frame: Value = client
        .post(format!("{base}/mcp"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "overslash_call",
                "arguments": {
                    "service": "overslash",
                    "action": "list_pending",
                    "params": "{}"
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert!(frame["error"].is_null(), "MCP error: {frame}");
    let text = frame["result"]["content"][0]["text"].as_str().unwrap();
    let items: Vec<Value> = serde_json::from_str(text).unwrap();
    assert_eq!(items.len(), 1);
}

#[tokio::test]
async fn test_mcp_overslash_unknown_platform_action_returns_error() {
    let pool = common::test_pool().await;
    let (base, key, ..) = setup(pool).await;
    let client = Client::new();

    let frame: Value = client
        .post(format!("{base}/mcp"))
        .header(auth(&key).0, auth(&key).1)
        .json(&json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {
                "name": "overslash_call",
                "arguments": {"service": "overslash", "action": "nonexistent"}
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert!(
        !frame["error"].is_null(),
        "expected error for unknown platform action; got {frame}"
    );
}
