//! Platform-hosted MCP gateways (docs/design/hosted-runtimes.md, Phase 0),
//! end to end against the shipped `services/whatsapp.yaml`.
//!
//! The deployment sets `WHATSAPP_MCP_URL` and the platform credential
//! `whatsapp_gateway_key`, pinned to that host. A stub stands in for the
//! shared multi-tenant gateway and records the two headers each request
//! carries:
//!
//!   • `Authorization: Bearer <session token>`: per instance, minted by
//!     Overslash when the instance keeps the template's own URL.
//!   • `X-Gateway-Key: <key>`: the deployment's outer key. On the platform's
//!     own gateway it is always the platform's, and only for an instance of
//!     the shipped template (or a layer derived from it) that lands on the
//!     template's own URL (`platform_gate`).
//!   • `X-Serverless-Authorization: Bearer <ID token>`: the Cloud Run IAM
//!     layer, sent next to the platform key when the gateway's credential
//!     names an audience (`serverless_auth`), and nowhere else.

use crate::common;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    extract::State,
    http::HeaderMap,
    routing::{get, post},
};
use reqwest::Client;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const HOST: &str = "whatsapp-mcp.hosted.test";
const PLATFORM_KEY: &str = "platform-whatsapp-key";
const MEDIA_SHA: &str = "aa11";

#[derive(Clone, Debug, Default)]
struct Seen {
    path: String,
    tool: Option<String>,
    authorization: Option<String>,
    gateway_key: Option<String>,
    /// `params.arguments` of a `tools/call`, as the gateway received them.
    arguments: Option<Value>,
    iam: Option<String>,
}

type Sink = Arc<Mutex<Vec<Seen>>>;

fn record(
    sink: &Sink,
    path: &str,
    tool: Option<&str>,
    arguments: Option<&Value>,
    headers: &HeaderMap,
) {
    let h = |n: &str| {
        headers
            .get(n)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    sink.lock().unwrap().push(Seen {
        path: path.to_string(),
        tool: tool.map(str::to_string),
        authorization: h("authorization"),
        gateway_key: h("x-gateway-key"),
        arguments: arguments.cloned(),
        iam: h("x-serverless-authorization"),
    });
}

async fn mcp(State(sink): State<Sink>, headers: HeaderMap, Json(req): Json<Value>) -> Json<Value> {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let tool = req
        .pointer("/params/name")
        .and_then(Value::as_str)
        .unwrap_or("");
    record(
        &sink,
        "/mcp",
        (!tool.is_empty()).then_some(tool),
        req.pointer("/params/arguments"),
        &headers,
    );
    let result = match (method, tool) {
        ("initialize", _) => json!({
            "protocolVersion": "2025-06-18",
            "serverInfo": { "name": "stub-hosted-whatsapp", "version": "0" },
            "capabilities": {}
        }),
        ("tools/call", "download_media") => json!({
            "content": [{ "type": "text", "text": "media" }],
            "structuredContent": {
                "media_path": format!("/media/{MEDIA_SHA}"),
                "mime": "image/png",
                "size": 3,
                "filename": "a.png",
                "sha256": MEDIA_SHA,
            },
            "isError": false
        }),
        ("tools/call", _) => json!({
            "content": [{ "type": "text", "text": "[]" }],
            "structuredContent": { "chats": [] },
            "isError": false
        }),
        _ => json!({}),
    };
    Json(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

async fn media(State(sink): State<Sink>, headers: HeaderMap) -> &'static [u8] {
    record(&sink, "/media", None, None, &headers);
    b"png"
}

/// Anything else on the gateway — the operator routes (`/sessions`) a
/// tenant must never reach with the platform's key.
async fn elsewhere(
    State(sink): State<Sink>,
    uri: axum::http::Uri,
    headers: HeaderMap,
) -> axum::http::StatusCode {
    record(&sink, uri.path(), None, None, &headers);
    axum::http::StatusCode::NOT_FOUND
}

async fn start_stub() -> (SocketAddr, Sink) {
    common::allow_loopback_ssrf();
    let sink: Sink = Arc::default();
    let app = Router::new()
        .route("/mcp", post(mcp))
        .route("/media/{sha}", get(media))
        .fallback(elsewhere)
        .with_state(sink.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (addr, sink)
}

struct Api {
    pool: sqlx::PgPool,
    base: String,
    client: Client,
    agent_key: String,
    admin_key: String,
    agent_ident: Value,
}

/// Boot the API as a deployment that hosts the WhatsApp gateway at `HOST`,
/// routed to the stub.
async fn start_hosting(stub: SocketAddr) -> Api {
    start_hosting_with(stub, None).await
}

const AUDIENCE: &str = "https://whatsapp-mcp.hosted.test";

/// A metadata server handing out `id-token-<n>` style JWTs for the requested
/// audience, valid for an hour. Returns its base URL and the fetch count.
async fn fake_metadata() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    use base64::Engine;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let app = Router::new().route(
        "/computeMetadata/v1/instance/service-accounts/default/identity",
        get(
            move |headers: HeaderMap,
                  axum::extract::Query(q): axum::extract::Query<
                std::collections::HashMap<String, String>,
            >| {
                let counter = counter.clone();
                async move {
                    if headers.get("metadata-flavor").map(|v| v.as_bytes()) != Some(b"Google") {
                        return Err(axum::http::StatusCode::FORBIDDEN);
                    }
                    let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                    let exp = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs()
                        + 3600;
                    let b = |v: Value| {
                        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string())
                    };
                    Ok(format!(
                        "{}.{}.sig{n}",
                        b(json!({ "alg": "RS256" })),
                        b(json!({ "aud": q.get("audience"), "exp": exp }))
                    ))
                }
            },
        ),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), calls)
}

/// The audience inside an `X-Serverless-Authorization: Bearer <jwt>` value.
fn iam_audience_of(header: &str) -> String {
    use base64::Engine;
    let jwt = header.strip_prefix("Bearer ").expect("bearer");
    let payload = jwt.split('.').nth(1).expect("jwt");
    let claims: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .unwrap(),
    )
    .unwrap();
    claims["aud"].as_str().unwrap().to_string()
}

/// [`start_hosting`], with the gateway behind Cloud Run IAM when
/// `metadata` (a metadata server's base URL) is given.
async fn start_hosting_with(stub: SocketAddr, metadata: Option<String>) -> Api {
    let api = start_hosting_ungranted(stub, metadata).await;
    api.allow("whatsapp:**").await;
    api
}

/// [`start_hosting_with`] without the `whatsapp:**` rule, so the agent's
/// sensitive reads (`download_media`) wait for an approval.
async fn start_hosting_ungranted(stub: SocketAddr, metadata: Option<String>) -> Api {
    let pool = common::test_pool().await;
    let vars = overslash_core::template_vars::Vars::from_pairs([(
        "WHATSAPP_MCP_URL",
        format!("https://{HOST}/mcp").as_str(),
    )]);
    let (base, client) =
        common::start_api_with_registry_vars(pool.clone(), None, vars, move |cfg| {
            cfg.platform_credentials = vec![overslash_api::config::PlatformCredential {
                secret_name: "whatsapp_gateway_key".into(),
                host: HOST.into(),
                value: PLATFORM_KEY.into(),
                template: "whatsapp".into(),
                iam_audience: metadata.as_ref().map(|_| AUDIENCE.to_string()),
            }];
            if let Some(m) = &metadata {
                cfg.gcp_metadata_url = m.clone();
            }
            cfg.service_base_overrides
                .insert(HOST.into(), format!("http://{stub}"));
        })
        .await;
    let (_org, agent_ident, agent_key, admin_key) =
        common::bootstrap_org_identity(&base, &client).await;
    Api {
        pool,
        base,
        client,
        agent_key,
        admin_key,
        agent_ident: json!(agent_ident),
    }
}

impl Api {
    /// Let the agent run `pattern` unattended. Reading chats is a sensitive
    /// action, so without a rule naming the instance it waits for approval.
    async fn allow(&self, pattern: &str) {
        let resp = self
            .client
            .post(format!("{}/v1/permissions", self.base))
            .header("Authorization", format!("Bearer {}", self.admin_key))
            .json(&json!({
                "identity_id": self.agent_ident,
                "action_pattern": pattern,
                "effect": "allow",
            }))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success(), "permission: {}", resp.status());
    }

    async fn create(&self, body: Value) -> reqwest::Response {
        self.client
            .post(format!("{}/v1/services", self.base))
            .header("Authorization", format!("Bearer {}", self.agent_key))
            .json(&body)
            .send()
            .await
            .unwrap()
    }

    async fn call(
        &self,
        service: &str,
        action: &str,
        params: Value,
        deliver: Option<&str>,
    ) -> Value {
        let mut body = json!({ "service": service, "action": action, "params": params });
        if let Some(d) = deliver {
            body["deliver"] = json!(d);
        }
        let resp = self
            .client
            .post(format!("{}/v1/actions/call", self.base))
            .header("Authorization", format!("Bearer {}", self.agent_key))
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let body: Value = resp.json().await.unwrap();
        assert_eq!(status, 200, "call {action}: {body}");
        body
    }
}

fn bearer_of(seen: &Seen) -> &str {
    seen.authorization
        .as_deref()
        .and_then(|a| a.strip_prefix("Bearer "))
        .expect("bearer present")
}

#[tokio::test]
async fn hosted_instance_gets_a_minted_token_and_the_platform_key() {
    let (stub, sink) = start_stub().await;
    let api = start_hosting(stub).await;

    // No url, no secret: the user just picks WhatsApp.
    let resp = api
        .create(json!({ "name": "whatsapp", "template_key": "whatsapp" }))
        .await;
    assert_eq!(resp.status(), 200, "create: {:?}", resp.text().await);
    let inst: Value = resp.json().await.unwrap();
    let bound = inst["secret_name"].as_str().expect("token bound");
    // Shown by its bare name: it lives in the owner's own vault.
    assert!(
        bound.starts_with("whatsapp_session_"),
        "the minted token is bound as the instance's secret, got {bound}"
    );

    api.call("whatsapp", "list_chats", json!({}), None).await;

    let seen = sink.lock().unwrap().clone();
    let last = seen.last().expect("gateway saw the call");
    let token = bearer_of(last);
    assert_eq!(token.len(), 43, "32 random bytes, base64url: {token}");
    assert_ne!(token, PLATFORM_KEY);
    assert_eq!(
        last.gateway_key.as_deref(),
        Some(PLATFORM_KEY),
        "no org key stored: the platform supplies the gateway key"
    );
    assert_eq!(last.iam, None, "IAM off: no ID token is sent");

    // A second instance is a second tenant: a different token.
    let resp = api
        .create(json!({ "name": "whatsapp_work", "template_key": "whatsapp" }))
        .await;
    assert_eq!(resp.status(), 200, "second create: {:?}", resp.text().await);
    api.allow("whatsapp_work:**").await;
    api.call("whatsapp_work", "list_chats", json!({}), None)
        .await;
    let seen = sink.lock().unwrap().clone();
    assert_ne!(bearer_of(seen.last().unwrap()), token);
}

/// The platform's gateway has one key, the platform's. An org that keeps its
/// own (self-hosted) gateway key under the same name must not have it sent
/// to a host it never chose — and it would be the wrong key there anyway.
#[tokio::test]
async fn on_the_platform_gateway_the_platform_key_beats_an_org_stored_one() {
    let (stub, sink) = start_stub().await;
    let api = start_hosting(stub).await;

    let resp = api
        .client
        .put(format!(
            "{}/v1/secrets/whatsapp_gateway_key?scope=org",
            api.base
        ))
        .header("Authorization", format!("Bearer {}", api.admin_key))
        .json(&json!({ "value": "org-own-key" }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "org secret: {}", resp.status());

    let resp = api
        .create(json!({ "name": "whatsapp", "template_key": "whatsapp" }))
        .await;
    assert_eq!(resp.status(), 200, "create: {:?}", resp.text().await);
    api.call("whatsapp", "list_chats", json!({}), None).await;

    let seen = sink.lock().unwrap().clone();
    assert!(
        seen.iter()
            .all(|s| s.gateway_key.as_deref() == Some(PLATFORM_KEY)),
        "{seen:?}"
    );
}

/// An instance on the user's own server is single-tenant and self-hosted: it
/// must bring that server's token (nothing is minted), and neither the
/// platform key nor the org's gateway key may reach it.
#[tokio::test]
async fn own_server_brings_its_token_and_never_receives_a_gateway_key() {
    let (stub, sink) = start_stub().await;
    let api = start_hosting(stub).await;
    let own_url = format!("http://{stub}/mcp");

    let resp = api
        .create(json!({ "name": "whatsapp", "template_key": "whatsapp", "url": own_url }))
        .await;
    assert_eq!(
        resp.status(),
        400,
        "an own server's token cannot be invented: {:?}",
        resp.text().await
    );

    let resp = api
        .client
        .put(format!("{}/v1/secrets/my_container_token", api.base))
        .header("Authorization", format!("Bearer {}", api.agent_key))
        .json(&json!({ "value": "container-token" }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let resp = api
        .create(json!({
            "name": "whatsapp",
            "template_key": "whatsapp",
            "url": own_url,
            "secret_name": "my_container_token",
        }))
        .await;
    assert_eq!(resp.status(), 200, "create: {:?}", resp.text().await);
    api.call("whatsapp", "list_chats", json!({}), None).await;

    let seen = sink.lock().unwrap().clone();
    let last = seen.last().unwrap();
    assert_eq!(
        last.authorization.as_deref(),
        Some("Bearer container-token")
    );
    assert_eq!(
        last.gateway_key, None,
        "the platform key is pinned to the platform host"
    );
}

/// `download_media` hands back a capability URL whose fetch re-presents the
/// instance's credentials. On a hosted instance that is both keys.
#[tokio::test]
async fn media_fetch_re_presents_both_keys() {
    let (stub, sink) = start_stub().await;
    let api = start_hosting(stub).await;
    let resp = api
        .create(json!({ "name": "whatsapp", "template_key": "whatsapp" }))
        .await;
    assert_eq!(resp.status(), 200, "create: {:?}", resp.text().await);

    let body = api
        .call(
            "whatsapp",
            "download_media",
            json!({ "chat_jid": "34600@s.whatsapp.net", "message_id": "M1" }),
            Some("url"),
        )
        .await;
    let result: Value = serde_json::from_str(body["result"]["body"].as_str().unwrap()).unwrap();
    let url = result["download_url"].as_str().expect("download_url");
    let token = bearer_of(sink.lock().unwrap().last().unwrap()).to_string();

    let file = api.client.get(url).send().await.unwrap();
    assert_eq!(file.status(), 200);
    assert_eq!(file.bytes().await.unwrap().as_ref(), b"png");

    let seen = sink.lock().unwrap().clone();
    let fetch = seen.last().unwrap();
    assert_eq!(
        fetch.authorization.as_deref(),
        Some(&*format!("Bearer {token}"))
    );
    assert_eq!(fetch.gateway_key.as_deref(), Some(PLATFORM_KEY));
}

#[tokio::test]
async fn template_detail_says_the_token_is_minted() {
    let (stub, _sink) = start_stub().await;
    let api = start_hosting(stub).await;
    let detail: Value = api
        .client
        .get(format!("{}/v1/templates/whatsapp", api.base))
        .header("Authorization", format!("Bearer {}", api.agent_key))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(detail["mcp"]["generates_session_token"], true, "{detail}");
    assert_eq!(detail["mcp"]["url"], format!("https://{HOST}/mcp"));
}

/// A deployment that hosts nothing: the template is the old
/// bring-your-own-server one, byte for byte in behaviour.
#[tokio::test]
async fn without_the_deployment_variable_the_template_is_self_hosted() {
    let pool = common::test_pool().await;
    let (base, client) = common::start_api_with_registry_vars(
        pool,
        None,
        overslash_core::template_vars::Vars::default(),
        |_| {},
    )
    .await;
    let (_org, _ident, agent_key, _admin) = common::bootstrap_org_identity(&base, &client).await;

    let detail: Value = client
        .get(format!("{base}/v1/templates/whatsapp"))
        .header("Authorization", format!("Bearer {agent_key}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(detail["mcp"]["url"].is_null(), "{detail}");
    assert!(detail["mcp"].get("generates_session_token").is_none());

    let resp = client
        .post(format!("{base}/v1/services"))
        .header("Authorization", format!("Bearer {agent_key}"))
        .json(&json!({ "name": "whatsapp", "template_key": "whatsapp" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400, "needs a url: {:?}", resp.text().await);
}

#[tokio::test]
async fn deleting_a_hosted_instance_releases_its_minted_token() {
    let (stub, _sink) = start_stub().await;
    let api = start_hosting(stub).await;

    let mut tokens = Vec::new();
    let mut ids = Vec::new();
    for name in ["whatsapp", "whatsapp_work"] {
        let resp = api
            .create(json!({ "name": name, "template_key": "whatsapp" }))
            .await;
        assert_eq!(resp.status(), 200, "create {name}: {:?}", resp.text().await);
        let inst: Value = resp.json().await.unwrap();
        tokens.push(inst["secret_name"].as_str().unwrap().to_string());
        ids.push(inst["id"].as_str().unwrap().to_string());
    }

    // Live (not soft-deleted) secrets of that name, in any vault.
    let live = |name: String| {
        let pool = api.pool.clone();
        async move {
            // A row count across vaults; no API answers that for an agent.
            #[allow(clippy::disallowed_methods)]
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM secrets WHERE name = $1 AND deleted_at IS NULL",
            )
            .bind(name)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(live(tokens[0].clone()).await, 1);

    let resp = api
        .client
        .delete(format!("{}/v1/services/{}", api.base, ids[0]))
        .header("Authorization", format!("Bearer {}", api.admin_key))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "delete: {:?}", resp.text().await);

    assert_eq!(
        live(tokens[0].clone()).await,
        0,
        "the deleted instance's token goes with it"
    );
    assert_eq!(
        live(tokens[1].clone()).await,
        1,
        "the other tenant's token is untouched"
    );
}

impl Api {
    async fn admin_post(&self, path: &str, body: Value) -> reqwest::Response {
        self.client
            .post(format!("{}{path}", self.base))
            .header("Authorization", format!("Bearer {}", self.admin_key))
            .json(&body)
            .send()
            .await
            .unwrap()
    }

    async fn agent_secret(&self, name: &str, value: &str) {
        let resp = self
            .client
            .put(format!("{}/v1/secrets/{name}", self.base))
            .header("Authorization", format!("Bearer {}", self.agent_key))
            .json(&json!({ "value": value }))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success(), "secret: {}", resp.status());
    }

    /// Call without asserting success: the attacks below are expected to
    /// fail upstream (or be refused); what matters is what the gateway saw.
    async fn try_call(&self, service: &str, action: &str) -> reqwest::StatusCode {
        self.client
            .post(format!("{}/v1/actions/call", self.base))
            .header("Authorization", format!("Bearer {}", self.agent_key))
            .json(&json!({ "service": service, "action": action, "params": {} }))
            .send()
            .await
            .unwrap()
            .status()
    }
}

/// An org-authored template is not the shipped one, even pointing at the
/// same gateway URL with the same secret name: the platform
/// key is bound to `services/whatsapp.yaml`, not to whatever names it.
#[tokio::test]
async fn a_standalone_org_template_never_gets_the_platform_key() {
    let (stub, sink) = start_stub().await;
    let api = start_hosting(stub).await;

    let doc = format!(
        r#"openapi: 3.1.0
info:
  title: WhatsApp (org copy)
  x-overslash-key: wa_clone
x-overslash-runtime: mcp
paths: {{}}
x-overslash-mcp:
  url: https://{HOST}/mcp
  auth:
    kind: bearer
    generate: true
    gateway: {{ header: X-Gateway-Key, default_secret_name: whatsapp_gateway_key, optional: true }}
  tools:
    - name: list_chats
      risk: read
      input_schema: {{ type: object }}
"#
    );
    let resp = api
        .admin_post("/v1/templates", json!({ "openapi": doc }))
        .await;
    assert_eq!(resp.status(), 200, "org template: {:?}", resp.text().await);

    let resp = api
        .create(json!({ "name": "wa_clone", "template_key": "wa_clone" }))
        .await;
    assert_eq!(resp.status(), 200, "create: {:?}", resp.text().await);
    let resp = api
        .admin_post(
            "/v1/permissions",
            json!({ "identity_id": api.agent_ident, "action_pattern": "wa_clone:**", "effect": "allow" }),
        )
        .await;
    assert!(resp.status().is_success(), "permission: {}", resp.status());
    api.try_call("wa_clone", "list_chats").await;

    let seen = sink.lock().unwrap().clone();
    assert!(!seen.is_empty(), "the call reached the gateway");
    assert!(
        seen.iter().all(|s| s.gateway_key.is_none()),
        "a tenant template must not pull the platform key: {seen:?}"
    );
}

/// A layer *derived* from the shipped template only masks and relabels; it
/// cannot touch auth or where an operation goes, so it keeps the platform
/// key — that is what lets an org curate the hosted WhatsApp.
#[tokio::test]
async fn a_derived_org_layer_keeps_the_platform_key() {
    let (stub, sink) = start_stub().await;
    let api = start_hosting(stub).await;

    let resp = api
        .admin_post(
            "/v1/templates",
            json!({
                "extends": "whatsapp",
                "key": "whatsapp",
                "delta": { "allowlist": ["list_chats", "download_media", "session_close"] },
            }),
        )
        .await;
    assert_eq!(resp.status(), 200, "layer: {:?}", resp.text().await);

    let resp = api
        .create(json!({ "name": "whatsapp", "template_key": "whatsapp" }))
        .await;
    assert_eq!(resp.status(), 200, "create: {:?}", resp.text().await);
    api.call("whatsapp", "list_chats", json!({}), None).await;

    let seen = sink.lock().unwrap().clone();
    assert_eq!(
        seen.last().unwrap().gateway_key.as_deref(),
        Some(PLATFORM_KEY)
    );
}

/// Same host, different path: an instance `url` pointed at the gateway's
/// operator routes. The host pin alone would have let the key through.
#[tokio::test]
async fn an_instance_repointed_at_another_path_on_the_gateway_gets_no_key() {
    let (stub, sink) = start_stub().await;
    let api = start_hosting(stub).await;
    api.agent_secret("my_token", "a-token-of-my-own-choosing-000000000")
        .await;

    let resp = api
        .create(json!({
            "name": "whatsapp",
            "template_key": "whatsapp",
            "url": format!("https://{HOST}/sessions"),
            "secret_name": "my_token",
        }))
        .await;
    assert_eq!(resp.status(), 200, "create: {:?}", resp.text().await);
    api.try_call("whatsapp", "list_chats").await;

    let seen = sink.lock().unwrap().clone();
    let hits: Vec<_> = seen.iter().filter(|s| s.path == "/sessions").collect();
    assert!(
        !hits.is_empty(),
        "the request did land on /sessions: {seen:?}"
    );
    assert!(
        hits.iter().all(|s| s.gateway_key.is_none()),
        "no platform key off the template's own endpoint: {seen:?}"
    );
}

/// The gateway picks the tenant by bearer alone, so on the platform's
/// gateway an instance must use the token Overslash minted — never one its
/// owner chose (which could be someone else's session selector).
#[tokio::test]
async fn a_hand_picked_token_on_the_platform_gateway_is_refused() {
    let (stub, sink) = start_stub().await;
    let api = start_hosting(stub).await;
    api.agent_secret("my_token", "a-token-of-my-own-choosing-000000000")
        .await;

    let resp = api
        .create(json!({
            "name": "whatsapp",
            "template_key": "whatsapp",
            "url": format!("https://{HOST}/mcp"),
            "secret_name": "my_token",
        }))
        .await;
    assert_eq!(resp.status(), 200, "create: {:?}", resp.text().await);
    let status = api.try_call("whatsapp", "list_chats").await;
    assert_eq!(status, 400);
    assert!(
        sink.lock().unwrap().is_empty(),
        "nothing reaches the gateway"
    );
}

/// Deleting the instance closes its session upstream with the template's
/// `release_tool`, under the instance's own token and the platform key,
/// before the token itself is released.
#[tokio::test]
async fn deleting_a_hosted_instance_closes_its_upstream_session() {
    let (stub, sink) = start_stub().await;
    let api = start_hosting(stub).await;
    let resp = api
        .create(json!({ "name": "whatsapp", "template_key": "whatsapp" }))
        .await;
    assert_eq!(resp.status(), 200, "create: {:?}", resp.text().await);
    let inst: Value = resp.json().await.unwrap();
    api.call("whatsapp", "list_chats", json!({}), None).await;
    let token = bearer_of(sink.lock().unwrap().last().unwrap()).to_string();

    let resp = api
        .client
        .delete(format!(
            "{}/v1/services/{}",
            api.base,
            inst["id"].as_str().unwrap()
        ))
        .header("Authorization", format!("Bearer {}", api.admin_key))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "delete: {:?}", resp.text().await);

    let seen = sink.lock().unwrap().clone();
    let close = seen
        .iter()
        .find(|s| s.tool.as_deref() == Some("session_close"))
        .unwrap_or_else(|| panic!("session_close was called: {seen:?}"));
    assert_eq!(bearer_of(close), token);
    assert_eq!(close.gateway_key.as_deref(), Some(PLATFORM_KEY));
    // Both gateways' session_close refuse to run without it.
    assert_eq!(close.arguments, Some(json!({ "confirm": true })));
}

// ── Device name (`pairing_start.device_name`) ───────────────────────────────
//
// The name WhatsApp lists under Linked devices. It is instance-configurable,
// so an org layer can brand every device its members pair. Precedence: caller
// argument > instance config > org-layer default > the gateway's own
// WHATSAPP_DEVICE_NAME (the argument is then omitted).

impl Api {
    /// An org layer over the shipped template that sets only
    /// `instance_defaults` — no masks, no extensions.
    async fn brand_devices(&self, device_name: &str) {
        let resp = self
            .admin_post(
                "/v1/templates",
                json!({
                    "extends": "whatsapp",
                    "key": "whatsapp",
                    "delta": {
                        "instance_defaults": { "config": { "device_name": device_name } }
                    },
                }),
            )
            .await;
        assert_eq!(resp.status(), 200, "layer: {:?}", resp.text().await);
    }

    /// The arguments of the last `tools/call` of `tool` the gateway saw.
    fn last_args(sink: &Sink, tool: &str) -> Value {
        sink.lock()
            .unwrap()
            .iter()
            .rev()
            .find(|s| s.tool.as_deref() == Some(tool))
            .unwrap_or_else(|| panic!("{tool} never reached the gateway"))
            .arguments
            .clone()
            .unwrap_or_else(|| json!({}))
    }
}

#[tokio::test]
async fn the_template_offers_the_device_name_as_instance_config() {
    let (stub, _sink) = start_stub().await;
    let api = start_hosting(stub).await;
    let detail: Value = api
        .client
        .get(format!("{}/v1/templates/whatsapp", api.base))
        .header("Authorization", format!("Bearer {}", api.agent_key))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let params = detail["instance_config_params"].as_array().unwrap();
    let field = params
        .iter()
        .find(|p| p["name"] == "device_name")
        .unwrap_or_else(|| panic!("device_name missing: {params:?}"));
    assert_eq!(field["type"], "string");
    assert_eq!(field["required"], false);
    assert!(
        field["description"]
            .as_str()
            .unwrap()
            .contains("WHATSAPP_DEVICE_NAME"),
        "{field}"
    );
}

#[tokio::test]
async fn with_no_default_anywhere_the_gateway_names_the_device() {
    let (stub, sink) = start_stub().await;
    let api = start_hosting(stub).await;
    let resp = api
        .create(json!({ "name": "whatsapp", "template_key": "whatsapp" }))
        .await;
    assert_eq!(resp.status(), 200, "create: {:?}", resp.text().await);

    api.call("whatsapp", "pairing_start", json!({}), None).await;
    let args = Api::last_args(&sink, "pairing_start");
    assert!(
        args.get("device_name").is_none(),
        "the argument is left out so WHATSAPP_DEVICE_NAME applies: {args}"
    );
}

/// The Overfolder case: an org layer that sets only the device name. It stays
/// derived from the shipped template, so the platform key is still released.
#[tokio::test]
async fn an_org_layer_default_names_the_device_and_keeps_the_platform_key() {
    let (stub, sink) = start_stub().await;
    let api = start_hosting(stub).await;
    api.brand_devices("Overfolder").await;

    let resp = api
        .create(json!({ "name": "whatsapp", "template_key": "whatsapp" }))
        .await;
    assert_eq!(resp.status(), 200, "create: {:?}", resp.text().await);
    api.call("whatsapp", "pairing_start", json!({}), None).await;

    assert_eq!(
        Api::last_args(&sink, "pairing_start")["device_name"],
        "Overfolder"
    );
    let seen = sink.lock().unwrap().clone();
    let call = seen
        .iter()
        .rev()
        .find(|s| s.tool.as_deref() == Some("pairing_start"))
        .unwrap();
    assert_eq!(
        call.gateway_key.as_deref(),
        Some(PLATFORM_KEY),
        "an instance_defaults-only layer is still derived: platform_gate holds"
    );
}

#[tokio::test]
async fn instance_config_and_caller_argument_each_beat_the_org_default() {
    let (stub, sink) = start_stub().await;
    let api = start_hosting(stub).await;
    api.brand_devices("Overfolder").await;

    // Instance pin over the layer default.
    let resp = api
        .create(json!({
            "name": "whatsapp",
            "template_key": "whatsapp",
            "config": { "device_name": "Support desk" },
        }))
        .await;
    assert_eq!(resp.status(), 200, "create: {:?}", resp.text().await);
    api.call("whatsapp", "pairing_start", json!({}), None).await;
    assert_eq!(
        Api::last_args(&sink, "pairing_start")["device_name"],
        "Support desk"
    );

    // Caller argument over both.
    api.call(
        "whatsapp",
        "pairing_start",
        json!({ "device_name": "My laptop" }),
        None,
    )
    .await;
    assert_eq!(
        Api::last_args(&sink, "pairing_start")["device_name"],
        "My laptop"
    );
}

/// The reviewer sees the name that will actually be sent, even when nobody
/// typed it: the default is applied before the approval is minted.
#[tokio::test]
async fn the_approval_discloses_the_defaulted_device_name() {
    let (stub, sink) = start_stub().await;
    let api = start_hosting(stub).await;
    api.brand_devices("Overfolder").await;

    // Not covered by `whatsapp:**`, so the call waits for approval.
    let resp = api
        .create(json!({ "name": "wa_review", "template_key": "whatsapp" }))
        .await;
    assert_eq!(resp.status(), 200, "create: {:?}", resp.text().await);
    let exec: Value = api
        .client
        .post(format!("{}/v1/actions/call", api.base))
        .header("Authorization", format!("Bearer {}", api.agent_key))
        .json(&json!({ "service": "wa_review", "action": "pairing_start", "params": {} }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exec["status"], "pending_approval", "{exec}");
    assert!(
        sink.lock()
            .unwrap()
            .iter()
            .all(|s| s.tool.as_deref() != Some("pairing_start")),
        "nothing is sent before approval"
    );

    let approval: Value = api
        .client
        .get(format!(
            "{}/v1/approvals/{}",
            api.base,
            exec["approval_id"].as_str().unwrap()
        ))
        .header("Authorization", format!("Bearer {}", api.admin_key))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let disclosed = approval["disclosed_fields"]
        .as_array()
        .unwrap_or_else(|| panic!("disclosed_fields missing: {approval}"));
    let line = disclosed
        .iter()
        .find(|f| f["label"] == "Device name")
        .unwrap_or_else(|| panic!("no Device name line: {disclosed:?}"));
    assert_eq!(line["value"], "Overfolder");
}

// ── Cloud Run IAM (`require_iam`) ────────────────────────────────────

/// With IAM on, every call to the platform gateway carries the ID token for
/// its audience next to the key, and `Authorization` is still the session
/// token. One metadata fetch serves every call while the token is fresh.
#[tokio::test]
async fn iam_on_sends_the_id_token_next_to_both_keys() {
    let (stub, sink) = start_stub().await;
    let (metadata, fetches) = fake_metadata().await;
    let api = start_hosting_with(stub, Some(metadata)).await;
    let resp = api
        .create(json!({ "name": "whatsapp", "template_key": "whatsapp" }))
        .await;
    assert_eq!(resp.status(), 200, "create: {:?}", resp.text().await);

    api.call("whatsapp", "list_chats", json!({}), None).await;
    api.call("whatsapp", "list_chats", json!({}), None).await;

    let seen = sink.lock().unwrap().clone();
    let calls: Vec<&Seen> = seen
        .iter()
        .filter(|s| s.tool.as_deref() == Some("list_chats"))
        .collect();
    assert_eq!(calls.len(), 2, "{seen:?}");
    for c in &calls {
        let iam = c.iam.as_deref().expect("ID token sent");
        assert_eq!(iam_audience_of(iam), AUDIENCE);
        assert_eq!(c.gateway_key.as_deref(), Some(PLATFORM_KEY));
        let bearer = bearer_of(c);
        assert!(
            bearer.len() == 43 && !bearer.contains('.'),
            "session token unchanged: {bearer}"
        );
    }
    assert_eq!(
        fetches.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the token is cached"
    );
}

/// A media transfer is an HTTP fetch, not an MCP call: it carries the token
/// too, because it carries the platform key.
#[tokio::test]
async fn iam_on_media_fetch_carries_the_id_token() {
    let (stub, sink) = start_stub().await;
    let (metadata, _) = fake_metadata().await;
    let api = start_hosting_with(stub, Some(metadata)).await;
    let resp = api
        .create(json!({ "name": "whatsapp", "template_key": "whatsapp" }))
        .await;
    assert_eq!(resp.status(), 200, "create: {:?}", resp.text().await);
    let body = api
        .call(
            "whatsapp",
            "download_media",
            json!({ "chat_jid": "34600@s.whatsapp.net", "message_id": "M1" }),
            Some("url"),
        )
        .await;
    let result: Value = serde_json::from_str(body["result"]["body"].as_str().unwrap()).unwrap();
    let url = result["download_url"].as_str().expect("download_url");
    let file = api.client.get(url).send().await.unwrap();
    assert_eq!(file.status(), 200);

    let seen = sink.lock().unwrap().clone();
    let fetch = seen.last().unwrap();
    assert_eq!(fetch.path, "/media");
    assert_eq!(fetch.gateway_key.as_deref(), Some(PLATFORM_KEY));
    assert_eq!(
        iam_audience_of(fetch.iam.as_deref().expect("token")),
        AUDIENCE
    );
}

/// `auth.release_tool` on instance deletion goes through the same gate.
#[tokio::test]
async fn iam_on_session_close_on_delete_carries_the_id_token() {
    let (stub, sink) = start_stub().await;
    let (metadata, _) = fake_metadata().await;
    let api = start_hosting_with(stub, Some(metadata)).await;
    let resp = api
        .create(json!({ "name": "whatsapp", "template_key": "whatsapp" }))
        .await;
    assert_eq!(resp.status(), 200, "create: {:?}", resp.text().await);
    let inst: Value = resp.json().await.unwrap();
    api.call("whatsapp", "list_chats", json!({}), None).await;

    let resp = api
        .client
        .delete(format!(
            "{}/v1/services/{}",
            api.base,
            inst["id"].as_str().unwrap()
        ))
        .header("Authorization", format!("Bearer {}", api.admin_key))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "delete: {:?}", resp.text().await);

    let seen = sink.lock().unwrap().clone();
    let close = seen
        .iter()
        .find(|s| s.tool.as_deref() == Some("session_close"))
        .unwrap_or_else(|| panic!("session_close was called: {seen:?}"));
    assert_eq!(
        iam_audience_of(close.iam.as_deref().expect("token")),
        AUDIENCE
    );
}

/// A tenant-chosen URL never matches the platform pin: no key, no token.
#[tokio::test]
async fn iam_on_own_server_never_receives_the_id_token() {
    let (stub, sink) = start_stub().await;
    let (metadata, fetches) = fake_metadata().await;
    let api = start_hosting_with(stub, Some(metadata)).await;
    let resp = api
        .client
        .put(format!("{}/v1/secrets/my_container_token", api.base))
        .header("Authorization", format!("Bearer {}", api.agent_key))
        .json(&json!({ "value": "container-token" }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let resp = api
        .create(json!({
            "name": "whatsapp",
            "template_key": "whatsapp",
            "url": format!("http://{stub}/mcp"),
            "secret_name": "my_container_token",
        }))
        .await;
    assert_eq!(resp.status(), 200, "create: {:?}", resp.text().await);
    api.call("whatsapp", "list_chats", json!({}), None).await;

    let seen = sink.lock().unwrap().clone();
    let last = seen.last().unwrap();
    assert_eq!(last.gateway_key, None);
    assert_eq!(last.iam, None);
    assert_eq!(fetches.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// No token, no request: the call fails with a clear error and the gateway
/// sees nothing.
#[tokio::test]
async fn iam_on_without_a_token_fails_before_sending() {
    let (stub, sink) = start_stub().await;
    let api = start_hosting_with(stub, Some("http://127.0.0.1:9".into())).await;
    let resp = api
        .create(json!({ "name": "whatsapp", "template_key": "whatsapp" }))
        .await;
    assert_eq!(resp.status(), 200, "create: {:?}", resp.text().await);

    let resp = api
        .client
        .post(format!("{}/v1/actions/call", api.base))
        .header("Authorization", format!("Bearer {}", api.agent_key))
        .json(&json!({ "service": "whatsapp", "action": "list_chats", "params": {} }))
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let body = resp.text().await.unwrap();
    assert!(!status.is_success(), "{status}: {body}");
    assert!(body.contains("Google ID token"), "{body}");
    assert!(
        sink.lock()
            .unwrap()
            .iter()
            .all(|s| s.tool.as_deref() != Some("list_chats")),
        "the call never reached the gateway"
    );
}

/// File a gated `download_media`, approve it, and replay it the way the agent
/// does after an in-client approval: `POST /v1/approvals/{id}/call`. Returns
/// the replayed execution.
async fn approve_and_replay_download(api: &Api, deliver: Option<&str>) -> Value {
    let mut body = json!({
        "service": "whatsapp",
        "action": "download_media",
        "params": { "chat_jid": "34600@s.whatsapp.net", "message_id": "M1" },
    });
    if let Some(d) = deliver {
        body["deliver"] = json!(d);
    }
    let resp = api
        .client
        .post(format!("{}/v1/actions/call", api.base))
        .header("Authorization", format!("Bearer {}", api.agent_key))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202, "gated: {:?}", resp.text().await);
    let pending: Value = resp.json().await.unwrap();
    let id = pending["approval_id"].as_str().unwrap().to_string();

    let resp = api
        .client
        .post(format!("{}/v1/approvals/{id}/resolve", api.base))
        .header("Authorization", format!("Bearer {}", api.admin_key))
        .json(&json!({ "resolution": "allow" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "resolve: {:?}", resp.text().await);

    let resp = api
        .client
        .post(format!("{}/v1/approvals/{id}/call", api.base))
        .header("Authorization", format!("Bearer {}", api.agent_key))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["execution"]["status"], "executed", "{body}");
    body["execution"].clone()
}

/// A one-time approval of a download used to be a dead end: the replay
/// dropped `deliver: "url"` and handed back the gateway's internal
/// `/media/<sha>` path. The URL is now minted at replay, and its fetch goes
/// through the same same-origin, platform-key and Cloud Run IAM rules as an
/// ungated call's.
#[tokio::test]
async fn approved_download_media_returns_a_url_that_fetches_through_iam() {
    let (stub, sink) = start_stub().await;
    let (metadata, _) = fake_metadata().await;
    let api = start_hosting_ungranted(stub, Some(metadata)).await;
    let resp = api
        .create(json!({ "name": "whatsapp", "template_key": "whatsapp" }))
        .await;
    assert_eq!(resp.status(), 200, "create: {:?}", resp.text().await);

    let execution = approve_and_replay_download(&api, Some("url")).await;
    let result: Value =
        serde_json::from_str(execution["result"]["body"].as_str().unwrap()).unwrap();
    let url = result["download_url"].as_str().expect("download_url");
    assert!(url.starts_with(&api.base), "ours: {url}");
    assert_eq!(result["mime"], "image/png");
    assert!(result.get("media_path").is_none(), "{result}");
    let token = bearer_of(sink.lock().unwrap().last().unwrap()).to_string();

    let file = api.client.get(url).send().await.unwrap();
    assert_eq!(file.status(), 200);
    assert_eq!(file.bytes().await.unwrap().as_ref(), b"png");

    let seen = sink.lock().unwrap().clone();
    let fetch = seen.last().unwrap();
    assert_eq!(fetch.path, "/media");
    assert_eq!(
        fetch.authorization.as_deref(),
        Some(&*format!("Bearer {token}"))
    );
    assert_eq!(fetch.gateway_key.as_deref(), Some(PLATFORM_KEY));
    assert_eq!(
        iam_audience_of(fetch.iam.as_deref().expect("token")),
        AUDIENCE
    );
}

/// Without `deliver`, the approved replay still hands back the raw result.
#[tokio::test]
async fn approved_download_media_without_deliver_returns_the_raw_result() {
    let (stub, sink) = start_stub().await;
    let api = start_hosting_ungranted(stub, None).await;
    let resp = api
        .create(json!({ "name": "whatsapp", "template_key": "whatsapp" }))
        .await;
    assert_eq!(resp.status(), 200, "create: {:?}", resp.text().await);

    let execution = approve_and_replay_download(&api, None).await;
    let body = execution["result"]["body"].as_str().unwrap();
    assert!(body.contains(&format!("/media/{MEDIA_SHA}")), "{body}");
    assert!(!body.contains("download_url"), "{body}");
    assert!(
        sink.lock().unwrap().iter().all(|s| s.path != "/media"),
        "nothing fetched the media"
    );
}
