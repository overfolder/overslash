//! Telegram two-step verification on the hosted gateway: an instance's
//! optional `telegram_2fa_password` credential rides `X-Telegram-Password`
//! on the pairing tools only (`x-overslash-mcp.auth.headers`), never as an
//! argument and never on any other tool.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::{Json, Router, extract::State, http::HeaderMap, routing::post};
use reqwest::Client;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use crate::common;

const HOST: &str = "telegram-mcp.hosted.test";
const PLATFORM_KEY: &str = "platform-telegram-key";
/// Not ASCII on purpose: a Telegram password can be any text.
const PASSWORD: &str = "pässwörd ü 2fa";

#[derive(Clone, Debug)]
struct Seen {
    method: String,
    tool: Option<String>,
    password: Option<Vec<u8>>,
    arguments: Option<Value>,
}

type Sink = Arc<Mutex<Vec<Seen>>>;

async fn mcp(State(sink): State<Sink>, headers: HeaderMap, Json(req): Json<Value>) -> Json<Value> {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let tool = req
        .pointer("/params/name")
        .and_then(Value::as_str)
        .map(str::to_string);
    sink.lock().unwrap().push(Seen {
        method: method.clone(),
        tool: tool.clone(),
        password: headers
            .get("x-telegram-password")
            .map(|v| v.as_bytes().to_vec()),
        arguments: req.pointer("/params/arguments").cloned(),
    });
    let result = match method.as_str() {
        "initialize" => json!({
            "protocolVersion": "2025-06-18",
            "serverInfo": { "name": "stub-hosted-telegram", "version": "0" },
            "capabilities": {}
        }),
        "tools/call" => json!({
            "content": [{ "type": "text", "text": "{}" }],
            "structuredContent": { "status": "awaiting_scan", "code": "tg://login?token=x" },
            "isError": false
        }),
        _ => json!({}),
    };
    Json(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

async fn start_stub() -> (SocketAddr, Sink) {
    common::allow_loopback_ssrf();
    let sink: Sink = Arc::default();
    let app = Router::new()
        .route("/mcp", post(mcp))
        .with_state(sink.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (addr, sink)
}

struct Api {
    base: String,
    client: Client,
    agent_key: String,
}

/// A deployment hosting the Telegram gateway at `HOST`, routed to the stub.
async fn start_hosting(stub: SocketAddr) -> Api {
    let pool = common::test_pool().await;
    let vars = overslash_core::template_vars::Vars::from_pairs([(
        "TELEGRAM_MCP_URL",
        format!("https://{HOST}/mcp").as_str(),
    )]);
    let (base, client) = common::start_api_with_registry_vars(pool, None, vars, move |cfg| {
        cfg.platform_credentials = vec![overslash_api::config::PlatformCredential {
            secret_name: "telegram_gateway_key".into(),
            host: HOST.into(),
            value: PLATFORM_KEY.into(),
            template: "telegram".into(),
            iam_audience: None,
        }];
        cfg.service_base_overrides
            .insert(HOST.into(), format!("http://{stub}"));
    })
    .await;
    let (_org, agent_ident, agent_key, admin_key) =
        common::bootstrap_org_identity(&base, &client).await;
    let resp = client
        .post(format!("{base}/v1/permissions"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({
            "identity_id": agent_ident,
            "action_pattern": "telegram:**",
            "effect": "allow",
        }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "permission: {}", resp.status());
    Api {
        base,
        client,
        agent_key,
    }
}

impl Api {
    async fn put_secret(&self, name: &str, value: &str) {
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

    async fn create(&self, body: Value) -> Value {
        let resp = self
            .client
            .post(format!("{}/v1/services", self.base))
            .header("Authorization", format!("Bearer {}", self.agent_key))
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let body: Value = resp.json().await.unwrap();
        assert_eq!(status, 200, "create: {body}");
        body
    }

    async fn call(&self, action: &str, params: Value) -> Value {
        let resp = self
            .client
            .post(format!("{}/v1/actions/call", self.base))
            .header("Authorization", format!("Bearer {}", self.agent_key))
            .json(&json!({ "service": "telegram", "action": action, "params": params }))
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let body: Value = resp.json().await.unwrap();
        assert_eq!(status, 200, "call {action}: {body}");
        body
    }
}

fn calls_of<'a>(seen: &'a [Seen], tool: &str) -> Vec<&'a Seen> {
    seen.iter()
        .filter(|s| s.method == "tools/call" && s.tool.as_deref() == Some(tool))
        .collect()
}

#[tokio::test]
async fn the_2fa_password_rides_the_pairing_tools_only() {
    let (stub, sink) = start_stub().await;
    let api = start_hosting(stub).await;
    api.put_secret("telegram_2fa_password", PASSWORD).await;

    let inst = api
        .create(json!({
            "name": "telegram",
            "template_key": "telegram",
            "credentials": { "telegram_2fa_password": "telegram_2fa_password" }
        }))
        .await;
    // The bearer is still minted: the header credential is not the bearer.
    let bearer = inst["secret_name"].as_str().expect("token bound");
    assert!(bearer.starts_with("telegram_session_"), "{inst}");
    assert!(
        inst["credentials"]["telegram_2fa_password"]
            .as_str()
            .is_some_and(|b| b.ends_with("telegram_2fa_password")),
        "{inst}"
    );

    let started = api.call("pairing_start", json!({})).await;
    api.call("pairing_complete", json!({ "wait_seconds": 0 }))
        .await;
    api.call("get_messages", json!({ "chat_id": "me" })).await;

    let seen = sink.lock().unwrap().clone();
    for tool in ["pairing_start", "pairing_complete"] {
        let calls = calls_of(&seen, tool);
        assert!(!calls.is_empty(), "{tool} reached the gateway: {seen:?}");
        for c in calls {
            assert_eq!(
                c.password.as_deref(),
                Some(PASSWORD.as_bytes()),
                "{tool} carries the password, byte for byte"
            );
        }
    }
    let other = calls_of(&seen, "get_messages");
    assert!(!other.is_empty(), "{seen:?}");
    assert!(
        other.iter().all(|c| c.password.is_none()),
        "never on any other tool: {other:?}"
    );
    // Never an argument, and never echoed back to the agent.
    for s in &seen {
        let args = s
            .arguments
            .as_ref()
            .map(Value::to_string)
            .unwrap_or_default();
        assert!(!args.contains(PASSWORD), "{s:?}");
    }
    assert!(!started.to_string().contains(PASSWORD), "{started}");
}

#[tokio::test]
async fn without_a_bound_password_no_header_is_sent() {
    let (stub, sink) = start_stub().await;
    let api = start_hosting(stub).await;
    // A secret under the default name, bound to nothing: an unbound header
    // credential is not looked up by name.
    api.put_secret("telegram_2fa_password", PASSWORD).await;

    api.create(json!({ "name": "telegram", "template_key": "telegram" }))
        .await;
    api.call("pairing_start", json!({})).await;

    let seen = sink.lock().unwrap().clone();
    let calls = calls_of(&seen, "pairing_start");
    assert!(!calls.is_empty(), "{seen:?}");
    assert!(calls.iter().all(|c| c.password.is_none()), "{calls:?}");
}

#[tokio::test]
async fn template_detail_lists_the_password_apart_from_the_bearer() {
    let (stub, _sink) = start_stub().await;
    let api = start_hosting(stub).await;
    let detail: Value = api
        .client
        .get(format!("{}/v1/templates/telegram", api.base))
        .header("Authorization", format!("Bearer {}", api.agent_key))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let header_secrets = detail["mcp"]["header_secrets"]
        .as_array()
        .unwrap_or_else(|| panic!("header_secrets listed: {detail}"));
    assert_eq!(header_secrets.len(), 1, "{detail}");
    assert_eq!(header_secrets[0]["key"], "telegram_2fa_password");
    assert_eq!(header_secrets[0]["optional"], true);
    // Not an HTTP credential slot: the bearer keeps the scalar.
    assert!(
        detail["secrets"].as_array().is_none_or(Vec::is_empty),
        "{detail}"
    );
}

#[tokio::test]
async fn an_unknown_credential_is_still_refused() {
    let (stub, _sink) = start_stub().await;
    let api = start_hosting(stub).await;
    let resp = api
        .client
        .post(format!("{}/v1/services", api.base))
        .header("Authorization", format!("Bearer {}", api.agent_key))
        .json(&json!({
            "name": "telegram",
            "template_key": "telegram",
            "credentials": { "telegram_password": "x" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let body = resp.text().await.unwrap();
    assert!(body.contains("telegram_2fa_password"), "{body}");
}
