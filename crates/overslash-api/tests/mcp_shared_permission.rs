//! `x-overslash-permission` on MCP tools: the hosted gateways' pairing tools
//! share one key, so remembering the approval of `pairing_start` also covers
//! `pairing_complete`, and nothing else on the service.

use std::net::SocketAddr;

use axum::{Json, Router, routing::post};
use reqwest::Client;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use crate::common;

const HOST: &str = "gateway.shared-permission.test";

async fn mcp(Json(req): Json<Value>) -> Json<Value> {
    let result = match req.get("method").and_then(Value::as_str) {
        Some("initialize") => json!({
            "protocolVersion": "2025-06-18",
            "serverInfo": { "name": "stub-gateway", "version": "0" },
            "capabilities": {}
        }),
        Some("tools/call") => json!({
            "content": [{ "type": "text", "text": "{}" }],
            "isError": false
        }),
        _ => json!({}),
    };
    Json(json!({ "jsonrpc": "2.0", "id": req.get("id"), "result": result }))
}

async fn start_stub() -> SocketAddr {
    common::allow_loopback_ssrf();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().route("/mcp", post(mcp));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

struct Api {
    base: String,
    client: Client,
}

impl Api {
    async fn send(&self, method: &str, path: &str, key: &str, body: Value) -> (u16, Value) {
        let resp = self
            .client
            .request(method.parse().unwrap(), format!("{}{path}", self.base))
            .header("Authorization", format!("Bearer {key}"))
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        (status, resp.json().await.unwrap_or(Value::Null))
    }
}

async fn remembering_pairing_start_covers_the_pairing_flow_only(template: &str) {
    let stub = start_stub().await;
    let pool = common::test_pool().await;
    let (base, client) = common::start_api_with_registry_vars(
        pool,
        None,
        overslash_core::template_vars::Vars::default(),
        move |cfg| {
            cfg.service_base_overrides
                .insert(HOST.into(), format!("http://{stub}"));
        },
    )
    .await;
    let (_org, _agent, agent_key, admin_key) = common::bootstrap_org_identity(&base, &client).await;
    let api = Api { base, client };

    let (s, b) = api
        .send(
            "PUT",
            "/v1/secrets/gw_token",
            &agent_key,
            json!({ "value": "tok" }),
        )
        .await;
    assert!(s < 300, "secret: {b}");
    let (s, b) = api
        .send(
            "POST",
            "/v1/services",
            &agent_key,
            json!({
                "name": "gw",
                "template_key": template,
                "url": format!("https://{HOST}/mcp"),
                "secret_name": "gw_token",
            }),
        )
        .await;
    assert_eq!(s, 200, "create: {b}");

    let call = |action: &'static str, params: Value| {
        let (api, key) = (&api, &agent_key);
        async move {
            api.send(
                "POST",
                "/v1/actions/call",
                key,
                json!({ "service": "gw", "action": action, "params": params }),
            )
            .await
        }
    };

    let (s, pending) = call("pairing_start", json!({})).await;
    assert_eq!(s, 202, "{pending}");
    let id = pending["approval_id"].as_str().unwrap();
    let (_, approval) = api
        .send("GET", &format!("/v1/approvals/{id}"), &admin_key, json!({}))
        .await;
    assert_eq!(approval["permission_keys"], json!(["gw:pairing:*"]));
    // The reviewer and the tags still name the tool that was called.
    let detail: Value = serde_json::from_str(approval["action_detail"].as_str().unwrap()).unwrap();
    assert_eq!(detail["action"], "pairing_start", "{approval}");
    assert!(
        approval["tags"]
            .as_array()
            .unwrap()
            .contains(&json!("action:pairing_start")),
        "{approval}"
    );

    let (s, b) = api
        .send(
            "POST",
            &format!("/v1/approvals/{id}/resolve"),
            &admin_key,
            json!({ "resolution": "allow_remember", "remember_keys": ["gw:pairing:*"] }),
        )
        .await;
    assert_eq!(s, 200, "resolve: {b}");
    // Rules land once the approved call has run. An auto-call may win the race.
    let _ = api
        .send(
            "POST",
            &format!("/v1/approvals/{id}/call"),
            &agent_key,
            json!({}),
        )
        .await;

    let mut last = (0, Value::Null);
    for _ in 0..50 {
        last = call("pairing_complete", json!({ "wait_seconds": 0 })).await;
        if last.0 == 200 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(last.0, 200, "pairing_complete is covered: {}", last.1);

    let (s, b) = call("session_close", json!({ "confirm": true })).await;
    assert_eq!(s, 202, "closing the session is not part of the grant: {b}");
}

#[tokio::test]
async fn telegram_pairing_shares_one_permission() {
    remembering_pairing_start_covers_the_pairing_flow_only("telegram").await;
}

#[tokio::test]
async fn whatsapp_pairing_shares_one_permission() {
    remembering_pairing_start_covers_the_pairing_flow_only("whatsapp").await;
}
