//! The in-client approval dialog for `overslash_read`.
//!
//! A read that needs approval (a sensitive read, or a grant with
//! `auto_approve_reads` off) gets the same dialog `overslash_call` does: an
//! `input_required` round trip on 2026-07-28, an `elicitation/create` over SSE
//! on 2025-06-18, and the URL-mode dashboard link when the form is not
//! available. Reuses the gated `echo` service of `mcp_modern_protocol`, whose
//! one tool is read-class.

// Asserts on `approvals` / `permission_rules` rows directly.
#![allow(clippy::disallowed_methods)]

use crate::mcp_modern_protocol::{
    Fx, claude_code_caps, envelope_of, modern, only_pending_approval, setup,
};

use std::time::Duration;

use overslash_db::repos as db;
use serde_json::{Value, json};
use uuid::Uuid;

const READ: &str = "overslash_read";

fn allow() -> Value {
    json!({ "decision": { "action": "accept", "content": { "decision": "allow" } } })
}

/// A fresh `overslash_read` (or `tool`) call on the modern era.
async fn first_leg(fx: &Fx, tool: &str, x: &str, caps: Value) -> Value {
    let (status, body) = modern(
        fx,
        "tools/call",
        json!({ "name": tool, "arguments": fx.call_args(x) }),
        caps,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    body["result"].clone()
}

/// The retry leg of a modern call: same arguments, plus the answer and the
/// echoed state.
async fn retry(fx: &Fx, tool: &str, x: &str, request_state: &str, answer: Value) -> Value {
    let (status, body) = modern(
        fx,
        "tools/call",
        json!({
            "name": tool,
            "arguments": fx.call_args(x),
            "inputResponses": answer,
            "requestState": request_state,
        }),
        claude_code_caps(),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    body
}

fn result_text(result: &Value) -> &str {
    result["content"][0]["text"].as_str().expect("text block")
}

// ── 2026-07-28 ─────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_gated_read_opens_the_dialog_and_allow_runs_it_once() {
    let fx = setup().await;

    let first = first_leg(&fx, READ, "read-yes", claude_code_caps()).await;
    assert_eq!(first["resultType"], "input_required", "{first}");
    let ask = &first["inputRequests"]["decision"];
    assert_eq!(ask["method"], "elicitation/create");
    assert_eq!(ask["params"]["mode"], "form");
    let state = first["requestState"].as_str().expect("requestState");
    let approval_id = only_pending_approval(&fx).await;

    let body = retry(&fx, READ, "read-yes", state, allow()).await;
    let r = &body["result"];
    assert_eq!(r["resultType"], "complete", "{body}");
    assert!(r.get("isError").is_none(), "{body}");
    assert!(
        result_text(r).contains("read-yes"),
        "the read really ran: {body}"
    );
    assert_eq!(fx.approval_status(&approval_id).await, "allowed");

    // Answering the same state again must not run the read a second time or
    // open another approval.
    let again = retry(&fx, READ, "read-yes", state, allow()).await;
    assert!(again.get("error").is_none(), "{again}");
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM approvals WHERE identity_id = $1")
        .bind(fx.agent_id)
        .fetch_one(&fx.pool)
        .await
        .unwrap();
    assert_eq!(rows, 1, "a retry never dispatches the read again");
}

#[tokio::test]
async fn a_read_state_does_not_answer_an_overslash_call_retry() {
    let fx = setup().await;
    let first = first_leg(&fx, READ, "bound", claude_code_caps()).await;
    let state = first["requestState"].as_str().unwrap().to_string();
    let approval_id = only_pending_approval(&fx).await;

    // The digest binds the tool name: the same arguments under
    // `overslash_call` are a different request.
    let body = retry(&fx, "overslash_call", "bound", &state, allow()).await;
    assert_eq!(body["error"]["code"], -32602, "{body}");
    assert_eq!(fx.approval_status(&approval_id).await, "pending");
}

#[tokio::test]
async fn decline_denies_a_read_and_cancel_leaves_it_pending_with_a_cooldown() {
    let fx = setup().await;

    let first = first_leg(&fx, READ, "read-no", claude_code_caps()).await;
    let state = first["requestState"].as_str().unwrap().to_string();
    let denied_id = only_pending_approval(&fx).await;
    let body = retry(
        &fx,
        READ,
        "read-no",
        &state,
        json!({ "decision": { "action": "decline" } }),
    )
    .await;
    assert_eq!(body["result"]["isError"], true, "{body}");
    assert_eq!(fx.approval_status(&denied_id).await, "denied");

    let first = first_leg(&fx, READ, "read-later", claude_code_caps()).await;
    let state = first["requestState"].as_str().unwrap().to_string();
    let pending_id = only_pending_approval(&fx).await;
    let body = retry(
        &fx,
        READ,
        "read-later",
        &state,
        json!({ "decision": { "action": "cancel" } }),
    )
    .await;
    let r = &body["result"];
    assert_eq!(r["resultType"], "complete", "{body}");
    assert!(r.get("isError").is_none(), "{body}");
    let env = envelope_of(r);
    assert_eq!(env["status"], "pending_approval");
    assert_eq!(env["approval_id"], json!(pending_id));
    assert_eq!(fx.approval_status(&pending_id).await, "pending");

    // The cooldown after a cancel covers reads too: no second dialog.
    let again = first_leg(&fx, READ, "read-later", claude_code_caps()).await;
    assert_eq!(again["resultType"], "complete", "{again}");
    assert_eq!(envelope_of(&again)["status"], "pending_approval");
}

#[tokio::test]
async fn allow_and_remember_on_a_read_lets_the_next_read_run_unasked() {
    let fx = setup().await;

    let first = first_leg(&fx, READ, "remembered", claude_code_caps()).await;
    let state = first["requestState"].as_str().unwrap().to_string();
    let approval_id = only_pending_approval(&fx).await;

    let second = retry(
        &fx,
        READ,
        "remembered",
        &state,
        json!({ "decision": { "action": "accept", "content": { "decision": "allow_remember" } } }),
    )
    .await;
    let r = &second["result"];
    assert_eq!(r["resultType"], "input_required", "{second}");
    assert!(r["inputRequests"]["remember"].is_object(), "{second}");
    let next_state = r["requestState"].as_str().unwrap();

    let done = retry(
        &fx,
        READ,
        "remembered",
        next_state,
        json!({ "remember": { "action": "accept", "content": { "ttl": "1h" } } }),
    )
    .await;
    assert_eq!(done["result"]["resultType"], "complete", "{done}");
    assert!(done["result"].get("isError").is_none(), "{done}");
    assert!(
        result_text(&done["result"]).contains("remembered"),
        "{done}"
    );
    assert_eq!(fx.approval_status(&approval_id).await, "allowed");

    // The saved rule covers the next matching read: it runs straight away.
    let next = first_leg(&fx, READ, "remembered", claude_code_caps()).await;
    assert_eq!(next["resultType"], "complete", "{next}");
    assert!(next.get("isError").is_none(), "{next}");
    assert!(result_text(&next).contains("remembered"), "{next}");
}

#[tokio::test]
async fn a_read_without_form_support_gets_the_envelope() {
    let fx = setup().await;
    for caps in [json!({}), json!({ "roots": { "listChanged": true } })] {
        let r = first_leg(&fx, READ, "plain", caps.clone()).await;
        assert_eq!(r["resultType"], "complete", "caps {caps}: {r}");
        assert_eq!(envelope_of(&r)["status"], "pending_approval", "caps {caps}");
    }
}

#[tokio::test]
async fn an_opted_out_read_is_a_dashboard_link_that_finishes_the_read() {
    let fx = setup().await;
    db::mcp_client_agent_binding::set_elicitation_opted_out_for_agent(&fx.pool, fx.agent_id, true)
        .await
        .unwrap();

    // Form-only: opted out, so the plain envelope.
    let r = first_leg(
        &fx,
        READ,
        "read-off",
        json!({ "elicitation": { "form": {} } }),
    )
    .await;
    assert_eq!(r["resultType"], "complete", "{r}");
    assert_eq!(envelope_of(&r)["status"], "pending_approval");

    // With URL mode declared: the approval is handed over as a link, and the
    // retry finishes the read once the user approves on the dashboard.
    let first = first_leg(&fx, READ, "read-link", claude_code_caps()).await;
    assert_eq!(first["resultType"], "input_required", "{first}");
    let ask = &first["inputRequests"]["url"];
    assert_eq!(ask["params"]["mode"], "url", "{first}");
    let approval_id = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM approvals WHERE identity_id = $1 AND status = 'pending'
          ORDER BY created_at DESC LIMIT 1",
    )
    .bind(fx.agent_id)
    .fetch_one(&fx.pool)
    .await
    .unwrap()
    .to_string();
    assert!(
        ask["params"]["url"]
            .as_str()
            .unwrap()
            .contains(&approval_id),
        "{ask}"
    );

    let state = first["requestState"].as_str().unwrap().to_string();
    let pending = {
        let (client, base, token) = (fx.client.clone(), fx.base.clone(), fx.token.clone());
        let args = fx.call_args("read-link");
        tokio::spawn(async move {
            let resp = client
                .post(format!("{base}/mcp"))
                .bearer_auth(&token)
                .header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", "2026-07-28")
                .header("Mcp-Method", "tools/call")
                .header("Mcp-Name", READ)
                .json(&json!({
                    "jsonrpc": "2.0", "id": 9, "method": "tools/call",
                    "params": {
                        "_meta": {
                            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                            "io.modelcontextprotocol/clientCapabilities": claude_code_caps(),
                        },
                        "name": READ,
                        "arguments": args,
                        "inputResponses": { "url": { "action": "accept" } },
                        "requestState": state,
                    },
                }))
                .send()
                .await
                .unwrap();
            crate::mcp_modern_protocol::response_body(resp).await
        })
    };
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let resp = fx
        .client
        .post(format!("{}/v1/approvals/{approval_id}/resolve", fx.base))
        .header(
            crate::common::auth(&fx.admin_key).0,
            crate::common::auth(&fx.admin_key).1,
        )
        .json(&json!({ "resolution": "allow" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "resolve: {:?}", resp.text().await);

    let done = tokio::time::timeout(Duration::from_secs(20), pending)
        .await
        .unwrap()
        .unwrap();
    let r = &done["result"];
    assert!(r.get("isError").is_none(), "{done}");
    assert!(result_text(r).contains("read-link"), "the read ran: {done}");
}

#[tokio::test]
async fn overslash_read_still_refuses_approval_id() {
    let fx = setup().await;
    let mut args = fx.call_args("x");
    args["approval_id"] = json!(Uuid::new_v4().to_string());
    let (_, body) = modern(
        &fx,
        "tools/call",
        json!({ "name": READ, "arguments": args }),
        claude_code_caps(),
    )
    .await;
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("approval_id")),
        "{body}"
    );
}

// ── 2025-06-18: the SSE stream ─────────────────────────────────────────────

/// Reads a `text/event-stream` response one `data:` event at a time.
struct Events {
    resp: reqwest::Response,
    buf: String,
}

impl Events {
    async fn next(&mut self) -> Value {
        loop {
            if let Some(end) = self.buf.find("\n\n") {
                let block: String = self.buf.drain(..end + 2).collect();
                let data: Vec<&str> = block
                    .lines()
                    .filter_map(|l| l.strip_prefix("data:"))
                    .map(str::trim)
                    .collect();
                if data.is_empty() {
                    continue; // keep-alive comment
                }
                return serde_json::from_str(&data.join("\n")).unwrap();
            }
            let chunk = tokio::time::timeout(Duration::from_secs(20), self.resp.chunk())
                .await
                .expect("stream stalled")
                .unwrap()
                .expect("stream ended early");
            self.buf.push_str(&String::from_utf8_lossy(&chunk));
        }
    }
}

/// A 2025-era connection that declared form elicitation at `initialize`.
async fn legacy_form_client(fx: &Fx) {
    db::oauth_mcp_client::update_initialize_state(
        &fx.pool,
        &fx.client_id,
        &json!({ "elicitation": { "form": {} } }),
        &json!({ "name": "claude-code", "version": "2.1.0" }),
        "2025-06-18",
        Uuid::new_v4(),
    )
    .await
    .unwrap();
}

async fn legacy_read(fx: &Fx, x: &str, accept_sse: bool) -> reqwest::Response {
    let accept = if accept_sse {
        "application/json, text/event-stream"
    } else {
        "application/json"
    };
    let resp = fx
        .client
        .post(format!("{}/mcp", fx.base))
        .bearer_auth(&fx.token)
        .header("Accept", accept)
        .json(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": READ, "arguments": fx.call_args(x) },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    resp
}

async fn legacy_answer(fx: &Fx, elicit_id: &str, result: Value) {
    let resp = fx
        .client
        .post(format!("{}/mcp", fx.base))
        .bearer_auth(&fx.token)
        .json(&json!({ "jsonrpc": "2.0", "id": elicit_id, "result": result }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202, "{:?}", resp.text().await);
}

#[tokio::test]
async fn legacy_read_streams_the_dialog_and_allow_returns_the_result() {
    let fx = setup().await;
    legacy_form_client(&fx).await;
    let mut events = Events {
        resp: legacy_read(&fx, "legacy-read", true).await,
        buf: String::new(),
    };

    let ask = events.next().await;
    assert_eq!(ask["method"], "elicitation/create", "{ask}");
    assert!(
        ask["params"]["requestedSchema"]["properties"]["decision"].is_object(),
        "{ask}"
    );
    let eid = ask["id"].as_str().unwrap().to_string();
    let approval_id = only_pending_approval(&fx).await;

    legacy_answer(
        &fx,
        &eid,
        json!({ "action": "accept", "content": { "decision": "allow" } }),
    )
    .await;
    let result = events.next().await;
    assert_eq!(result["id"], 1, "{result}");
    assert!(result["result"].get("isError").is_none(), "{result}");
    assert!(
        result_text(&result["result"]).contains("legacy-read"),
        "{result}"
    );
    assert_eq!(fx.approval_status(&approval_id).await, "allowed");
}

#[tokio::test]
async fn legacy_read_cancel_returns_the_pending_envelope() {
    let fx = setup().await;
    legacy_form_client(&fx).await;
    let mut events = Events {
        resp: legacy_read(&fx, "legacy-cancel", true).await,
        buf: String::new(),
    };
    let ask = events.next().await;
    let eid = ask["id"].as_str().unwrap().to_string();
    let approval_id = only_pending_approval(&fx).await;

    legacy_answer(&fx, &eid, json!({ "action": "cancel" })).await;
    let result = events.next().await;
    let env = envelope_of(&result["result"]);
    assert_eq!(env["status"], "pending_approval");
    assert_eq!(env["approval_id"], json!(approval_id));
    assert_eq!(fx.approval_status(&approval_id).await, "pending");
}

#[tokio::test]
async fn legacy_read_without_sse_gets_the_envelope() {
    let fx = setup().await;
    legacy_form_client(&fx).await;
    let resp = legacy_read(&fx, "legacy-json", false).await;
    let body: Value = resp.json().await.unwrap();
    assert_eq!(envelope_of(&body["result"])["status"], "pending_approval");
}
