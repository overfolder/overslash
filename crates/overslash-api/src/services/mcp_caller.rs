//! Mode-C MCP dispatch: resolve auth headers via the secret vault, call the
//! external server's JSON-RPC `tools/call`, and pack the result into the
//! same `ActionResult` shape HTTP actions produce.
//!
//! The envelope placed in `ActionResult.body` is stable:
//!
//! ```json
//! {
//!   "runtime": "mcp",
//!   "tool": "<name>",
//!   "structured": <structuredContent or null>,
//!   "content": [...content blocks, or Null],
//!   "is_error": false
//! }
//! ```
//!
//! Tool-level errors (`isError: true`) are returned inside the envelope, not
//! as an `AppError` — MCP models them as in-band. Transport errors (4xx/5xx,
//! broken JSON, protocol errors) short-circuit with `AppError::BadGateway`
//! and write nothing to the audit body.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use overslash_core::types::{ActionResult, McpAuth};
use overslash_db::scopes::OrgScope;
use serde_json::{Value, json};

use crate::AppState;
use crate::error::AppError;
use crate::services::{
    credential_scrub::CredentialScrubber,
    mcp_auth,
    mcp_client::{DEFAULT_MAX_BODY_BYTES, McpClient},
    ssrf_guard,
};

/// Total read/connect timeout for every outbound MCP call. Matches the
/// `fetch_openapi_url` import path so admins see consistent latency-bound
/// behavior across the two user-URL code paths.
const MCP_TIMEOUT: Duration = Duration::from_secs(30);

/// Error from [`invoke`]. `audit` carries a secret-safe `{kind, message}`
/// summary for the `action.executed` transport-error audit row — `Some`
/// only when the upstream server was actually contacted (transport /
/// JSON-RPC failures). Pre-flight failures (header resolution, SSRF
/// guard) keep it `None`, matching the HTTP path where secret-resolution
/// errors never produce an execution audit row.
pub struct McpInvokeError {
    pub app: AppError,
    pub audit: Option<Value>,
    /// Set when the failure was an oversized response — the `detail.size`
    /// block for the error row. See `services::response_size`.
    pub size: Option<super::response_size::ResponseSize>,
}

impl From<McpInvokeError> for AppError {
    fn from(e: McpInvokeError) -> Self {
        e.app
    }
}

/// Resolve auth headers and build an SSRF-pinned [`McpClient`] for `url`.
///
/// Shared by [`invoke`] (`tools/call`) and the instance-scoped resync route
/// (`tools/list`) so the two cannot drift on auth merging, host overrides,
/// SSRF pinning, or the timeout.
///
/// `oauth_header` is the out-of-band bearer for `McpAuth::OAuth`: the live
/// access token resolved by the action resolver (which has the owner-identity
/// and connection context that `resolve_headers` lacks). It is merged over
/// the vault-derived headers so it is never persisted in the resolved request.
///
/// `tool` is the tool this client is built to call. A per-tool secret header
/// (`McpSecretHeader`) is attached only when it names that tool; `None` (a
/// `tools/list`, or a display resolver running on an approval) gets none.
pub async fn build_client(
    state: &AppState,
    scope: &OrgScope,
    url: &str,
    auth: &McpAuth,
    oauth_header: Option<&overslash_core::types::AuthHeader>,
    tool: Option<&str>,
) -> Result<(McpClient, reqwest::header::HeaderMap), AppError> {
    let mut headers = mcp_auth::resolve_headers(state, scope, auth, url, tool).await?;

    if let Some(h) = oauth_header {
        let name = reqwest::header::HeaderName::from_bytes(h.name.as_bytes()).map_err(|_| {
            AppError::Internal(format!("invalid MCP auth header name `{}`", h.name))
        })?;
        // Only `resolve_headers` may set the platform gateway's IAM token.
        if name.as_str() == crate::services::serverless_auth::HEADER {
            return Err(AppError::BadRequest(format!(
                "`{}` cannot carry an OAuth token",
                h.name
            )));
        }
        let value = reqwest::header::HeaderValue::from_str(&h.value).map_err(|_| {
            AppError::Internal("resolved OAuth token is not a valid HTTP header value".into())
        })?;
        headers.insert(name, value);
    }

    // Apply the allow-list-gated host overrides so e2e tests
    // can route MCP calls at a local fake. Same semantics as the HTTP path
    // in `action_caller::call_action_request`.
    let resolved_url = state.config.apply_base_overrides(url);

    // SSRF guard: validate url's host resolves to a public IP and pin
    // the reqwest client to that IP so a compromised resolver cannot rebind
    // to an internal target between validation and connect. Timeouts live
    // on this client too — state.http_client has no per-request deadline.
    let (http, base, ip) =
        ssrf_guard::build_pinned_client_validated(&resolved_url, MCP_TIMEOUT).await?;
    // The bearer / OAuth token above rides this request — TLS or nothing,
    // unless the operator allow-listed where it lands (CASA 4.1.1).
    crate::services::outbound_tls::check_resolved(&base, &ip)?;
    Ok((
        McpClient::with_client_and_base(http, base, DEFAULT_MAX_BODY_BYTES),
        headers,
    ))
}

pub async fn invoke(
    state: &AppState,
    scope: &OrgScope,
    url: &str,
    auth: &McpAuth,
    tool: &str,
    arguments: &Value,
    oauth_header: Option<&overslash_core::types::AuthHeader>,
) -> Result<ActionResult, McpInvokeError> {
    let (client, headers) = build_client(state, scope, url, auth, oauth_header, Some(tool))
        .await
        .map_err(|app| McpInvokeError {
            app,
            audit: None,
            size: None,
        })?;

    // A server that echoes the bearer — in a tool result, an HTTP error body
    // or a JSON-RPC error message — must not hand it to the caller or the
    // audit capture. See `credential_scrub`.
    let scrubber = CredentialScrubber::from_headers(&headers);
    let start = Instant::now();
    let mut result = client
        .tools_call(&headers, tool, arguments)
        .await
        .map_err(|e| McpInvokeError {
            audit: Some(scrub_client_error(&e)),
            size: super::response_size::of_mcp_error(&e),
            app: scrub_app_error(&scrubber, map_client_error(e)),
        })?;
    let duration_ms = start.elapsed().as_millis() as u64;

    // Scrubbed while still parsed, so the envelope stays valid JSON.
    let hit_structured = result
        .structured
        .as_mut()
        .is_some_and(|v| scrubber.scrub_json(v));
    let hit_content = scrubber.scrub_json(&mut result.content);
    if hit_structured || hit_content {
        tracing::warn!(
            tool,
            "MCP tool result echoed an injected credential; redacted"
        );
    }

    let envelope = json!({
        "runtime": "mcp",
        "tool": tool,
        "structured": result.structured,
        "content": result.content,
        "is_error": result.is_error,
    });

    Ok(ActionResult {
        // 200 when the transport and JSON-RPC both succeeded, even if
        // is_error == true. Tool-level errors are in-band per the MCP spec.
        status_code: 200,
        headers: HashMap::new(),
        body: envelope.to_string(),
        duration_ms,
        filtered_body: None,
        wire_bytes: None,
        body_failed: false,
    })
}

/// Build the canonical `action.executed` audit detail for an MCP call,
/// shared between the inline executor (`routes/actions.rs`) and the
/// approval-replay path (`routes/approvals.rs`). Returns the in-band
/// `is_error` flag so callers can branch on it (e.g. for response
/// metadata) without parsing the envelope twice. Callers may then merge
/// their own keys into the returned object (`service`/`action`/
/// `disclosed` inline; `replayed_from_approval`/`execution_id` on replay).
pub fn build_audit_detail(
    result: &ActionResult,
    tool: &str,
    url: &str,
    arguments: &Value,
) -> (bool, Value) {
    let envelope: Option<Value> = serde_json::from_str(&result.body).ok();
    let is_error = envelope
        .as_ref()
        .and_then(|e| e.get("is_error"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut detail = json!({
        "runtime": "mcp",
        "tool": tool,
        "arguments": arguments,
        "url": url,
        "duration_ms": result.duration_ms,
        "is_error": is_error,
    });
    // Measured on the normalized envelope, which is what every consumer of
    // the result sees; the raw JSON-RPC frame is within a few bytes of it.
    super::response_size::ResponseSize::complete(result, super::mcp_client::DEFAULT_MAX_BODY_BYTES)
        .stamp(&mut detail);
    (is_error, detail)
}

/// Secret-safe `{kind, message}` summary of an MCP client error for the
/// transport-error audit row. Fixed strings only: the raw error Display
/// (`Transport`) can carry the resolved URL, and `Http.body` / `Rpc.message`
/// are upstream-authored text whose persistence must stay gated behind the
/// org's response-body setting, not ride in unconditionally via the error.
fn scrub_client_error(err: &crate::services::mcp_client::McpClientError) -> Value {
    use crate::services::mcp_client::McpClientError::*;
    match err {
        InvalidUrl(_) => json!({
            "kind": "invalid_url",
            "message": "invalid mcp server url",
        }),
        Transport(e) => {
            let (kind, message) = if e.is_timeout() {
                ("timeout", "mcp request timed out")
            } else if e.is_connect() {
                ("connect", "could not connect to mcp server")
            } else {
                ("transport", "transport error contacting mcp server")
            };
            json!({ "kind": kind, "message": message })
        }
        BadJson(_) => json!({
            "kind": "bad_json",
            "message": "mcp server returned invalid JSON",
        }),
        Http { status, .. } => json!({
            "kind": "http",
            "message": format!("mcp server returned HTTP {status}"),
        }),
        AuthRequired { .. } => json!({
            "kind": "auth_required",
            "message": "mcp server requires OAuth",
        }),
        Rpc { code, .. } => json!({
            "kind": "rpc",
            "message": format!("mcp JSON-RPC error {code}"),
        }),
        UnexpectedShape(_) => json!({
            "kind": "unexpected_shape",
            "message": "mcp server returned an unexpected response shape",
        }),
        ResponseTooLarge { limit_bytes, .. } => json!({
            "kind": "response_too_large",
            "message": "mcp response exceeded the buffering limit",
            "limit_bytes": limit_bytes,
        }),
    }
}

/// [`map_client_error`] quotes upstream text (an HTTP error body, a JSON-RPC
/// message) into the error the caller reads; strip injected credentials from it.
fn scrub_app_error(scrubber: &CredentialScrubber, e: AppError) -> AppError {
    match e {
        AppError::BadGateway(m) => AppError::BadGateway(scrubber.scrub_str(&m).unwrap_or(m)),
        AppError::BadRequest(m) => AppError::BadRequest(scrubber.scrub_str(&m).unwrap_or(m)),
        other => other,
    }
}

fn map_client_error(err: crate::services::mcp_client::McpClientError) -> AppError {
    use crate::services::mcp_client::McpClientError::*;
    match err {
        InvalidUrl(m) => AppError::BadRequest(format!("invalid mcp.url: {m}")),
        Transport(e) => AppError::BadGateway(format!("mcp transport error: {e}")),
        BadJson(m) => AppError::BadGateway(format!("mcp server returned invalid JSON: {m}")),
        Http { status, body } => {
            AppError::BadGateway(format!("mcp server returned HTTP {status}: {body}"))
        }
        // Surfacing this as BadGateway for now; the dedicated boot/ensure
        // endpoint detects it earlier and returns a structured pending_auth
        // payload instead of bubbling through this error map.
        AuthRequired {
            resource_metadata_url,
        } => AppError::BadGateway(format!(
            "upstream MCP server requires OAuth (resource_metadata={resource_metadata_url})"
        )),
        Rpc { code, message } => {
            AppError::BadGateway(format!("mcp JSON-RPC error {code}: {message}"))
        }
        UnexpectedShape(m) => AppError::BadGateway(format!("mcp unexpected response: {m}")),
        ResponseTooLarge { limit_bytes, .. } => {
            AppError::BadGateway(format!("mcp response exceeded {limit_bytes} bytes"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{map_client_error, scrub_app_error};
    use crate::error::AppError;
    use crate::services::credential_scrub::CredentialScrubber;
    use crate::services::mcp_client::McpClientError;

    fn is_bad_gateway(e: &AppError) -> bool {
        matches!(e, AppError::BadGateway(_))
    }
    fn is_bad_request(e: &AppError) -> bool {
        matches!(e, AppError::BadRequest(_))
    }

    #[test]
    fn map_invalid_url_is_bad_request() {
        let e = map_client_error(McpClientError::InvalidUrl("nope".into()));
        assert!(is_bad_request(&e));
    }

    #[test]
    fn map_bad_json_is_bad_gateway() {
        let e = map_client_error(McpClientError::BadJson("garbage".into()));
        assert!(is_bad_gateway(&e));
    }

    #[test]
    fn map_http_error_is_bad_gateway() {
        let e = map_client_error(McpClientError::Http {
            status: 502,
            body: "upstream down".into(),
        });
        assert!(is_bad_gateway(&e));
    }

    #[test]
    fn map_rpc_error_is_bad_gateway() {
        let e = map_client_error(McpClientError::Rpc {
            code: -32601,
            message: "Method not found".into(),
        });
        assert!(is_bad_gateway(&e));
    }

    #[test]
    fn map_unexpected_shape_is_bad_gateway() {
        let e = map_client_error(McpClientError::UnexpectedShape("no result".into()));
        assert!(is_bad_gateway(&e));
    }

    #[test]
    fn upstream_error_text_is_scrubbed_of_the_bearer() {
        let mut h = reqwest::header::HeaderMap::new();
        h.insert(
            reqwest::header::AUTHORIZATION,
            "Bearer mcp-bearer-SEKRET-1".parse().unwrap(),
        );
        let scrubber = CredentialScrubber::from_headers(&h);
        for err in [
            McpClientError::Http {
                status: 401,
                body: "bad token mcp-bearer-SEKRET-1".into(),
            },
            McpClientError::Rpc {
                code: -32001,
                message: "rejected Bearer mcp-bearer-SEKRET-1".into(),
            },
        ] {
            match scrub_app_error(&scrubber, map_client_error(err)) {
                AppError::BadGateway(m) => {
                    assert!(!m.contains("SEKRET"), "{m}");
                    assert!(m.contains("[REDACTED]"), "{m}");
                }
                other => panic!("expected BadGateway, got {other:?}"),
            }
        }
    }

    #[test]
    fn audit_detail_records_the_envelope_size() {
        let body = r#"{"runtime":"mcp","is_error":false}"#.to_string();
        let result = overslash_core::types::ActionResult {
            status_code: 200,
            headers: Default::default(),
            body: body.clone(),
            duration_ms: 3,
            filtered_body: None,
            wire_bytes: None,
            body_failed: false,
        };
        let (_, detail) =
            super::build_audit_detail(&result, "t", "https://m", &serde_json::json!({}));
        assert_eq!(detail["size"]["bytes"], body.len());
        assert_eq!(detail["size"]["read"], "complete");
        assert_eq!(
            detail["size"]["limit_bytes"],
            crate::services::mcp_client::DEFAULT_MAX_BODY_BYTES
        );
    }

    #[test]
    fn oversized_mcp_error_carries_a_size() {
        let e = McpClientError::ResponseTooLarge {
            limit_bytes: 10,
            content_length: None,
            bytes_read: 14,
        };
        let size = crate::services::response_size::of_mcp_error(&e).unwrap();
        assert_eq!(size.to_json()["read"], "aborted_at_cap");
        assert_eq!(size.best_estimate(), Some(14));
    }
}
