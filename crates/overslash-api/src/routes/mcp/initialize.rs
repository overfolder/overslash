//! `initialize` handshake and the `tools/list` catalog response.

use super::roster;
use super::*;

pub(super) async fn initialize_response(
    state: &AppState,
    ext: &axum::http::Extensions,
    auth: &AuthContext,
    req: &JsonRpcRequest,
) -> Response {
    // Persist capabilities + clientInfo + protocolVersion declared by the
    // client so we can later decide whether elicitation is reachable for
    // that connection. Best-effort: a DB hiccup must not block the
    // handshake (initialize is synchronous from the client's POV).
    let session_id = Uuid::new_v4();
    if let Some(client_id) = auth.mcp_client_id.as_deref() {
        let capabilities = req
            .params
            .get("capabilities")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let client_info = req
            .params
            .get("clientInfo")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let protocol_version = req
            .params
            .get("protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or("");
        if let Err(e) = overslash_db::repos::oauth_mcp_client::update_initialize_state(
            state.db(ext),
            client_id,
            &capabilities,
            &client_info,
            protocol_version,
            session_id,
        )
        .await
        {
            tracing::warn!(client_id, "failed to persist mcp initialize state: {e}");
        }
    }

    let instructions = server_instructions(state, ext, auth).await;

    let body = json!({
        "jsonrpc": "2.0",
        "id": req.id,
        "result": {
            "protocolVersion": super::modern::LEGACY_PROTOCOL_VERSION,
            "capabilities": { "tools": {} },
            "serverInfo": server_info(),
            "instructions": instructions,
        }
    });
    (
        StatusCode::OK,
        [("Mcp-Session-Id", session_id.to_string())],
        Json(body),
    )
        .into_response()
}

/// `name` + `version`, as `initialize` reports it and as a 2026-07-28 result
/// carries it under `_meta["io.modelcontextprotocol/serverInfo"]`.
pub(super) fn server_info() -> Value {
    json!({
        "name": "overslash",
        "version": build_info().version,
    })
}

/// The server-level guidance both handshakes hand over: `initialize` on a
/// legacy connection, `server/discover` on a 2026-07-28 one.
pub(super) async fn server_instructions(
    state: &AppState,
    ext: &axum::http::Extensions,
    auth: &AuthContext,
) -> String {
    // Same caller-derived roster the tool descriptions carry. Clients that
    // surface `instructions` but not per-tool descriptions get the answer to
    // "what can Overslash reach for me" once, at handshake.
    let roster = roster::connected_template_keys(state, ext, auth).await;
    format!(
        "Overslash MCP server. Use overslash_search to discover services, \
         overslash_read to invoke read-class actions (the server rejects \
         writes/deletes routed through it), overslash_call to invoke any \
         action or resume a pending approval, and overslash_auth for identity \
         introspection (whoami, service_status). Prefer overslash_read when \
         the action only reads data — clients can skip the confirmation \
         prompt. If a service you need is not connected yet, set it up \
         yourself rather than asking the user to: one create_service call \
         from a template returns the URL your user needs — `connect.auth_url` \
         for an OAuth template, `setup.setup_url` for one that takes an API \
         key. Hand it over verbatim; you never see the credential. If a \
         result carries `url_elicitation`, your client already showed that \
         link to the user: do not repeat it on your own. Follow that note's \
         `next` instead — it says whether the link may be offered again, and \
         only after re-checking with overslash_auth service_status.{}",
        roster::roster_sentence(&roster).unwrap_or_default()
    )
}

/// Static half of `overslash_search`'s description. The caller's connected
/// service types are appended at request time — see `roster`.
const SEARCH_DESCRIPTION: &str = "Discover Overslash service instances and actions available to the caller. Each result is one action of one service; its `instances` array lists the caller's callable instances of that service, and an entry's `service` is the instance name to pass directly as `overslash_call.service` (e.g. `gmail_work`, `whatsapp_angel`) — never the row's `template` key. With several instances, pick one by its `account_email` / `secret_name`. Pass `include_catalog: true` to also surface un-connected templates; each is a single row marked `setup_required: true` with an empty `instances` array, showing its best-matching action and naming other matches in `more_actions` — set them up first by calling `create_service` on the `overslash` service (params: `template_key` + `name`), then call the name you chose. A new instance usually still needs a credential, and `create_service` mints the handshake for it: the response carries `connect.auth_url` for an OAuth template and `setup.setup_url` for one that takes an API key. Hand whichever arrives to your user verbatim — you never see the credential itself. The row's `auth.setup` names that one call. Do not send the user to a dashboard to do it. Pass `exclude` to drop specific services from the response (e.g. when retrying after one already failed). An empty `query` lists every connected service with its instances, without actions (browse mode). A row with `paginated: true` returns one page at a time — its result will carry a `_pagination.next` naming the call for the page after it, so you never have to fetch a whole collection to read the start of one.";

pub(super) async fn tools_list_response(
    state: &AppState,
    ext: &axum::http::Extensions,
    auth: &AuthContext,
    id: Value,
) -> Response {
    rpc_ok_response(id, tools_list_result(state, ext, auth).await)
}

/// The `tools/list` result, before either era's framing is applied.
pub(super) async fn tools_list_result(
    state: &AppState,
    ext: &axum::http::Extensions,
    auth: &AuthContext,
) -> Value {
    // The two `overslash_approve_*` tools both forward to the same resolve
    // endpoint; the split exists so Claude Code permission rules can
    // separately allowlist `overslash_approve` (the always-on downstream-only
    // tool, delegation) and
    // ask for `overslash_approve_self` (the agent rubber-stamping its own
    // request). The self variant is hidden from `tools/list` by default —
    // only surfaces when the operator flips `self_approve_enabled` on the
    // MCP binding for this client. See docs/design/agent-self-management.md
    // §2 + §4.
    let mut self_approve_visible = false;
    if let (Some(identity_id), Some(client_id)) = (auth.identity_id, auth.mcp_client_id.as_deref())
        && let Ok(Some(binding)) =
            overslash_db::repos::mcp_client_agent_binding::get_for_agent_and_client(
                state.db(ext),
                identity_id,
                client_id,
            )
            .await
    {
        self_approve_visible = binding.self_approve_enabled;
    }

    // Name the caller's connected service types in the search description so
    // an agent knows what Overslash can reach without having to probe for it.
    // Best-effort: an empty roster leaves the static description untouched.
    let roster = roster::connected_template_keys(state, ext, auth).await;
    let search_description = match roster::roster_sentence(&roster) {
        Some(sentence) => format!("{SEARCH_DESCRIPTION}{sentence}"),
        None => SEARCH_DESCRIPTION.to_string(),
    };

    let approve_input_schema = json!({
        "type": "object",
        "properties": {
            "approval_id": { "type": "string" },
            "resolution": {
                "type": "string",
                "enum": ["allow", "deny", "allow_remember"],
                "description": "Allow / deny outcome. Use `allow_remember` together with `remember_keys` + `ttl` to mint a permission rule for future calls."
            },
            "remember_keys": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Permission keys to remember when `resolution` is `allow_remember`. Must be a subset of the approval's suggested tiers."
            },
            "ttl": {
                "type": "string",
                "description": "Duration the remembered rule stays live (e.g. `24h`, `30d`), or `forever` for no expiry. Omitted, the org's default applies (7 days unless an admin changed it). Only meaningful with `allow_remember`."
            }
        },
        "required": ["approval_id", "resolution"],
        "additionalProperties": false
    });

    let mut tools = vec![
        json!({
            "name": "overslash_search",
            "title": "Search Overslash services",
            "description": search_description,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Free-text query. Pass an empty string to list every connected service and its instances (no actions)."
                    },
                    "include_catalog": {
                        "type": "boolean",
                        "default": false,
                        "description": "When true, also surface un-connected templates as `setup_required: true` rows (one per template, empty `instances`). Default returns only services with a configured instance the caller can call right now."
                    },
                    "exclude": {
                        "type": "string",
                        "description": "Comma-separated list of services to omit. Each entry matches against both the instance name (e.g. `gmail_work`) and the template key (e.g. `gmail`), so one entry can drop one instance or every instance of a template. Applied before scoring and `limit` truncation."
                    }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "overslash_read",
            "title": "Read via Overslash",
            "description": "Call a read-class Overslash action on a configured service instance. The `service` argument must be an *instance name* (e.g. `gmail_work`), discoverable as `instances[].service` in an overslash_search result — not a template key like `gmail`. The server rejects this call if the resolved action's risk is not `read`. Use overslash_call for write/delete actions or to resume a pending approval. If a result carries `_pagination`, the action returned one page of a larger collection: `_pagination.next.params` is the *difference* between the call you just made and the one that fetches the next page, so merge it into the params you sent rather than replacing them. `has_more: false` means you already have the whole collection.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "service": {
                        "type": "string",
                        "description": "Instance name (e.g. `gmail_work`). Pass an `instances[].service` value from an overslash_search result, not the `template` key."
                    },
                    "action":  { "type": "string" },
                    "params":  {},
                    "verbose": {
                        "type": "boolean",
                        "default": false,
                        "description": "Return the full ActionResult including every response header and the untruncated raw body. Default false — the compact shape (status_code, duration_ms, parsed body capped at ~8 KB, plus any pagination headers such as `Link`) is enough for almost every read. Pass true only when you need some other header. If the response was cropped, `_truncated.dropped` names anything load-bearing that went, and prefer the `_full_result.download_url` in the result — those bytes are already stored, whereas verbose=true re-runs the upstream call."
                    },
                    "deliver": {
                        "type": "string",
                        "enum": ["inline", "url"],
                        "default": "inline",
                        "description": "Where the response body goes. `inline` (default) returns it in the result. `url` returns a short-lived download URL instead and does NOT put the bytes in your context — use it for files (images, video, PDFs, any binary or large payload), then pipe the URL to disk with something like `curl -o <path> \"<download_url>\"`. The URL needs no credentials and expires, so fetch it promptly. If the call needs approval, the URL is minted when the approved call runs and comes back with its result."
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "description": "How long to wait on the upstream, in milliseconds. Omit it and the action's own template default applies, which is usually right. Raise it for known-slow work like a large analytics query. Asking for more than this org's maximum is rejected rather than silently reduced, and the error names the ceiling."
                    },
                    "filter": {
                        "type": "string",
                        "description": "A jq expression applied to the response body server-side, so only what it selects enters your context. Use it to project the fields you need out of a list endpoint (e.g. `[.data[] | {id, name}]`) instead of pulling every field of every row. Note it narrows what you *receive*, not what the upstream *sends*: a response that exceeds the gateway's size cap fails before the filter runs, so pair it with the action's own paging/limit parameters. Cannot be combined with `deliver: \"url\"` (there is no body to filter — the bytes never pass through the gateway at call time)."
                    },
                    "execution": {
                        "type": "string",
                        "enum": ["sync", "async", "hybrid"],
                        "description": "Whether to wait for the result. Omit it and the action's own declared mode applies — a read that knows it is slow (a large export, a heavy analytics query) may declare `hybrid`, in which case this tool can return `status: \"accepted\"` and an `execution_id` you poll with `get_execution` rather than the data itself. Pass `sync` to override that and insist on the answer inline, bounded by the deployment's request cap. `hybrid` waits briefly and falls back to `accepted`; `async` returns immediately."
                    }
                },
                "required": ["service", "action"],
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "idempotentHint": true,
                "openWorldHint": true
            }
        }),
        json!({
            "name": "overslash_call",
            "title": "Call an Overslash action",
            "description": "Call any Overslash action (read, write, or delete) on a configured service instance, or resume a pending approval. The `service` argument must be an *instance name* (e.g. `gmail_work`), discoverable as `instances[].service` in an overslash_search result — not a template key like `gmail`. May return pending_approval if the user must approve — once approved, call this tool again with `approval_id` (and no service/action/params) to trigger the stored request and receive the result. A pending approval expires 15 minutes after the user allows it. The `pending_approval` envelope's `auto_call_on_approve` field tells you whether the gateway will auto-replay the call once approved (`true` — the result lands on the execution record via webhook/audit, no follow-up call needed) or whether the agent is in deferred-execution mode and you must replay explicitly (`false`). Prefer overslash_read for read-only actions so clients can skip the confirmation prompt. If a result carries `_pagination`, the action returned one page of a larger collection: `_pagination.next.params` is the *difference* between the call you just made and the one that fetches the next page, so merge it into the params you sent rather than replacing them. `has_more: false` means you already have the whole collection.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "service": {
                        "type": "string",
                        "description": "Instance name (e.g. `gmail_work`). Pass an `instances[].service` value from an overslash_search result, not the `template` key."
                    },
                    "action":      { "type": "string" },
                    "params":      {},
                    "approval_id": {
                        "type": "string",
                        "description": "Trigger the replay of a previously-approved action. Mutually exclusive with service/action/params. If the original call asked for `execution: \"async\"`, this queues the replay rather than running it: the response carries `execution_mode: \"async\"` and a pending execution, and you fetch the outcome with `get_result` (or `get_execution` with the execution id)."
                    },
                    "verbose": {
                        "type": "boolean",
                        "default": false,
                        "description": "Return the full ActionResult including every response header and the untruncated raw body. Default false — the compact shape (status_code, duration_ms, parsed body capped at ~8 KB, plus any pagination headers such as `Link`) is enough for almost every call. Pass true only when you need some other header. If the response was cropped, `_truncated.dropped` names anything load-bearing that went, and prefer the `_full_result.download_url` in the result — those bytes are already stored, whereas verbose=true re-runs the upstream call. Only takes effect on fresh calls (service + action); ignored when `approval_id` is set, since approval replays return an ApprovalResponse with its own shape."
                    },
                    "deliver": {
                        "type": "string",
                        "enum": ["inline", "url"],
                        "default": "inline",
                        "description": "Where the response body goes. `inline` (default) returns it in the result. `url` returns a short-lived download URL instead and does NOT put the bytes in your context — use it for files (images, video, PDFs, any binary or large payload), then pipe the URL to disk with something like `curl -o <path> \"<download_url>\"`. The URL needs no credentials and expires, so fetch it promptly. If the call needs approval, the URL is minted when the approved call runs and comes back with its result. Only takes effect on fresh calls (service + action)."
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "description": "How long to wait on the upstream, in milliseconds. Omit it and the action's own template default applies, which is usually right. Raise it for known-slow work like a large analytics query. Asking for more than this org's maximum is rejected rather than silently reduced, and the error names the ceiling. Only takes effect on fresh calls (service + action); an approval replay reuses the timeout resolved when the call was first made."
                    },
                    "filter": {
                        "type": "string",
                        "description": "A jq expression applied to the response body server-side, so only what it selects enters your context. Use it to project the fields you need out of a list endpoint (e.g. `[.data[] | {id, name}]`) instead of pulling every field of every row. Note it narrows what you *receive*, not what the upstream *sends*: a response that exceeds the gateway's size cap fails before the filter runs, so pair it with the action's own paging/limit parameters. Cannot be combined with `deliver: \"url\"`. Only takes effect on fresh calls (service + action)."
                    },
                    "execution": {
                        "type": "string",
                        "enum": ["sync", "async", "hybrid"],
                        "description": "Whether to wait for the result. Omit it and the action's own declared mode applies — most actions are synchronous, but one that knows it is slow may declare `hybrid`, so a call you did not mark can still come back `status: \"accepted\"`; the envelope names the reason in `execution_mode_source`. `sync` returns the upstream response in this tool result, bounded by the deployment's request cap, and overrides a slow action's declaration when you need the answer inline. `hybrid` starts the call off this request and waits on it briefly: if it finishes in time you get the ordinary result inline, and if it does not you get `status: \"accepted\"` and an `execution_id` instead — so handle both shapes. Prefer `hybrid` over `async` when most calls are fast and only the tail is slow, since it costs no extra round trip in the common case. `async` accepts the call and returns immediately with `status: \"accepted\"` and an `execution_id`; the call runs in the background and you fetch the outcome with `overslash_read` `get_execution`, polling until its status is terminal. Use it for work that takes longer than a tool call should block on — a large export, a slow analytics query, a batch job — and in particular when a synchronous call was rejected for exceeding the timeout ceiling. Not available with prefer_stream, deliver: \"url\", return_url, platform actions, or actions that return binary. Only takes effect on fresh calls (service + action); ignored when approval_id is set — but it is remembered: if the call is gated, triggering the approval later queues it instead of running it inline."
                    },
                    "handoff_after_ms": {
                        "type": "integer",
                        "description": "Only with `execution: \"hybrid\"`. How long the call may hold this request before answering `accepted`, in milliseconds. Omit to use the deployment default. Must be less than the call's `timeout_ms`; asking for more than the deployment's maximum is an error rather than being silently lowered."
                    }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            }
        }),
        json!({
            "name": "overslash_auth",
            "title": "Identity & service status",
            "description": "Identity introspection sub-actions: whoami, service_status.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string" },
                    "params": {}
                },
                "required": ["action"],
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "overslash_approve",
            "title": "Approve a downstream agent's pending action",
            "description": "Resolve a pending approval that was requested by a *descendant* of the caller (delegation). Forwards to POST /v1/approvals/{approval_id}/resolve. The server classifies caller↔requester relationship and rejects if the caller is not an ancestor of the requester — the tool name is for permission scoping in clients like Claude Code, not the security boundary. Use the `approval_id` from the `pending_approval` envelope returned by an earlier `overslash_call`; the envelope's `relationship` field tells you whether to use this tool (`\"downstream\"`) or `overslash_approve_self` (`\"self\"`).",
            "inputSchema": approve_input_schema,
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
    ];

    if self_approve_visible {
        tools.push(json!({
            "name": "overslash_approve_self",
            "title": "Approve the caller's own pending action",
            "description": "Resolve a pending approval that the *caller itself* requested. Only available when the human at the keyboard has enabled self-approval for this MCP connection — without that flag this tool is hidden from tools/list. Forwards to POST /v1/approvals/{approval_id}/resolve; the server re-checks the binding flag on every call so a revoked toggle takes effect immediately. Use the `approval_id` from a `pending_approval` envelope whose `relationship` is `\"self\"`.",
            "inputSchema": approve_input_schema,
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }));
    }

    json!({ "tools": tools })
}
