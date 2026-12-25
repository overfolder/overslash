//! `tools/call` entry point and the approval elicitation fork shared by
//! `overslash_call` and `overslash_read`.

use super::dispatch::{
    dispatch_approve, dispatch_auth, dispatch_call, dispatch_read, dispatch_search,
    normalize_stringified_params,
};
use super::elicitation::{elicitation_eligible, in_cancel_cooldown, sse_elicitation_response};
use super::modern::{self, ModernRequest};
use super::url_elicitation::{self as url_elicit, Plan};
use super::*;

// ---------------------------------------------------------------------------
// tools/call dispatch
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ToolCallParams {
    name: String,
    #[serde(default)]
    arguments: Value,
    /// 2026-07-28 multi round-trip retry: the client's answers to the
    /// `inputRequests` of an earlier `input_required` result.
    #[serde(default, rename = "inputResponses")]
    input_responses: Option<Value>,
    /// 2026-07-28 multi round-trip retry: the opaque state the earlier
    /// `input_required` result carried, echoed back verbatim.
    #[serde(default, rename = "requestState")]
    request_state: Option<String>,
}

/// What a `tools/call` produced, before either protocol era frames it.
///
/// A legacy connection wraps it in a plain JSON-RPC response; a 2026-07-28
/// request additionally stamps `resultType` and `serverInfo` on the result.
/// `Stream` only ever comes out of the legacy elicitation paths — the modern
/// era has no server-to-client requests to stream. `Deferred` only out of the
/// modern URL-mode retry, which waits on a browser flow before it can answer.
pub(super) enum Reply {
    /// The JSON-RPC `result` object.
    Result(Value),
    /// A JSON-RPC error: code and message.
    Error(i32, String),
    /// An already-built response (a legacy SSE elicitation stream).
    Stream(Response),
    /// A reply that is not ready yet. Resolves to `Result` or `Error`.
    Deferred(std::pin::Pin<Box<dyn std::future::Future<Output = Reply> + Send>>),
}

/// How the request arrived — what decides which elicitation transport, if
/// any, a reply may use.
#[derive(Clone, Copy)]
struct Transport<'a> {
    /// `Some` on a 2026-07-28 request.
    modern: Option<&'a ModernRequest>,
    /// The client offered to read an event stream (legacy SSE elicitation).
    accepts_sse: bool,
}

/// `modern` is `Some` for a 2026-07-28 request, carrying what its `_meta`
/// declared; `None` for a legacy (`initialize`-era) connection.
#[allow(clippy::too_many_arguments)]
pub(super) async fn tools_call(
    state: &AppState,
    ext: &axum::http::Extensions,
    auth: &AuthContext,
    req: &JsonRpcRequest,
    bearer: Option<&Bearer>,
    req_session_id: Option<Uuid>,
    accepts_sse: bool,
    modern: Option<&ModernRequest>,
) -> Reply {
    let mut params: ToolCallParams = match serde_json::from_value(req.params.clone()) {
        Ok(p) => p,
        Err(e) => return Reply::Error(INVALID_PARAMS, format!("bad params: {e}")),
    };
    let bearer = match bearer {
        Some(b) => b,
        None => return Reply::Error(INTERNAL_ERROR, "bearer missing after auth".into()),
    };

    normalize_stringified_params(&mut params.arguments);

    // A 2026-07-28 retry of a call that was answered with `input_required`.
    // It continues that elicitation and must never dispatch the call again:
    // the first leg already did, and doing it twice would open a second
    // approval for the same action. Legacy connections have no such retry,
    // so a `requestState` from one is ignored like any unknown field.
    if modern.is_some()
        && let Some(request_state) = params.request_state.as_deref()
    {
        return modern::continue_elicitation(
            state,
            ext,
            auth,
            bearer,
            &params.name,
            &params.arguments,
            request_state,
            params.input_responses.as_ref(),
        )
        .await;
    }

    let transport = Transport {
        modern,
        accepts_sse,
    };
    let outcome = match params.name.as_str() {
        "overslash_search" => dispatch_search(state, bearer, &params.arguments).await,
        "overslash_read" => {
            let outcome = dispatch_read(state, bearer, &params.arguments).await;
            return approval_or_render(
                state,
                ext,
                auth,
                req,
                bearer,
                "overslash_read",
                &params.arguments,
                req_session_id,
                transport,
                outcome,
            )
            .await;
        }
        "overslash_call" => {
            let outcome = dispatch_call(state, bearer, &params.arguments).await;
            return approval_or_render(
                state,
                ext,
                auth,
                req,
                bearer,
                "overslash_call",
                &params.arguments,
                req_session_id,
                transport,
                outcome,
            )
            .await;
        }
        "overslash_auth" => dispatch_auth(state, bearer, &params.arguments).await,
        "overslash_approve" | "overslash_approve_self" => {
            dispatch_approve(state, bearer, &params.arguments).await
        }
        other => return Reply::Error(METHOD_NOT_FOUND, format!("unknown tool `{other}`")),
    };

    render(outcome)
}

fn render(outcome: Result<ForwardOutcome, String>) -> Reply {
    match outcome {
        Ok(ForwardOutcome::Ok(v)) => Reply::Result(text_result(&v)),
        Ok(ForwardOutcome::TypedError(envelope)) => Reply::Result(tool_error_result(&envelope)),
        Err(msg) => Reply::Error(INTERNAL_ERROR, msg),
    }
}

/// Render a forwarded outcome — unless it hands the user a browser link and
/// the client can open one for them, in which case run it as a URL-mode
/// elicitation (see `url_elicitation`).
#[allow(clippy::too_many_arguments)]
async fn url_or_render(
    state: &AppState,
    ext: &axum::http::Extensions,
    auth: &AuthContext,
    req: &JsonRpcRequest,
    bearer: &Bearer,
    tool_name: &str,
    args: &Value,
    transport: Transport<'_>,
    outcome: Result<ForwardOutcome, String>,
) -> Reply {
    let plan = match &outcome {
        Ok(o) => url_elicit::plan_for(state, tool_name, args, o),
        Err(_) => None,
    };
    match plan {
        Some(plan) => run_url_plan(
            state, ext, auth, req, bearer, tool_name, args, transport, plan,
        )
        .await
        .unwrap_or_else(|| render(outcome)),
        None => render(outcome),
    }
}

/// Start a URL-mode elicitation on whichever transport the request allows.
/// `None` when neither does, so the caller renders the plain result.
#[allow(clippy::too_many_arguments)]
async fn run_url_plan(
    state: &AppState,
    ext: &axum::http::Extensions,
    auth: &AuthContext,
    req: &JsonRpcRequest,
    bearer: &Bearer,
    tool_name: &str,
    args: &Value,
    transport: Transport<'_>,
    mut plan: Plan,
) -> Option<Reply> {
    let declared = transport.modern.map(|m| &m.capabilities);
    // The legacy transport is a stream; a caller that cannot read one must
    // never be upgraded onto it.
    if transport.modern.is_none() && !transport.accepts_sse {
        return None;
    }
    if !url_elicit::url_eligible(state, ext, auth, declared).await {
        return None;
    }
    if plan.then == url_elicit::Then::CallApproval {
        plan.approval_row = Some(url_elicit::open_approval_row(state, ext, auth, &plan).await?);
    }
    let ctx = url_elicit::Ctx {
        state: state.clone(),
        ext: ext.clone(),
        auth: auth.clone(),
        bearer: bearer.clone(),
        tool_name: tool_name.to_string(),
        args: args.clone(),
    };
    Some(match transport.modern {
        Some(_) => url_elicit::modern_ask(&ctx, plan, 0),
        None => url_elicit::legacy_stream(ctx, req.id.clone(), plan),
    })
}

/// A successful tool result: `value` stringified into one text block.
pub(super) fn text_result(value: &Value) -> Value {
    json!({
        "content": [{
            "type": "text",
            "text": serde_json::to_string(&collapse_link_pairs(value.clone())).unwrap_or_default(),
        }]
    })
}

/// Render a forwarded `overslash_call` / `overslash_read` outcome, upgrading
/// a permission gap to an in-client approval dialog when the client can show
/// one.
///
/// Peeks for `status: "pending_approval"` in the response. If elicitation is
/// enabled and the client supports it, the response is reframed as a
/// server-initiated `elicitation/create` request streamed back over SSE; the
/// final tool result lands once the user resolves through the dialog (or an
/// out-of-band dashboard click). Otherwise the original synchronous
/// `pending_approval` JSON is returned just like before.
///
/// On a 2026-07-28 request the same promotion happens, but as an
/// `input_required` result the client answers by retrying the call — see
/// [`modern::begin_elicitation`]. `tool_name` is bound into that retry's
/// request digest and into any URL-mode re-dispatch, so it must be the tool
/// the caller actually invoked.
#[allow(clippy::too_many_arguments)]
async fn approval_or_render(
    state: &AppState,
    ext: &axum::http::Extensions,
    auth: &AuthContext,
    req: &JsonRpcRequest,
    bearer: &Bearer,
    tool_name: &str,
    args: &Value,
    req_session_id: Option<Uuid>,
    transport: Transport<'_>,
    outcome: Result<ForwardOutcome, String>,
) -> Reply {
    let Transport {
        modern,
        accepts_sse,
    } = transport;
    let outcome = match outcome {
        Ok(ForwardOutcome::Ok(v))
            if v.get("status").and_then(Value::as_str) == Some("pending_approval") =>
        {
            v
        }
        // Everything but a permission gap: a result, or a typed envelope the
        // agent can branch on. The ones that end with a human opening a link
        // — auth, setup, credential entry — become a URL-mode elicitation
        // when the client can open links; the rest render as they are.
        other => {
            return url_or_render(
                state, ext, auth, req, bearer, tool_name, args, transport, other,
            )
            .await;
        }
    };

    // A permission gap. Answered in the client when the approval form is
    // reachable. Otherwise — no form support, or "Approve in your client"
    // switched off — on the dashboard, handed over as a URL-mode link when
    // the client can open one; failing that, the plain envelope.
    // `accepts_sse` gates the legacy form because a caller that cannot read
    // the stream must never be upgraded onto one, whatever its binding or
    // declared capabilities say.
    let form_ok = match modern {
        Some(m) => modern::form_eligible(state, ext, auth, m).await,
        None => accepts_sse && elicitation_eligible(state, ext, auth, None).await,
    };
    if !form_ok {
        let cooling_down = match auth.identity_id {
            Some(agent) => in_cancel_cooldown(state, ext, agent).await,
            None => true,
        };
        if !cooling_down
            && let Some(plan) = url_elicit::plan_for_approval(&outcome)
            && let Some(reply) = run_url_plan(
                state, ext, auth, req, bearer, tool_name, args, transport, plan,
            )
            .await
        {
            return reply;
        }
        return Reply::Result(pending_approval_result(&outcome));
    }

    if modern.is_some() {
        return modern::begin_elicitation(state, ext, auth, tool_name, args, &outcome).await;
    }

    let approval_id = match outcome.get("approval_id").and_then(Value::as_str) {
        Some(s) => match Uuid::parse_str(s) {
            Ok(u) => u,
            Err(_) => return Reply::Result(pending_approval_result(&outcome)),
        },
        None => return Reply::Result(pending_approval_result(&outcome)),
    };
    let action_summary = outcome
        .get("action_description")
        .and_then(Value::as_str)
        .unwrap_or("an action")
        .to_string();
    let agent_identity_id = match auth.identity_id {
        Some(id) => id,
        None => return Reply::Result(pending_approval_result(&outcome)),
    };

    let elicit_id = format!("elicit_{}", Uuid::new_v4());
    // Prefer the session id the client echoed in the `Mcp-Session-Id`
    // header (per Streamable HTTP) — it identifies *this* client even when
    // multiple clients share one DCR client_id. Fall back to the DB's
    // `last_session_id` for clients that don't echo the header, then to a
    // fresh UUID. The point of using an existing id is so disconnect's
    // `cancel_for_session(last_session_id)` can find and cancel this row.
    let session_id = match req_session_id {
        Some(s) => s,
        None => match auth.mcp_client_id.as_deref() {
            Some(client_id) => {
                match overslash_db::repos::oauth_mcp_client::get_by_client_id(
                    state.db(ext),
                    client_id,
                )
                .await
                {
                    Ok(Some(c)) => c.last_session_id.unwrap_or_else(Uuid::new_v4),
                    _ => Uuid::new_v4(),
                }
            }
            None => Uuid::new_v4(),
        },
    };
    if let Err(e) = mcp_session::open(
        state,
        ext,
        &elicit_id,
        session_id,
        agent_identity_id,
        approval_id,
    )
    .await
    {
        tracing::error!("open mcp elicitation failed: {e}");
        return Reply::Result(pending_approval_result(&outcome));
    }

    Reply::Stream(sse_elicitation_response(
        state.clone(),
        ext.clone(),
        auth.org_id,
        req.id.clone(),
        elicit_id,
        action_summary,
        outcome.clone(),
    ))
}

/// The tool result the no-elicitation path returns for a pending approval:
/// the `pending_approval` envelope in a single text content block.
///
/// Shared with the elicitation SSE tail so that what the model reads after an
/// unanswered dialog is byte-identical to what it would have read with
/// elicitation switched off. That identity is the property that makes the
/// fallback trustworthy, so resist adding an "elicitation was skipped" marker
/// here — it would only invite the two paths to drift.
pub(super) fn pending_approval_result(outcome: &Value) -> Value {
    text_result(outcome)
}
