//! Deferred delivery (`deliver: "url"`) for `POST /v1/actions/call`.
//!
//! Split out of `call.rs` because it is one self-contained concern with two
//! shapes: an HTTP action *is* its own download, so the token captures the
//! request that was about to be made; an MCP tool merely returns a descriptor
//! *pointing at* the bytes, so the action's `x-overslash-download` block says
//! which field of that descriptor is the object.
//!
//! The transport-level machinery — minting, credential re-resolution, and the
//! shared streaming-response builder — lives in
//! [`crate::services::deferred_download`]. This module is only the call-path
//! glue: evaluate the declaration, decide what to hand back, audit it.

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use overslash_core::types::ActionRequest;
use overslash_db::repos::audit::AuditEntry;
use overslash_db::scopes::OrgScope;

use crate::{AppState, error::AppError};

use super::render_action_result;
use super::*;

// `validate_flags` moved to `super::flags`, which now owns every
// flag-combination rejection — including the `filter` + `prefer_stream` guard
// that used to be inlined in `call`, and the async ones. One home means
// `/v1/actions/validate` and `/v1/actions/call` can share it, closing the
// divergence where the dry-run green-lit shapes the real call refused.

/// Who and what an MCP-runtime mint is for. A struct for the reason
/// [`crate::services::deferred_download::Mint`] is one: adjacent `&str`s and
/// `Option<&str>`s swap silently at a call site.
pub(crate) struct McpMint<'a> {
    pub(crate) org_id: uuid::Uuid,
    pub(crate) identity_id: uuid::Uuid,
    pub(crate) mcp_url: &'a str,
    pub(crate) mcp_auth: &'a overslash_core::types::McpAuth,
    pub(crate) tool: &'a str,
    pub(crate) service_key: Option<&'a str>,
    pub(crate) action_key: Option<&'a str>,
}

/// Refuse a `deliver: "url"` the mint could never honour, before anything runs.
///
/// Every check here is static — it reads the resolved action, not a result —
/// so it can run above the permission gate. That matters since `deliver`
/// travels with an approval: without it, a person would approve a call that
/// then fails at replay for a reason the agent could have been told up front.
/// The mint paths keep their own copies of these checks; this one only moves
/// the answer earlier.
pub(super) fn check_deliverable(
    meta: &ResolvedMeta,
    action_req: &ActionRequest,
    action_key: Option<&str>,
) -> Result<(), AppError> {
    use overslash_core::types::{DownloadAuth, McpAuth};

    if meta.platform_target.is_some() {
        // Platform actions answer from our own database; there is no object
        // to defer, and the inline path has never minted for them.
        return Ok(());
    }
    if let Some(target) = meta.mcp_target.as_ref() {
        let Some(spec) = meta.download.as_ref() else {
            return Err(AppError::BadRequest(format!(
                "action `{}` does not declare x-overslash-download, so deliver: \"url\" \
                 has no object to point at; call it without `deliver` and read the result",
                action_key.unwrap_or("<unknown>")
            )));
        };
        if matches!(target.auth, McpAuth::OAuth { .. }) && spec.auth == DownloadAuth::Inherit {
            return Err(AppError::BadRequest(
                "deliver: \"url\" is not supported for OAuth-authenticated MCP services yet; \
                 the deferred fetch cannot re-mint an OAuth bearer"
                    .into(),
            ));
        }
        return Ok(());
    }
    if meta.oauth_injected {
        return Err(AppError::BadRequest(
            "deliver: \"url\" is not supported for OAuth-authenticated services yet; \
             the deferred fetch cannot re-mint an OAuth token"
                .into(),
        ));
    }
    crate::services::deferred_download::reject_inline_credentials(action_req)
}

/// Mint the capability URL for a stored HTTP call that asked for
/// `deliver: "url"`. The replay twin of [`mint_http_descriptor`].
///
/// The stored request is the credential-free one the inline mint would have
/// written, so the token row is the same either way; the guards are re-run
/// because a row is data, and data is not where a credential check belongs.
pub(crate) async fn mint_stored_http(
    state: &AppState,
    ext: &axum::http::Extensions,
    org_id: uuid::Uuid,
    identity_id: uuid::Uuid,
    stored: &crate::services::action_caller::StoredCallRequest,
    delivery: &crate::services::action_caller::StoredHttpDelivery,
) -> Result<crate::services::deferred_download::Descriptor, AppError> {
    // `service_key` is only recorded for a call that resolved a live OAuth
    // header — and those cannot be delivered by URL (see `check_deliverable`).
    if stored.service_key.is_some() {
        return Err(AppError::BadRequest(
            "deliver: \"url\" is not supported for OAuth-authenticated services yet; \
             the deferred fetch cannot re-mint an OAuth token"
                .into(),
        ));
    }
    crate::services::deferred_download::reject_inline_credentials(&stored.action)?;
    crate::services::deferred_download::mint(
        state,
        ext,
        crate::services::deferred_download::Mint {
            org_id,
            identity_id,
            service_instance_id: delivery.instance_id,
            service_key: delivery.service_key.as_deref(),
            action_key: delivery.action_key.as_deref(),
            request: Some(stored.action.clone()),
            call_result_id: None,
            mime: None,
            size_bytes: None,
            filename: None,
            expires_at_ceiling: None,
        },
    )
    .await
}

/// Replace a tool result's body with a download descriptor, in place.
///
/// The tool already ran and returned a descriptor pointing at the bytes; this
/// swaps that pointer for a capability URL of ours. Callers gate on success —
/// a tool that errored has no object to point at, and minting from a failed
/// result would hand back a URL that 502s later instead of an error now.
#[allow(clippy::too_many_arguments)]
pub(super) async fn swap_in_mcp_download(
    state: &AppState,
    ext: &axum::http::Extensions,
    result: &mut overslash_core::types::ActionResult,
    org_id: uuid::Uuid,
    identity_id: uuid::Uuid,
    target: &McpTarget,
    meta: &ResolvedMeta,
    req: &CallRequest,
) -> Result<(), AppError> {
    let descriptor = mint_mcp_download(
        state,
        ext,
        McpMint {
            org_id,
            identity_id,
            mcp_url: &target.url,
            mcp_auth: &target.auth,
            tool: &target.tool,
            service_key: req.service.as_deref(),
            action_key: req.action.as_deref(),
        },
        meta.download.as_ref(),
        result,
    )
    .await?;
    result.body = serde_json::to_string(&descriptor).unwrap_or_default();
    result.filtered_body = None;
    Ok(())
}

/// Turn a completed MCP tool result into a capability URL.
///
/// The tool ran and handed back a descriptor — `{media_path, mime, size, …}`.
/// The action's `x-overslash-download` block says which of those fields is the
/// object; this evaluates those jq filters against the result envelope and
/// mints a token for the URL they name.
///
/// # Why the resolved URL must be same-origin
///
/// The minted token causes Overslash to later dial that URL *with the service
/// instance's credential attached*. The URL comes from the MCP server's own
/// response, so without a constraint a hostile or compromised server could name
/// any host — `http://169.254.169.254/…` — and have the gateway deliver the
/// instance's bearer to it. Requiring the object to live on the same origin
/// that served the tool call closes that off completely, and costs nothing:
/// "the bytes are on the host you just talked to" is the actual contract.
///
/// Shared by the inline call and the approval replay
/// (`stored_call::run_mcp`), so a gated download gets the same same-origin
/// check and the same credential rules as an ungated one.
pub(crate) async fn mint_mcp_download(
    state: &AppState,
    ext: &axum::http::Extensions,
    m: McpMint<'_>,
    spec: Option<&overslash_core::types::DownloadSpec>,
    result: &overslash_core::types::ActionResult,
) -> Result<crate::services::deferred_download::Descriptor, AppError> {
    use overslash_core::types::{DownloadAuth, McpAuth};

    let McpMint {
        org_id,
        identity_id,
        mcp_url,
        mcp_auth,
        tool,
        service_key,
        action_key,
    } = m;
    let filter_timeout = std::time::Duration::from_millis(state.config.filter_timeout_ms);

    let Some(spec) = spec else {
        return Err(AppError::BadRequest(format!(
            "action `{}` does not declare x-overslash-download, so deliver: \"url\" \
             has no object to point at; call it without `deliver` and read the result",
            action_key.unwrap_or("<unknown>")
        )));
    };

    let picked = evaluate_download(spec, result, filter_timeout)
        .await
        .map_err(AppError::BadGateway)?;
    let pick = |label: &str| -> Option<String> {
        match label {
            "mime" => picked.mime.clone(),
            "size" => picked.size.clone(),
            "filename" => picked.filename.clone(),
            _ => None,
        }
    };

    let Some(raw_url) = picked.url.clone() else {
        return Err(AppError::BadGateway(format!(
            "tool `{}` returned no value for the declared download url filter (`{}`)",
            tool, spec.url
        )));
    };

    let url = crate::services::deferred_download::resolve_same_origin(mcp_url, raw_url.trim())?;

    let bearer = match (mcp_auth, spec.auth) {
        (_, DownloadAuth::None) => None,
        (auth @ McpAuth::Bearer { .. }, DownloadAuth::Inherit) => {
            crate::services::deferred_download::McpBearerRef::from_auth(auth)?
        }
        (McpAuth::None, DownloadAuth::Inherit) => None,
        (McpAuth::OAuth { .. }, DownloadAuth::Inherit) => {
            // An OAuth bearer is minted live from the caller's connection and
            // is deliberately not persistable (`AuthHeader` has no Serialize).
            // Re-minting it at fetch time is real work — connection lookup,
            // refresh, scope check — and nothing shipped needs it yet.
            return Err(AppError::BadRequest(
                "deliver: \"url\" is not supported for OAuth-authenticated MCP services yet; \
                 the deferred fetch cannot re-mint an OAuth bearer"
                    .into(),
            ));
        }
    };

    let size_bytes = pick("size").and_then(|s| s.trim().parse::<i64>().ok());

    crate::services::deferred_download::mint(
        state,
        ext,
        crate::services::deferred_download::Mint {
            org_id,
            identity_id,
            // The token doesn't need it — `request` already names everything
            // the fetch re-resolves — and leaving it unset keeps this row
            // describing the fetch rather than the binding it came from.
            service_instance_id: None,
            service_key,
            action_key,
            request: Some(crate::services::deferred_download::bearer_request(
                "GET", url, bearer,
            )),
            call_result_id: None,
            mime: pick("mime"),
            size_bytes,
            filename: pick("filename"),
            expires_at_ceiling: None,
        },
    )
    .await
}

/// The call-handler context an HTTP-runtime mint reads from.
///
/// Borrows the resolved objects rather than exploding them into scalars: the
/// scalar form was ten parameters, four of them adjacent `Option<&str>`s that
/// would swap silently at the call site with no type error to catch it.
pub(super) struct HttpDeferred<'a> {
    pub(super) auth: &'a AuthContext,
    pub(super) req: &'a CallRequest,
    pub(super) meta: &'a ResolvedMeta,
    pub(super) identity_id: uuid::Uuid,
    pub(super) ip: Option<&'a str>,
    pub(super) tags: &'a [String],
}

/// Mint a capability URL for an HTTP-runtime action instead of calling it.
///
/// Unlike the MCP fork, nothing is called here: an HTTP action that returns
/// bytes *is* the download, so the token simply captures the request we were
/// about to make and it gets replayed at fetch time. Minting before secret
/// resolution is deliberate — `action_req` is credential-free by construction,
/// so there is no window where a live value could be written into the row.
pub(super) async fn mint_http_download(
    state: &AppState,
    ext: &axum::http::Extensions,
    scope: &OrgScope,
    action_req: &ActionRequest,
    d: HttpDeferred<'_>,
) -> Result<Response, AppError> {
    let descriptor =
        mint_http_descriptor(state, ext, scope, action_req, &d, MintCause::Requested).await?;
    let result = overslash_core::types::ActionResult {
        status_code: 200,
        headers: std::collections::HashMap::new(),
        body: serde_json::to_string(&descriptor).unwrap_or_default(),
        duration_ms: 0,
        filtered_body: None,
        wire_bytes: None,
        body_failed: false,
    };
    Ok((
        StatusCode::OK,
        Json(CallResponse::Called {
            result: render_action_result(&result, d.req.verbose, None),
            action_description: d.meta.description.clone(),
            is_error: false,
            execution_id: None,
        }),
    )
        .into_response())
}

/// Why a capability URL was minted, recorded on the `action.deferred` audit
/// row. The two cases look identical in the `download_tokens` table but mean
/// very different things operationally: one is a caller that knew it wanted a
/// file, the other is a caller that asked for a body too big to hand back.
#[derive(Clone, Copy)]
pub(super) enum MintCause {
    /// The caller passed `deliver: "url"`.
    Requested,
    /// The response blew `max_response_body_bytes`, so the URL was minted at
    /// the point of failure to save the caller a second round trip.
    ResponseTooLarge,
}

impl MintCause {
    fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::ResponseTooLarge => "response_too_large",
        }
    }
}

/// Mint the capability URL itself, without rendering a response around it.
///
/// Split from [`mint_http_download`] so the oversized-response path can mint
/// the same token from its error arm: `deliver: "url"` never needs the body
/// (the row stores the credential-free request and replays it at redemption),
/// so a call that failed *because* its body was too large can still hand back
/// a working URL instead of only naming the flag that would have worked.
pub(super) async fn mint_http_descriptor(
    state: &AppState,
    ext: &axum::http::Extensions,
    scope: &OrgScope,
    action_req: &ActionRequest,
    d: &HttpDeferred<'_>,
    cause: MintCause,
) -> Result<crate::services::deferred_download::Descriptor, AppError> {
    // `oauth_injected`, not `auth_header.is_some()`: a template declaring a
    // query-param token injection resolves OAuth successfully but builds no
    // header, so the header check reads as "no credential" and would mint a
    // token the fetch cannot authenticate — a URL that 401s later instead of
    // an error now.
    if d.meta.oauth_injected {
        // OAuth credentials are minted live per call and `AuthHeader` has no
        // `Serialize` precisely so they can't be persisted. Re-minting at
        // fetch time is real work nothing shipped needs yet.
        return Err(AppError::BadRequest(
            "deliver: \"url\" is not supported for OAuth-authenticated services yet; \
             the deferred fetch cannot re-mint an OAuth token"
                .into(),
        ));
    }

    // Raw HTTP is the one shape whose `headers` come straight from the
    // caller, so it's the one shape that could smuggle a plaintext
    // credential into the persisted request.
    crate::services::deferred_download::reject_inline_credentials(action_req)?;

    let descriptor = crate::services::deferred_download::mint(
        state,
        ext,
        crate::services::deferred_download::Mint {
            org_id: d.auth.org_id,
            identity_id: d.identity_id,
            service_instance_id: d.meta.instance_id,
            service_key: d.req.service.as_deref(),
            action_key: d.req.action.as_deref(),
            request: Some(action_req.clone()),
            call_result_id: None,
            // Nothing has been fetched yet, so there is no upstream
            // content-type or length to report. The caller learns them
            // from the fetch response headers.
            mime: None,
            size_bytes: None,
            filename: None,
            expires_at_ceiling: None,
        },
    )
    .await?;

    // No upstream call happened, so there is no `action.executed` row.
    // Record the mint instead — otherwise a deferred call would leave no
    // trace at all between "agent asked" and a later `action.downloaded`.
    let _ = scope
        .clone()
        .log_audit_tagged(
            AuditEntry {
                org_id: d.auth.org_id,
                identity_id: Some(d.identity_id),
                action: "action.deferred",
                resource_type: d.req.service.as_deref(),
                resource_id: None,
                detail: serde_json::json!({
                    "runtime": "http",
                    "method": action_req.method,
                    "url": action_req.url,
                    "service": d.req.service,
                    "action": d.req.action,
                    "expires_at": descriptor.expires_at,
                    "cause": cause.as_str(),
                }),
                description: d.meta.description.as_deref(),
                ip_address: d.ip,
            },
            &tags::with_outcome(d.tags.to_vec(), false),
        )
        .await;

    Ok(descriptor)
}

/// What a `x-overslash-download` block's filters yielded, evaluated once.
///
/// Extracted so the ledger and the mint read the *same* answer rather than
/// running the filters twice and hoping jq is deterministic across two
/// envelopes it was handed separately.
pub(super) struct PickedDownload {
    pub url: Option<String>,
    pub mime: Option<String>,
    pub size: Option<String>,
    pub filename: Option<String>,
    pub sha256: Option<String>,
}

/// Evaluate a download declaration against a completed tool result.
///
/// The MCP envelope, as jq sees it, is `{runtime, tool, structured, content,
/// is_error}` — the same input shape `disclose` filters address. The disclosure
/// runner is reused rather than a second jq harness because it already owns the
/// timeout, the input-size ceiling and the `spawn_blocking`.
pub(super) async fn evaluate_download(
    spec: &overslash_core::types::DownloadSpec,
    result: &overslash_core::types::ActionResult,
    filter_timeout: std::time::Duration,
) -> Result<PickedDownload, String> {
    use overslash_core::types::DisclosureField;

    let envelope: serde_json::Value =
        serde_json::from_str(&result.body).unwrap_or(serde_json::Value::Null);

    let mut fields = vec![DisclosureField {
        label: "url".into(),
        filter: spec.url.clone(),
        max_chars: None,
        primary: false,
    }];
    for (label, filter) in [
        ("mime", spec.mime.as_ref()),
        ("size", spec.size.as_ref()),
        ("filename", spec.filename.as_ref()),
        ("sha256", spec.sha256.as_ref()),
    ] {
        if let Some(f) = filter {
            fields.push(DisclosureField {
                label: label.into(),
                filter: f.clone(),
                max_chars: None,
                primary: false,
            });
        }
    }

    let disclosed =
        crate::services::disclosure::run_disclosures(&fields, &envelope, filter_timeout)
            .await
            .map_err(|e| format!("download filters failed: {e}"))?;
    // Joined on label because the runner drops zero-yield filters, so positions
    // shift.
    let pick = |label: &str| -> Option<String> {
        disclosed
            .iter()
            .find(|d| d.label == label)
            .and_then(|d| d.value.clone())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };

    Ok(PickedDownload {
        url: pick("url"),
        mime: pick("mime"),
        size: pick("size"),
        filename: pick("filename"),
        sha256: pick("sha256"),
    })
}

/// Record what a download tool said about the bytes it referenced.
///
/// Deliberately *not* gated on `deliver: "url"`. The template's own guidance
/// tells agents to call a download tool without `deliver` when they want the
/// raw reference to forward — which is the common case — so gating the write on
/// the mint would leave exactly the paths that produce references to later
/// approvals unrecorded, and every one of those approvals showing a bare hash.
///
/// Best-effort throughout: the call succeeded, and failing it because a
/// descriptive row would not write trades a working call for a tidier ledger.
pub(super) async fn record_downloaded(
    state: &AppState,
    ext: &axum::http::Extensions,
    org_id: uuid::Uuid,
    instance_id: Option<uuid::Uuid>,
    service_key: Option<&str>,
    spec: &overslash_core::types::DownloadSpec,
    result: &overslash_core::types::ActionResult,
) {
    let filter_timeout = std::time::Duration::from_millis(state.config.filter_timeout_ms);
    let picked = match evaluate_download(spec, result, filter_timeout).await {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, "media ledger: download filters failed");
            return;
        }
    };
    let Some(media_path) = picked.url else {
        return;
    };
    if let Err(e) = overslash_db::repos::media_descriptor::record(
        state.db(ext),
        overslash_db::repos::media_descriptor::NewMediaDescriptor {
            org_id,
            service_instance_id: instance_id,
            service_key,
            media_path: &media_path,
            sha256: picked.sha256.as_deref(),
            mime: picked.mime.as_deref(),
            size_bytes: picked.size.as_deref().and_then(|s| s.parse::<i64>().ok()),
            filename: picked.filename.as_deref(),
            source: overslash_db::repos::media_descriptor::MediaSource::Download,
        },
    )
    .await
    {
        tracing::warn!(error = %e, "media ledger: download descriptor not recorded");
    }
}
