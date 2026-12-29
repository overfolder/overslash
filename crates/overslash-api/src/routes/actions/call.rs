//! `POST /v1/actions/call` execution handler.

use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};

use overslash_db::repos::audit::AuditEntry;
use overslash_db::scopes::OrgScope;

use crate::{
    AppState,
    error::AppError,
    extractors::{AuthContext, CallerTransport, CallerUserAgent, ClientIp, ReqExt},
    services::{
        audit_capture::{self, AuditResponseBodyMode},
        call_timeout, credential_scrub, group_ceiling, http_caller,
        response_filter::{self},
        response_size::ResponseSize,
        staged_upload, success_predicate,
    },
};
use overslash_core::{
    permissions::{GroupCeilingResult, PermissionKey},
    secret_injection::inject_secrets,
    types::{ResolvedActionRequest, service::Risk},
};

use super::resolve_metadata::prepare_args;
use super::upstream_error::{log_transport_error_audit, map_call_error};
use super::*;
use super::{approval_detail::*, resolve::*, service_resolve::*};

/// Marker inserted into the Response's extensions when the transport
/// succeeded but the *upstream* reported failure — an MCP tool's in-band
/// `is_error: true`, or an upstream HTTP 5xx (buffered and streamed).
/// `call_action` reads it to record the execution as `"upstream_error"`
/// instead of `"called"` (or, for streamed 5xx passthrough, `"failed"`),
/// keeping upstream outages distinguishable from Overslash's own errors.
/// Zero-sized and in-process only: it never serializes, it just rides the
/// Response from the inner handler to the metrics wrapper.
#[derive(Clone, Copy)]
pub(crate) struct UpstreamErrored;

#[allow(clippy::too_many_arguments)]
pub(super) async fn call_action_impl(
    State(state): State<AppState>,
    ReqExt(ext): ReqExt,
    auth: AuthContext,
    scope: OrgScope,
    ip: ClientIp,
    transport: CallerTransport,
    caller_ua: CallerUserAgent,
    Json(mut req): Json<CallRequest>,
) -> Result<Response, AppError> {
    // Reject filter + streaming up front — silently dropping the filter
    // could let an agent think it's getting a small slice and instead
    // pipe a multi-MB stream into its context window.
    let super::flags::RequestFlags {
        deliver_url,
        mode: requested_mode,
        blockers: request_blockers,
    } = super::flags::validate_request(&req)?;

    // Refused here, above the permission gate, rather than only at the async
    // fork below it. The fork sits *under* the gate, so on a flag-off
    // deployment a gated async call would otherwise file an approval stamped
    // `async` that no worker will ever drain — and its caller would never learn
    // async was refused.
    // Hybrid rides the same flag: it needs the executions row, the sweeps and
    // the poll surface async brought, and a saturated hybrid fork degrades onto
    // the async queue — which nothing drains with the flag off.
    // Caller-named only. A template's own `wait-mode` is not refused here — it
    // is simply never adopted, via `Blockers::async_disabled` below. Refusing
    // it would let one template take every call to an action down on a
    // deployment that never opted into async at all.
    if let Some(m) = requested_mode.filter(|m| m.is_deferred())
        && !state.config.async_execution.enabled
    {
        return Err(AppError::BadRequest(format!(
            "execution: \"{}\" is not enabled on this deployment",
            m.label()
        )));
    }

    // Validate filter syntax before any upstream call so a malformed
    // expression is a clean 400 — not a wasted upstream quota burn.
    // NOTE: More expensive that ceiling perms check, might move after it
    if let Some(filter) = req.filter.as_ref() {
        response_filter::validate_syntax(filter).map_err(AppError::FilterSyntax)?;
    }

    let identity_id = auth
        .identity_id
        .ok_or_else(|| AppError::BadRequest("api key must be bound to an identity".into()))?;

    // Resolve the identity to determine kind and owner for ceiling check
    let identity = scope
        .get_identity(identity_id)
        .await?
        .ok_or_else(|| AppError::NotFound("identity not found".into()))?;

    let ceiling_user_id = group_ceiling::ceiling_user_id_from_identity(&identity)?;

    // ── Argument validation gate ────────────────────────────────────
    //
    // Pre-resolve the action's metadata (cheap; no OAuth, no upstream
    // calls) and reject malformed args **before** any permission or
    // approval work. Sitting at the top of the handler — above the
    // ceiling check, above the permission walk, above the approval
    // branch — is what guarantees the ordering structurally: a future
    // refactor of `resolve_request` can't reintroduce the bug where a
    // user clicks "Allow" on a request that then fails validation.
    // The verb / `http` shapes carry an empty schema so the call is a
    // no-op for them.
    //
    // The service shapes thread the resolved `(svc, instance)` into
    // `resolve_request` below so the call hot path doesn't re-fetch
    // the template / instance from the DB.
    let (mut pre_meta, pre_resolved_mode_c) =
        resolve_action_metadata(&state, &ext, &auth, &scope, ceiling_user_id, &req).await?;
    // Rejections that only become visible once the template is known — a
    // platform action has nothing to defer, and a binary body would be
    // corrupted on its way into the row. Above argument coercion for the same
    // reason the argument gate sits above the permission walk: the cheapest
    // structurally-impossible answer first.
    let resolved_blockers = super::flags::validate_resolved(&req, pre_resolved_mode_c.as_ref())?;

    // Canonicalize and validate the arguments (aliases, pins, defaults,
    // coercion, `validate_args`) — see `prepare_args` for the order and why.
    prepare_args(&pre_meta, pre_resolved_mode_c.as_ref(), &mut req.params)?;
    // A callable subaction is the parent called with rewritten arguments:
    // rewrite it now, before anything reads the metadata, and validate the
    // result as the parent — the parent's schema is the one the upstream holds
    // the call to.
    let direct_subaction = super::subactions::lower_direct_call(
        std::time::Duration::from_millis(state.config.filter_timeout_ms),
        &mut pre_meta,
        pre_resolved_mode_c.as_ref(),
        &mut req,
    )
    .await?;
    if direct_subaction.is_some() {
        prepare_args(&pre_meta, pre_resolved_mode_c.as_ref(), &mut req.params)?;
    }

    // ── D42 SQL content policy ────────────────────────────────────────
    //
    // Params are fully canonical (aliases, pins, defaults, coercion,
    // validation) and the resolved instance is still on hand, so this is
    // the one point where the SQL param can be located, the target DB's
    // dialect read, and the statement classified.
    //
    // Only half the policy runs here. Naming the database needs
    // `x-overslash-resolve`, and no resolver has fired yet — `resolve_request`
    // below is what runs them, and it consumes the instance row this half
    // needs. So the verdict is finished by `finalize_sql_keys` once both
    // halves' inputs exist. The outcome feeds the `require_risk` gate, the
    // group ceiling, and the permission keys below — all fail-closed.
    let sql_class = classify_sql(
        std::time::Duration::from_millis(state.config.filter_timeout_ms),
        &pre_meta,
        pre_resolved_mode_c.as_ref(),
        &req.params,
    )
    .await;

    // ── Admin-as-owner impersonation ──────────────────────────────────
    //
    // When the resolved instance is owned by a different user than the
    // caller's ceiling, only org admins are allowed to invoke it. The
    // effective identity is rebound to the owner so OAuth/secrets, the
    // group ceiling, and the permission chain all anchor on the user
    // the service actually belongs to — the only credentials that make
    // the upstream call succeed. The admin identity is preserved on the
    // audit trail via `OrgScope::with_impersonator`.
    let (identity, identity_id, ceiling_user_id, scope) = apply_owner_impersonation(
        &scope,
        identity,
        identity_id,
        ceiling_user_id,
        pre_resolved_mode_c.as_ref().map(|m| &m.instance),
        req.service_id.is_some(),
    )
    .await?;

    // ── x-overslash-subactions ───────────────────────────────────────
    //
    // Params are final, so the call can be classified into its variants. Done
    // before resolution because the variants' own `required_scopes` are
    // checked against the instance's connection, and `resolve_request`
    // consumes the instance — its own scope gate only ever sees the parent.
    let subaction = super::subactions::classify(
        std::time::Duration::from_millis(state.config.filter_timeout_ms),
        &pre_meta,
        &req.params,
        direct_subaction.as_deref(),
    )
    .await?;
    if let Some(outcome) = &subaction {
        outcome
            .check_scopes(
                &state,
                &scope,
                ceiling_user_id,
                pre_resolved_mode_c.as_ref(),
                req.return_url.as_deref(),
            )
            .await?;
    }

    // Resolve the request to a concrete ActionRequest. Passing `ceiling_user_id` reuses
    // the identity lookup above so service-name resolution doesn't re-fetch it.
    // The live OAuth credential (when one resolved) rides separately on
    // `auth_header` — `action_req` itself is credential-free and therefore
    // safe to serialize into approval/audit/replay surfaces.
    let (resolved, meta) = resolve_request(
        &state,
        &ext,
        &auth,
        &scope,
        ceiling_user_id,
        &req,
        pre_resolved_mode_c,
    )
    .await?;
    let ResolvedActionRequest {
        request: action_req,
        auth_header,
    } = resolved;
    let mut meta = meta;
    // Folded into `meta` here, above every reader of risk, description,
    // disclosure, tags and keys, so the ceiling, the approval and the audit
    // all see the classified call. The description renders now because the
    // resolvers' display names only exist from here.
    if let Some(outcome) = &subaction {
        outcome.apply(&mut meta, &req.params);
    }

    // ── The execution-mode cascade ──────────────────────────────────
    //
    // Rung 1 is the request, rung 2 the action template, and the floor is
    // synchronous. Folded *here* — below resolution, above everything that
    // reads a mode — because the template rung arrives on `meta` and does not
    // exist until the action does, and because four things downstream branch
    // on the answer: the per-mode D56 ceiling, the approval stamp, and the two
    // dispatch forks. Nothing between `validate_request` and this line reads a
    // mode, which is what makes the move down safe.
    let wait = crate::services::wait_mode::resolve(
        requested_mode,
        meta.action_wait_mode,
        crate::services::wait_mode::Blockers {
            platform_runtime: resolved_blockers.platform_runtime,
            binary_response: resolved_blockers.binary_response,
            async_disabled: !state.config.async_execution.enabled,
            ..request_blockers
        },
    );
    let mode = wait.mode();
    if let (Some(dropped), Some(reason)) = (wait.demoted_from(), wait.blocked_by()) {
        // Silent to the caller, never silent to us: this is the one path where
        // a template says one thing and the gateway does another, so it has to
        // be greppable and countable. See D73 on why it is not a 400.
        tracing::info!(
            service = req.service.as_deref().unwrap_or("-"),
            action = req.action.as_deref().unwrap_or("-"),
            declared = dropped.label(),
            blocked_by = reason,
            "action wait-mode demoted to sync",
        );
        overslash_metrics::actions::record_wait_mode_demotion(reason);
    }
    super::flags::validate_effective(&req, mode)?;
    // Only carried when the request did not name the mode: the two deferred
    // envelopes report it, and a caller that asked for async does not need
    // telling where async came from.
    let mode_source = wait.is_derived().then(|| wait.source().label());

    // Caller-asserted risk gate (MCP `overslash_read`): reject before any
    // permission/approval work if the resolved action mutates. The declared
    // risk (falling back to HTTP-method inference for verb / `http` shapes)
    // is merged with the SQL classification — a `dynamic` action carrying a
    // SELECT-only query passes as read here; a write-classified (or
    // unclassifiable) one is rejected. Same value as the ceiling check below.
    // The policy's second half: the database's own name exists only now that
    // `resolve_request` has run its resolvers. Nothing between `classify_sql`
    // and here reads `sql_policy`, which is what makes the split safe.
    let sql_policy = sql_class.map(|class| finish_sql_policy(&meta, class));

    let effective = effective_risk(meta.risk, sql_policy.as_ref(), &action_req.method);
    if let Some(required) = req.require_risk
        && required == Risk::Read
        && effective.is_mutating()
    {
        let action_label = req
            .action
            .as_deref()
            .or(req.service.as_deref())
            .unwrap_or(&action_req.url);
        return Err(AppError::BadRequest(format!(
            "action '{action_label}' is risk={effective}; this entry point only permits risk=read actions. Use overslash_call instead."
        )));
    }

    // System-derived metadata tags for this call. Minted from the *resolved*
    // request but the *pre-injection* URL — `action_req.url` still carries
    // `{secret}` placeholders, so a `host:` tag can never leak an injected
    // credential the way the post-injection `resolved_url` might.
    //
    // `enforce_permission_chain` mints the identical set for the approval it
    // may create; both go through `tags::call_tags` so the two cannot drift.
    let call_tags = tags::call_tags(
        &meta,
        sql_policy.as_ref(),
        effective,
        tags::Transport::of(&meta, req.prefer_stream.unwrap_or(false)),
        &action_req.url,
    );

    // After the no-`service` rejection in `resolve_action_metadata`,
    // `meta.service_scope` is always `Some` — both the action shape and
    // the verb shape (including `service: "http"`) populate it.
    let scope_meta = meta
        .service_scope
        .as_ref()
        .expect("resolve_request always sets service_scope after the no-service-rejection gate");
    let perm_keys = if let Some(ref verb) = scope_meta.http_verb {
        PermissionKey::from_service_http(&scope_meta.service_key, &verb.method, &verb.path)
    } else {
        let scope = resolve_scope_values(
            &scope_meta.scope_param,
            &canonical_scope_params(&req.params, &meta.canonical),
            std::time::Duration::from_millis(state.config.filter_timeout_ms),
            &scope_meta.service_key,
            &scope_meta.action_key,
        )
        .await;
        PermissionKey::from_service_action(&scope_meta.service_key, scope_meta.key_action(), &scope)
    };
    // D42: per-table keys join (or, for the bare `:*` fallback, replace)
    // the scope_param keys; column keys ride separately as deny-screen.
    // Subaction keys replace the parent's, unless an item went unclaimed. They
    // go in *before* the D42 table keys, which must never be the ones
    // replaced: a per-table gate is not something a variant can stand in for.
    let perm_keys = match &subaction {
        Some(outcome) => outcome.merge_keys(perm_keys),
        None => perm_keys,
    };
    let perm_keys = merge_sql_keys(perm_keys, scope_meta, sql_policy.as_ref());
    let deny_screen_keys: Vec<PermissionKey> = sql_policy
        .as_ref()
        .map(|sp| sp.column_keys.clone())
        .unwrap_or_default();

    // ── Layer 1: Group ceiling check ─────────────────────────────────
    //
    // Owner access to a service flows through the user's auto-managed Myself
    // group grant (admin access, read-level auto-approval by default), so
    // every call runs through this same ceiling — including ones targeting a
    // service owned by the caller's ceiling user.
    let ceiling_service = scope_meta.service_key.clone();
    // Same merged value as the `require_risk` gate: a write-classified SQL
    // statement is measured against the write rung of both ladders, so it
    // can exceed a read-only ceiling and forfeit a read-only auto-approval.
    let ceiling_risk = effective;

    let ceiling = group_ceiling::load_ceiling(&scope, ceiling_user_id).await?;

    // `auto_approved = true` means a matching grant's `auto_approve_level`
    // covers this action's risk — Layer 2 is skipped entirely (no permission
    // rule is written, no approval is filed).
    let mut skip_layer2 = false;
    // Set when the only thing standing between this call and the bypass is
    // its `x-overslash-sensitive` mark; stamped on the approval it may file.
    let mut held_sensitive = false;

    if ceiling.has_groups {
        match group_ceiling::check_ceiling(&ceiling, &ceiling_service, ceiling_risk, meta.sensitive)
        {
            GroupCeilingResult::ExceedsCeiling(reason) => {
                return Ok(
                    (StatusCode::FORBIDDEN, Json(CallResponse::Denied { reason })).into_response(),
                );
            }
            GroupCeilingResult::WithinCeiling { auto_approved } => {
                if auto_approved && identity.kind != "user" {
                    skip_layer2 = true;
                }
                held_sensitive = identity.kind != "user"
                    && group_ceiling::held_for_sensitivity(
                        &ceiling,
                        &ceiling_service,
                        ceiling_risk,
                        meta.sensitive,
                        auto_approved,
                    );
            }
            GroupCeilingResult::NoGroups => {}
        }
    }
    // has_groups == false → NoGroups → permissive (no ceiling enforced)

    // D42/D53: a deny rule overrides every allow mechanism — including the
    // `auto_approve_level` bypass and the users-are-their-own-approvers
    // rule, both of which skip the chain walk below. A SQL-classified call
    // therefore runs a deny-only sweep whenever the full walk won't: a
    // `column=…/ssn` or `column_star=…` deny (or a table deny) is a hard 403
    // no matter which fast path the call took.
    //
    // D53 widens the sweep to *any* mutating call that took the auto-approve
    // bypass, SQL-classified or not. Before write-level auto-approval existed
    // the bypass could only ever free reads, so the blast radius of skipping
    // deny rules along with the rest of Layer 2 was small enough to live with
    // outside the SQL tier. A grant that auto-approves writes changes that: a
    // deny is often the *only* thing standing between an agent and a mutation
    // an admin explicitly carved out. Reads keep the old zero-query fast path
    // — that behaviour is unchanged and a read bypass was never intended to
    // consult the chain.
    let walk_will_run = identity.kind != "user" && pre_meta.needs_gate && !skip_layer2;
    let auto_approved_mutation = skip_layer2 && ceiling_risk.is_mutating();
    if (sql_policy.is_some() || auto_approved_mutation) && !walk_will_run {
        let mut screen: Vec<PermissionKey> = perm_keys.clone();
        screen.extend(deny_screen_keys.iter().cloned());
        if let Some(reason) =
            crate::services::permission_chain::denied_anywhere(&scope, identity_id, &screen).await?
        {
            return Ok(
                (StatusCode::FORBIDDEN, Json(CallResponse::Denied { reason })).into_response(),
            );
        }
    }

    // Org-level call settings: audit capture mode plus the D56 timeout rungs.
    // One PK lookup on the hot path — the org row isn't otherwise fetched
    // here, and folding both consumers into one query keeps it at one.
    //
    // Both halves degrade rather than fail, for different reasons. Capture is
    // best-effort observability (the audit write is itself fire-and-forget),
    // so it falls back to Off. The timeouts fall back to *no org opinion*,
    // which lands on the deployment default — never on "unbounded", which is
    // the one outcome a failed read must not be able to produce.
    let org_call_settings = match overslash_db::repos::org::get_call_settings(
        state.db(&ext),
        auth.org_id,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "org call settings read failed; using deployment defaults");
            None
        }
    };
    let audit_body_mode = org_call_settings
        .as_ref()
        .map(|s| AuditResponseBodyMode::parse_or_off(&s.audit_response_body_mode))
        .unwrap_or(AuditResponseBodyMode::Off);

    // Resolved once, here, before the MCP / HTTP / deferred forks — so every
    // runtime gets the same number and the cascade lives in exactly one place.
    let call_timeout = call_timeout::resolve(
        call_timeout::TimeoutLayers {
            per_call_ms: req.timeout_ms,
            action_ms: meta.action_timeout_ms,
            service_ms: meta.service_timeout_ms,
            org_default_ms: org_call_settings
                .as_ref()
                .and_then(|s| s.call_timeout_ms)
                .map(|v| v as u64),
            org_max_ms: org_call_settings
                .as_ref()
                .and_then(|s| s.max_call_timeout_ms)
                .map(|v| v as u64),
        },
        state.config.call_timeout_ms,
        // Per-mode ceiling (D62). The synchronous maximum exists to sit under
        // Cloud Run's request cap, and no proxy is counting for an async call.
        // It has to be chosen *here* rather than at the fork below: `resolve`
        // errors on a per-call value above the ceiling, and the worker's
        // `reclamp_stored` only ever clamps down — so a budget refused here can
        // never be recovered later, on the direct path or through an approval.
        // Hybrid takes the async ceiling too: after a handoff there is no
        // connection, so the sync ceiling's premise — sit under the proxy's
        // request cap — no longer holds. Safe because a hybrid *connection* is
        // bounded by the handoff, never by this budget.
        if mode.is_deferred() {
            state.config.async_execution.call_timeout_max_ms
        } else {
            state.config.call_timeout_max_ms
        },
    )
    .map_err(|e| AppError::BadRequest(e.to_string()))?;

    // `deliver: "url"` travels with an approval and is minted at replay, so a
    // call the mint could never honour is refused here, above the gate —
    // not after a person has approved it. See `deferred::check_deliverable`.
    if deliver_url {
        deferred::check_deliverable(&meta, &action_req, req.action.as_deref())?;
    }

    // Resolved *before* the gate on purpose: a call that gets gated stores
    // this budget on the approval, so the eventual replay honours what the
    // caller asked for instead of falling back to a deployment default.
    // Layer 2 (agents/sub-agents only): walk the ancestor chain and file an
    // approval at the first gap. `permission_gate` documents why the gate
    // keys off the pre-resolution estimate.
    if let Some(resp) = permission_gate::enforce_permission_chain(
        &state,
        &ext,
        &auth,
        &scope,
        &ip,
        &req,
        &identity,
        identity_id,
        &meta,
        &action_req,
        auth_header.is_some(),
        &perm_keys,
        &deny_screen_keys,
        sql_policy.as_ref(),
        effective,
        pre_meta.needs_gate,
        skip_layer2,
        held_sensitive,
        mode,
        call_timeout,
    )
    .await?
    {
        return Ok(resp);
    }

    // Registry-bounded `template_key` for the upstream-response counter,
    // shared by the MCP and HTTP dispatch forks below. Same bounding the
    // metrics wrapper in `mod.rs` applies to `record_execution`.
    let upstream_tpl = super::bounded_template_key(&state.registry, req.service.as_deref());

    // ── Async fork ───────────────────────────────────────────────────
    // Everything above is validation, resolution, and authorisation; the forks
    // below are the only code that dials anything. Sitting exactly between them
    // is what makes "async runs the same call, just not on this connection"
    // structurally true — and why this is a field on CallRequest, not a second
    // endpoint. See `async_accept` and DECISIONS D62.
    if mode.is_hybrid() {
        // Resolved here rather than beside the D56 budget above because it is
        // bounded *by* that budget, and only this branch has an opinion on it.
        let handoff = crate::services::hybrid::resolve_handoff(
            req.handoff_after_ms,
            meta.action_handoff_after_ms,
            &state.config.async_execution,
            call_timeout.ms(),
            state.config.call_timeout_max_ms,
        )?;
        return super::hybrid::start(
            &state,
            &ext,
            &scope,
            &auth,
            identity_id,
            &req,
            &meta,
            &action_req,
            auth_header.is_some(),
            call_timeout,
            handoff,
            &call_tags,
            ip.0.as_deref(),
            &upstream_tpl,
            mode_source,
        )
        .await;
    }

    if mode.is_async() {
        return super::async_accept::accept(
            &state,
            &ext,
            &scope,
            &auth,
            identity_id,
            &req,
            &meta,
            &action_req,
            auth_header.is_some(),
            call_timeout,
            &call_tags,
            ip.0.as_deref(),
            &upstream_tpl,
            mode_source,
        )
        .await;
    }

    // ── MCP dispatch fork ────────────────────────────────────────────
    // A whole runtime branch that returns its own response; see `call_mcp`.
    if let Some(mcp_target) = meta.mcp_target.as_ref() {
        return super::call_mcp::dispatch(
            &state,
            &ext,
            &scope,
            &auth,
            identity_id,
            &req,
            &meta,
            mcp_target,
            &action_req,
            ip.0.as_deref(),
            call_tags,
            &upstream_tpl,
            audit_body_mode,
            deliver_url,
        )
        .await;
    }

    // ── Platform dispatch fork ───────────────────────────────────────
    // Platform-runtime services are dispatched in-process to the handler
    // registry. No HTTP call, no secret injection, no streaming path.
    // The dispatch itself (handler lookup, access-level computation, ctx
    // construction) is shared with the approval-replay path at
    // `POST /v1/approvals/{id}/call` via `platform_caller::invoke`.
    if let Some(pt) = meta.platform_target.as_ref() {
        let params: std::collections::HashMap<String, serde_json::Value> =
            pt.params.clone().into_iter().collect();

        let value = crate::services::platform_caller::invoke(
            &state,
            &ext,
            &scope,
            identity_id,
            ceiling_user_id,
            &pt.action_key,
            params,
        )
        .await?;

        let mut result = overslash_core::types::ActionResult {
            status_code: 200,
            body: serde_json::to_string(&value).unwrap_or_default(),
            headers: std::collections::HashMap::new(),
            duration_ms: 0,
            filtered_body: None,
            wire_bytes: None,
            body_failed: false,
        };
        let mut audit_detail = serde_json::json!({
            "runtime": "platform",
            "action": req.action,
            "service": req.service,
        });
        // Platform handlers answer from our own database, so there is no cap
        // to dodge here either — but `list_pending` on a busy org is exactly
        // the kind of response a caller wants to project down before reading.
        let filter_audit = filter_apply::apply_to(&state, &req, &mut result).await;
        filter_apply::record(&mut audit_detail, filter_audit);
        let _ = scope
            .clone()
            .log_audit_tagged(
                AuditEntry {
                    org_id: auth.org_id,
                    identity_id: Some(identity_id),
                    action: "action.executed",
                    resource_type: req.service.as_deref(),
                    resource_id: None,
                    detail: audit_detail,
                    description: meta.description.as_deref(),
                    ip_address: None,
                },
                &tags::with_outcome(call_tags.clone(), false),
            )
            .await;

        let rendered =
            render_stored(&state, &ext, &result, &req, &meta, auth.org_id, identity_id).await;
        return Ok((
            StatusCode::OK,
            Json(CallResponse::Called {
                result: rendered,
                action_description: meta.description,
                // Platform handlers run in-process: failures surface as
                // `AppError`, so a Called envelope is always a success.
                is_error: false,
                execution_id: None,
            }),
        )
            .into_response());
    }

    // ── Deferred delivery (HTTP runtime) ─────────────────────────────
    // See `deferred::mint_http_download`.
    if deliver_url {
        let d = deferred::HttpDeferred {
            auth: &auth,
            req: &req,
            meta: &meta,
            identity_id,
            ip: ip.0.as_deref(),
            tags: &call_tags,
        };
        return deferred::mint_http_download(&state, &ext, &scope, &action_req, d).await;
    }

    let creds = crate::services::action_caller::resolve_credentials(
        &state,
        &scope,
        req.service.as_deref(),
        &action_req,
        identity_id,
    )
    .await?;

    let (resolved_url, mut resolved_headers) = inject_secrets(&action_req, &creds.values)
        .map_err(|e| AppError::BadRequest(e.to_string()))?;
    // Send-time merge of the live OAuth credential — the only point where
    // the token and the outgoing request meet.
    if let Some(ah) = &auth_header {
        resolved_headers.insert(ah.name.clone(), ah.value.clone());
    }
    creds
        .apply_serverless_auth(&state.config, &resolved_url, &mut resolved_headers)
        .await?;
    // The inline caller's User-Agent, ahead of ours. One already on the request
    // (a Mode A header, a template's) is deliberate and stays as it is.
    if let Some(ua) = caller_ua.upstream_value()
        && !resolved_headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("user-agent"))
    {
        resolved_headers.insert("User-Agent".into(), ua);
    }
    let resolved_url = state.config.apply_base_overrides(&resolved_url);
    // Staged uploads meet the body here, as credentials meet the headers above.
    let wire = staged_upload::wire_body(&state, scope.db(), auth.org_id, &action_req).await?;

    // Streaming proxy path — see `call_stream`.
    if req.prefer_stream.unwrap_or(false) {
        let d = deferred::HttpDeferred {
            auth: &auth,
            req: &req,
            meta: &meta,
            identity_id,
            ip: ip.0.as_deref(),
            tags: &call_tags,
        };
        let s = super::call_stream::InlineStream {
            url: &resolved_url,
            headers: &resolved_headers,
            credential_headers: &http_caller::credential_headers(&action_req, auth_header.as_ref()),
            body: wire.or(action_req.body.as_deref()),
            timeout: call_timeout,
            offer_prefer_stream: transport.offers_prefer_stream(),
            audit_body_mode,
            upstream_tpl: &upstream_tpl,
        };
        return super::call_stream::stream_inline(&state, &scope, &action_req, &d, s).await;
    }

    // Buffered call path (default). Echoed credentials are scrubbed on arrival.
    let scrubber =
        credential_scrub::CredentialScrubber::injected(&creds.values, auth_header.as_ref());
    let mut result = match http_caller::call(
        &action_req.method,
        &resolved_url,
        &resolved_headers,
        &http_caller::credential_headers(&action_req, auth_header.as_ref()),
        wire.or(action_req.body.as_deref()),
        state.config.max_response_body_bytes,
        call_timeout.duration(),
    )
    .await
    {
        Ok(result) => scrubber.scrub_result(result),
        Err(e) => {
            // Nothing arrived: audit a secret-safe error summary, then propagate.
            log_transport_error_audit(
                &scope,
                auth.org_id,
                identity_id,
                &action_req,
                req.service.as_deref(),
                req.action.as_deref(),
                &e,
                meta.description.as_deref(),
                ip.0.as_deref(),
                &tags::with_outcome(call_tags.clone(), true),
            )
            .await;
            // Mint the retry the hint would otherwise only name. This is
            // best-effort by construction: `mint_http_descriptor` refuses
            // OAuth-injected services and inline raw-HTTP credentials, and a
            // mint that fails for any other reason must not replace the error
            // the caller actually hit — so every failure collapses to `None`
            // and the 502 goes out exactly as it did before.
            if let Some(size) = crate::services::response_size::of_call_error(&e) {
                size.record_metric(&upstream_tpl, "http");
            }
            let download = if matches!(e, http_caller::CallError::ResponseTooLarge { .. }) {
                deferred::mint_http_descriptor(
                    &state,
                    &ext,
                    &scope,
                    &action_req,
                    &deferred::HttpDeferred {
                        auth: &auth,
                        req: &req,
                        meta: &meta,
                        identity_id,
                        ip: ip.0.as_deref(),
                        tags: &call_tags,
                    },
                    deferred::MintCause::ResponseTooLarge,
                )
                .await
                .ok()
            } else {
                None
            };
            return Err(map_call_error(
                e,
                call_timeout,
                transport.offers_prefer_stream(),
                download,
                page_size_param(&meta),
            ));
        }
    };
    // Transport failures / oversized bodies bail above (with an error audit
    // row but no upstream-response sample) —
    // this counter only counts responses that actually arrived upstream.
    overslash_metrics::actions::record_upstream_response(
        &upstream_tpl,
        "http",
        overslash_metrics::actions::status_class(result.status_code),
    );

    let filter_ms = std::time::Duration::from_millis(state.config.filter_timeout_ms);
    success_predicate::judge(&mut result, meta.action_success.as_deref(), filter_ms).await;
    let filter_audit = filter_apply::apply_to(&state, &req, &mut result).await;

    let upstream_error = result.is_upstream_error();
    let mut audit_detail = serde_json::json!({
        "method": action_req.method,
        "url": action_req.url,
        "status_code": result.status_code,
        // Normalized upstream-failure flag, same field MCP audit details
        // carry — lets the dashboard flag failed executions across
        // runtimes without re-deriving from status_code.
        "is_error": upstream_error,
        "duration_ms": result.duration_ms,
        "service": req.service,
        "action": req.action,
    });
    let max_body = state.config.max_response_body_bytes;
    let size = ResponseSize::complete(&result, max_body);
    size.stamp(&mut audit_detail);
    size.record_metric(&upstream_tpl, "http");
    if let Some(sp) = &sql_policy {
        audit_detail
            .as_object_mut()
            .expect("audit_detail is a json object")
            .insert("sql".into(), tags::sql_audit_block(sp));
    }
    // Org-gated response capture (off / errors_only / all), truncated at
    // AUDIT_RESPONSE_BODY_MAX_BYTES.
    if audit_capture::should_capture(audit_body_mode, upstream_error) {
        audit_detail
            .as_object_mut()
            .expect("audit_detail is a json object")
            .insert(
                "response".to_string(),
                audit_capture::capture_body(
                    &result.body,
                    result.headers.get("content-type").map(String::as_str),
                    state.config.audit_response_body_max_bytes,
                ),
            );
    }
    filter_apply::record(&mut audit_detail, filter_audit);
    let called_disclosed = compute_disclosure(
        &meta,
        &action_req,
        std::time::Duration::from_millis(state.config.filter_timeout_ms),
    )
    .await;
    if !called_disclosed.is_empty() {
        audit_detail
            .as_object_mut()
            .expect("audit_detail is a json object")
            .insert(
                "disclosed".into(),
                serde_json::to_value(&called_disclosed).unwrap_or_default(),
            );
    }

    let _ = scope
        .clone()
        .log_audit_tagged(
            AuditEntry {
                org_id: auth.org_id,
                identity_id: Some(identity_id),
                action: "action.executed",
                resource_type: req.service.as_deref(),
                resource_id: None,
                detail: audit_detail,
                description: meta.description.as_deref(),
                ip_address: ip.0.as_deref(),
            },
            &tags::with_outcome(call_tags.clone(), upstream_error),
        )
        .await;

    // Google's metadata-scope denial (403 `"Metadata scope does not support…"`)
    // means the injected access token is metadata-only even though the
    // connection's recorded scopes claim a broader grant (connection
    // `85844f1a`). Returning the upstream 403 inside a 200 `Called` envelope
    // makes the partner's agent loop forever — the recorded scopes pass the
    // scope-gate so it keeps retrying. Surface a typed `reauth_required`
    // instead so the loop breaks and the partner re-consents.
    if super::auth::is_metadata_scope_denial(result.status_code, &result.body)
        && let Some(service_key) = req.service.as_deref()
        && let Some(err) = super::auth::metadata_scope_reauth_envelope(
            &state,
            &ext,
            &scope,
            ceiling_user_id,
            service_key,
        )
        .await
    {
        return Err(err);
    }

    let rendered =
        render_stored(&state, &ext, &result, &req, &meta, auth.org_id, identity_id).await;

    let mut resp = (
        StatusCode::OK,
        Json(CallResponse::Called {
            result: rendered,
            action_description: meta.description,
            is_error: upstream_error,
            execution_id: None,
        }),
    )
        .into_response();
    // Upstream 5xx rides inside this 200 envelope — same in-band shape as
    // an MCP tool error, same marker, so the metrics wrapper records it as
    // `upstream_error` rather than a plain `called`. Mirrors the replay
    // path's `status_code >= 500` classification.
    if result.status_code >= 500 {
        resp.extensions_mut().insert(UpstreamErrored);
    }
    Ok(resp)
}
