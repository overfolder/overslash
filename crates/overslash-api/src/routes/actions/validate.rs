//! `POST /v1/actions/validate` dry-run handler + arg-validation error builder.

use std::collections::HashMap;

use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};

use overslash_db::scopes::OrgScope;

use crate::{
    AppState,
    error::AppError,
    extractors::{AuthContext, ReqExt},
    services::{
        group_ceiling,
        response_filter::{self},
    },
};
use overslash_core::{
    permissions::{GroupCeilingResult, PermissionKey},
    types::service::Risk,
};

use super::*;
use super::{resolve::*, service_resolve::*};

/// Outcome label tracked alongside the response so the metrics wrapper
/// can distinguish e.g. `validated` vs `would_require_approval` without
/// re-parsing the response body.
pub(super) async fn validate_action_impl(
    State(state): State<AppState>,
    ReqExt(ext): ReqExt,
    auth: AuthContext,
    scope: OrgScope,
    Json(mut req): Json<CallRequest>,
) -> Result<(Response, &'static str), AppError> {
    // Filter syntax — same gate as `/call`. A malformed expression is a
    // 400, not a wasted upstream burn.
    if let Some(filter) = req.filter.as_ref() {
        response_filter::validate_syntax(filter).map_err(AppError::FilterSyntax)?;
    }

    let identity_id = auth
        .identity_id
        .ok_or_else(|| AppError::BadRequest("api key must be bound to an identity".into()))?;
    let identity = scope
        .get_identity(identity_id)
        .await?
        .ok_or_else(|| AppError::NotFound("identity not found".into()))?;
    let ceiling_user_id = group_ceiling::ceiling_user_id_from_identity(&identity)?;

    // Cheap resolution — loads the action template (service shapes)
    // without running OAuth, param resolvers, or scope checks. The
    // resolved template/instance ride along but the validate path
    // doesn't forward them anywhere; they're dropped at the end of
    // this scope.
    let (mut meta, resolved_mode_c) =
        resolve_action_metadata(&state, &ext, &auth, &scope, ceiling_user_id, &req).await?;

    // Mirror `/call`'s admin-as-owner rebind so validation answers reflect
    // the identity that would actually run the action — see the matching
    // block in `call_action_impl` for the full rationale.
    let (identity, identity_id, ceiling_user_id, scope) = apply_owner_impersonation(
        &scope,
        identity,
        identity_id,
        ceiling_user_id,
        resolved_mode_c.as_ref().map(|m| &m.instance),
        req.service_id.is_some(),
    )
    .await?;

    // Canonicalize and validate the arguments in lockstep with `/call` — the
    // same function, so the dry-run validates the exact keys and values the
    // real call would execute and the 400 bodies stay byte-identical.
    super::resolve_metadata::prepare_args(&meta, resolved_mode_c.as_ref(), &mut req.params)?;
    // A callable subaction is rewritten into its parent exactly as `/call`
    // rewrites it, then validated again as the parent.
    let direct_subaction = super::subactions::lower_direct_call(
        std::time::Duration::from_millis(state.config.filter_timeout_ms),
        &mut meta,
        resolved_mode_c.as_ref(),
        &mut req,
    )
    .await?;
    if direct_subaction.is_some() {
        super::resolve_metadata::prepare_args(&meta, resolved_mode_c.as_ref(), &mut req.params)?;
    }
    // Subaction classification, in lockstep with `/call`. A dry run runs no
    // resolvers (D55), so descriptions name raw arguments — but keys and risk
    // never read display names, so those match `/call` exactly.
    let subaction = super::subactions::classify(
        std::time::Duration::from_millis(state.config.filter_timeout_ms),
        &meta,
        &req.params,
        direct_subaction.as_deref(),
    )
    .await?;

    // D42 SQL content policy — in lockstep with `/call`, so the dry-run
    // reports the same effective risk and table/column keys the real call
    // would derive.
    //
    // One divergence, inherited from the D55 one below: `/call` names the
    // database from its `x-overslash-resolve` answer, and a dry run runs no
    // resolvers, so the preview keys on the raw db id alone. That stays safe
    // because the id is one of the two spellings `/call` mints (see
    // `DbLabel`): every key this preview produces is a key the real call
    // answers to, so a grant that covers the preview always covers the call.
    // The preview can only ever read *stricter* — a name-written grant shows
    // as uncovered here and still works there, never the reverse.
    let sql_policy = super::classify_sql(
        std::time::Duration::from_millis(state.config.filter_timeout_ms),
        &meta,
        resolved_mode_c.as_ref(),
        &req.params,
    )
    .await
    .map(|class| {
        let scope = meta.service_scope.as_ref().expect(
            "resolve_action_metadata always sets service_scope after the no-service-rejection gate",
        );
        super::finalize_sql_keys(scope, class, &std::collections::HashMap::new())
    });

    // Caller-asserted risk gate — mirrors `/call` (which runs it inside
    // `resolve_request` after `validate_args` has already gated bad args).
    let declared = match &subaction {
        Some(outcome) => Some(outcome.risk.into()),
        None => meta.risk,
    };
    let effective = super::effective_risk(declared, sql_policy.as_ref(), &meta.raw_method);
    if let Some(required) = req.require_risk
        && required == Risk::Read
        && effective.is_mutating()
    {
        let action_label = req
            .action
            .as_deref()
            .or(req.service.as_deref())
            .unwrap_or(&meta.raw_url);
        return Err(AppError::BadRequest(format!(
            "action '{action_label}' is risk={effective}; this entry point only permits risk=read actions. Use overslash_call instead."
        )));
    }

    // Permission key derivation — same logic as `/call` runs after
    // `resolve_request` returns, using the resolved scope and method.
    // After the no-`service` rejection in `resolve_action_metadata`,
    // `meta.service_scope` is always `Some` (both action and verb shapes
    // populate it; `http` flows through the verb shape).
    //
    // One deliberate divergence (D55): a param whose `resolve:` declares
    // `scope:` has its value canonicalized before `/call` derives keys, and
    // this preview does not. Resolution is an authenticated upstream round
    // trip, and `resolve_action_metadata` is documented as cheap — no OAuth,
    // no upstream calls — so a dry run does not pay for one. The preview
    // therefore keys on the caller's raw argument, which is the *stricter*
    // reading: an address that `/call` would collapse onto a granted
    // canonical key previews as uncovered, never the reverse.
    let svc = meta.service_scope.as_ref().expect(
        "resolve_action_metadata always sets service_scope after the no-service-rejection gate",
    );
    let perm_keys = if let Some(ref verb) = svc.http_verb {
        PermissionKey::from_service_http(&svc.service_key, &verb.method, &verb.path)
    } else {
        // The same evaluator `/call` runs. D55's "a dry run buys no upstream
        // round trips" does not apply — an extractor is jq over an in-memory
        // map, not an authenticated fetch — and mirroring it is what makes
        // `/validate` the place a template author debugs one: the preview
        // shows the sentinel key rather than hiding the failure until a real
        // call.
        let scope = super::resolve_scope_values(
            &svc.scope_param,
            &req.params,
            std::time::Duration::from_millis(state.config.filter_timeout_ms),
            &svc.service_key,
            &svc.action_key,
        )
        .await;
        PermissionKey::from_service_action(&svc.service_key, svc.key_action(), &scope)
    };
    // Same order as `/call`: subaction keys first, then the D42 table keys.
    let perm_keys = match &subaction {
        Some(outcome) => outcome.merge_keys(perm_keys),
        None => perm_keys,
    };
    let perm_keys = super::merge_sql_keys(perm_keys, svc, sql_policy.as_ref());
    let deny_screen_keys: Vec<PermissionKey> = sql_policy
        .as_ref()
        .map(|sp| sp.column_keys.clone())
        .unwrap_or_default();

    // Layer 1: group ceiling. Surfaced as a permission status, not a
    // 403 — validate always returns 200 on a well-formed call so the
    // caller has a single decode path.
    let ceiling_service = svc.service_key.clone();
    // Same merged value as the risk gate above — lockstep with `/call`.
    let ceiling_risk = effective;
    let ceiling = group_ceiling::load_ceiling(&scope, ceiling_user_id).await?;
    let mut skip_layer2 = false;
    // Lockstep with `/call`: the dry-run names the same `reason` the real
    // call's pending envelope would.
    let mut held_sensitive = false;
    if ceiling.has_groups {
        match group_ceiling::check_ceiling(&ceiling, &ceiling_service, ceiling_risk, meta.sensitive)
        {
            GroupCeilingResult::ExceedsCeiling(reason) => {
                let body = serde_json::json!({
                    "ok": true,
                    "permission": {
                        "status": "exceeds_ceiling",
                        "reason": reason,
                    },
                });
                return Ok((
                    (StatusCode::OK, Json(body)).into_response(),
                    "exceeds_ceiling",
                ));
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

    // D42/D53 deny-only sweep — lockstep with `/call`: a deny rule overrides
    // the auto-approve bypass and the user fast path, so the dry-run reports
    // the same hard denial the real call would return.
    let walk_will_run = identity.kind != "user" && meta.needs_gate && !skip_layer2;
    let auto_approved_mutation = skip_layer2 && ceiling_risk.is_mutating();
    if (sql_policy.is_some() || auto_approved_mutation) && !walk_will_run {
        let mut screen: Vec<PermissionKey> = perm_keys.clone();
        screen.extend(deny_screen_keys.iter().cloned());
        if let Some(reason) =
            crate::services::permission_chain::denied_anywhere(&scope, identity_id, &screen).await?
        {
            let body = serde_json::json!({
                "ok": true,
                "permission": { "status": "denied", "reason": reason },
            });
            return Ok(((StatusCode::OK, Json(body)).into_response(), "denied"));
        }
    }

    // Layer 2: permission chain. Users are gated by groups only, so
    // they get an immediate `allowed`. Agents walk the chain — first
    // gap reports `would_require_approval` without writing an approval
    // row or firing a webhook.
    if identity.kind == "user" || !meta.needs_gate || skip_layer2 {
        let body = serde_json::json!({
            "ok": true,
            "permission": { "status": "allowed" },
        });
        return Ok(((StatusCode::OK, Json(body)).into_response(), "validated"));
    }

    let bubble_secs =
        overslash_db::repos::org::get_approval_auto_bubble_secs(state.db(&ext), auth.org_id)
            .await?
            .unwrap_or(300);
    let force_user_resolver = bubble_secs == 0;

    let outcome = crate::services::permission_chain::walk(
        &scope,
        identity_id,
        &perm_keys,
        &deny_screen_keys,
        force_user_resolver,
    )
    .await?;

    let (body, label) = match outcome {
        crate::services::permission_chain::ChainWalkResult::Allowed => (
            serde_json::json!({
                "ok": true,
                "permission": { "status": "allowed" },
            }),
            "validated",
        ),
        crate::services::permission_chain::ChainWalkResult::Gap {
            uncovered_keys,
            gap_identity_id,
            initial_resolver_id,
            rule_placement_id: _,
        } => {
            let keys: Vec<String> = uncovered_keys.iter().map(|k| k.0.clone()).collect();
            (
                {
                    let mut permission = serde_json::json!({
                        "status": "would_require_approval",
                        "uncovered_keys": keys,
                        "gap_identity_id": gap_identity_id,
                        "initial_resolver_id": initial_resolver_id,
                    });
                    if held_sensitive {
                        permission["reason"] = serde_json::json!("sensitive");
                    }
                    serde_json::json!({ "ok": true, "permission": permission })
                },
                "would_require_approval",
            )
        }
        crate::services::permission_chain::ChainWalkResult::Denied(reason) => (
            serde_json::json!({
                "ok": true,
                "permission": { "status": "denied", "reason": reason },
            }),
            "denied",
        ),
    };
    Ok(((StatusCode::OK, Json(body)).into_response(), label))
}

/// Build the structured 400 returned when caller args don't match an
/// action's declared input contract. Surfaces the full `required` /
/// `allowed` schema so an agent runner can hand a clean shape to the LLM
/// instead of grepping a sentence.
pub(super) fn invalid_action_args_error(
    params: &HashMap<String, overslash_core::types::ActionParam>,
    errors: Vec<overslash_core::openapi::validate_input::ArgError>,
) -> AppError {
    let mut required: Vec<String> = params
        .iter()
        .filter(|(_, p)| p.required)
        .map(|(k, _)| k.clone())
        .collect();
    required.sort();
    let mut allowed: Vec<String> = params.keys().cloned().collect();
    allowed.sort();
    let detail = overslash_core::openapi::validate_input::format_errors(&errors);
    let errors = errors.into_iter().map(Into::into).collect();
    AppError::InvalidActionArgs {
        required,
        allowed,
        errors,
        detail,
    }
}
