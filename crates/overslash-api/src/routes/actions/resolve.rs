//! Request resolution: full `ActionRequest` resolution.
//!
//! The cheap metadata pre-resolve lives in `resolve_metadata` (re-exported
//! below so `use super::resolve::*` keeps reaching it); the body/query
//! encoding helpers live in `resolve_encode`.

use std::collections::HashMap;

use uuid::Uuid;

use overslash_db::scopes::OrgScope;

use crate::{AppState, error::AppError, extractors::AuthContext, services::platform_connections};
use overslash_core::types::{ActionRequest, ParamLocation, ResolvedActionRequest, Runtime};

use super::dto::json_string_params;
use super::errors::update_service_call;
use super::*;
use super::{
    auth_envelopes::*, auth_resolve::*, auth_scopes::*, resolve_encode::*, service_resolve::*,
};

pub(super) use super::resolve_metadata::resolve_action_metadata;

/// Post-resolution gate for secret-backed templates.
///
/// When nothing at all was injected — no OAuth header, no secret — and the
/// template needs a credential the instance never got, bail with a
/// `needs_authentication` naming the fields instead of dialling upstream with
/// an empty credential set and handing the caller the provider's opaque 401.
///
/// Runs in *both* call shapes. Its OAuth twin
/// (`needs_authentication_for_service`) runs only in the action shape, because
/// it needs a `ServiceAction` to read `required_scopes` from — a separate,
/// pre-existing gap in the verb shape, not something this gate introduces.
async fn gate_missing_credentials(
    state: &AppState,
    ext: &axum::http::Extensions,
    org_id: Uuid,
    svc: &overslash_core::types::ServiceDefinition,
    instance: Option<&overslash_db::repos::service_instance::ServiceInstanceRow>,
    service_key: &str,
    resolved_auth: &super::auth::ResolvedAuth,
) -> Option<AppError> {
    if resolved_auth.oauth_injected || !resolved_auth.secrets.is_empty() {
        return None;
    }
    needs_credentials_for_service(
        state,
        ext,
        org_id,
        svc,
        instance,
        service_key,
        resolved_auth.missing.as_ref(),
    )
    .await
}

/// Resolve a CallRequest into a concrete ActionRequest + metadata.
/// Handles both SPEC §8 shapes (Service + action, Service + HTTP verb).
/// Mode A raw HTTP rides on the verb shape against the synthetic `http`
/// pseudo-service.
///
/// `pre_resolved_mode_c` lets the caller hand in the template+instance
/// already looked up by `resolve_action_metadata`, so service shapes
/// don't pay for a duplicate DB lookup. `None` is fine for the validate
/// path or for callers that don't share that work.
#[allow(clippy::too_many_arguments)]
pub(super) async fn resolve_request(
    state: &AppState,
    ext: &axum::http::Extensions,
    auth: &AuthContext,
    scope: &OrgScope,
    // Connections + auth recovery resolve at `ceiling_user_id` (the owner, D22);
    // permission/service resolution below uses `auth.identity_id` (the caller).
    // There is no remaining need for a separately-threaded caller identity.
    ceiling_user_id: Uuid,
    req: &CallRequest,
    pre_resolved_mode_c: Option<ResolvedModeC>,
) -> Result<(ResolvedActionRequest, ResolvedMeta), AppError> {
    // Parse the optional `return_url` hint once, at the request boundary.
    // Doing it here (rather than relying on the kernel's re-validation deep
    // in the mint path) means a malformed hint fails fast with 400 instead
    // of surfacing as a 500 from `needs_authentication_for_service` (which
    // maps mint errors to `Internal`) or being silently dropped by
    // `check_required_scopes`. The validated value threads into every
    // reactive mint site so the OAuth callback can 303 the user back to the
    // partner. Host allow-listing still happens at callback time.
    let return_url_hint = platform_connections::parse_return_url(req.return_url.as_deref())?;
    let return_url_hint = return_url_hint.as_deref();
    // Inline secrets (Mode A, explicit `secrets`) reach the caller's own vault only.
    let explicit_secrets = crate::services::secret_paths::canonicalize_explicit_refs(
        scope,
        ceiling_user_id,
        &req.secrets,
    )
    .await?;

    // Service + HTTP verb (SPEC §8): caller-supplied method + path/url
    // against a service instance. Auth is auto-injected from the binding;
    // `svc.hosts` bounds where the bearer can land.
    if let (Some(service_key), None) = (&req.service, &req.action) {
        let raw_method = req.method.clone().ok_or_else(|| {
            AppError::BadRequest(
                "'method' required for service + HTTP verb (set 'action' for the action shape)"
                    .into(),
            )
        })?;
        let (instance, svc) = if let Some(pre) = pre_resolved_mode_c {
            (pre.instance, pre.svc)
        } else {
            resolve_service_for_call(
                state,
                ext,
                auth,
                scope,
                ceiling_user_id,
                req.service_id,
                service_key,
            )
            .await?
        };
        // Defense in depth: `resolve_action_metadata` already rejects
        // non-HTTP runtimes for the verb shape, so reaching here is a
        // bug. Re-check rather than crashing in the executor.
        if svc.runtime != Runtime::Http {
            return Err(AppError::BadRequest(format!(
                "service '{service_key}' has runtime={:?}; service + HTTP verb is HTTP-only.",
                svc.runtime
            )));
        }

        let (path, url) = resolve_verb_host_and_path(&svc, service_key, &req.url, &req.path)?;
        // Before the permission gate, so a plaintext target is a 400 now
        // rather than an approval that can never execute (CASA 4.1.1).
        crate::services::outbound_tls::check_url(&url)?;

        let resolved_auth = resolve_instance_auth(
            state,
            ext,
            scope,
            ceiling_user_id,
            &instance,
            &svc,
            &explicit_secrets,
            return_url_hint,
            None,
        )
        .await?;

        if let Some(err) = gate_missing_credentials(
            state,
            ext,
            scope.org_id(),
            &svc,
            Some(&instance),
            service_key,
            &resolved_auth,
        )
        .await
        {
            return Err(err);
        }

        let description = format!("{} {} ({})", raw_method, path, svc.display_name);

        // Read before `resolved_auth` is consumed field-by-field below.
        let oauth_injected = resolved_auth.oauth_injected;
        // Before `raw_method` / `url` move into the request below.
        let sensitive = verb_sensitive(&state.registry, &svc, service_key, &raw_method, &url);

        return Ok((
            ResolvedActionRequest {
                request: ActionRequest {
                    method: raw_method.clone(),
                    url,
                    headers: req.headers.clone(),
                    body: req.body.clone(),
                    secrets: resolved_auth.secrets,
                    staged_uploads: Vec::new(),
                },
                auth_header: resolved_auth.auth_header,
            },
            ResolvedMeta {
                oauth_injected,
                description: Some(description),
                service_scope: Some(ServiceScope {
                    service_key: service_key.clone(),
                    action_key: String::new(),
                    permission: None,
                    scope_param: Default::default(),
                    http_verb: Some(HttpVerb {
                        method: raw_method,
                        path,
                    }),
                }),
                risk: None,
                // Matched back onto the template: see `resolve_action_metadata`.
                sensitive,
                disclose: Vec::new(),
                redact: Vec::new(),
                json_string_params: Default::default(),
                // The verb shape names no action, so there is no action rung —
                // but the service still knows whether its upstream is slow.
                action_timeout_ms: None,
                action_wait_mode: None,
                action_pagination: None,
                action_success: None,
                action_handoff_after_ms: None,
                service_timeout_ms: svc.default_timeout_ms,
                download: None,
                upload: None,
                params: HashMap::new(),
                resolved: HashMap::new(),
                canonical: HashMap::new(),
                mcp_target: None,
                platform_target: None,
                instance_id: Some(instance.id),
                binding: BindingFacts::new(Some(&instance), &svc, resolved_auth.principal),
                subactions: Vec::new(),
            },
        ));
    }

    // Service + defined action
    if let (Some(service_key), Some(action_key)) = (&req.service, &req.action) {
        // Reuse the template/instance lookup performed by
        // `resolve_action_metadata` if the caller threaded it through.
        // Otherwise fall back to the same DB walk it would have run.
        let (instance, mut svc) = if let Some(pre) = pre_resolved_mode_c {
            (pre.instance, pre.svc)
        } else {
            resolve_service_for_call(
                state,
                ext,
                auth,
                scope,
                ceiling_user_id,
                req.service_id,
                service_key,
            )
            .await?
        };
        overlay_instance_discovered_tools(Some(&instance), &mut svc);

        let action = svc.actions.get(action_key).ok_or_else(|| {
            AppError::NotFound(format!(
                "action '{action_key}' not found in service '{service_key}'"
            ))
        })?;

        // Note: argument validation against `action.params` happens
        // upstream in `call_action_impl` via `resolve_action_metadata`,
        // before any permission/approval work. Keeping it out of here
        // means the validation gate is structurally guaranteed to run
        // before the approval-creation branch — a future refactor of
        // this function can't accidentally reorder past it.

        // ── MCP runtime fork ─────────────────────────────────────────
        // Disabled tools are invisible to agents even when they exist in
        // the compiled action map. Every MCP call force-gates (auth_injected)
        // so empty-auth MCP templates cannot bypass Layer 2 approvals.
        if svc.runtime == Runtime::Mcp {
            if action.disabled {
                return Err(AppError::NotFound(format!(
                    "action '{action_key}' is disabled on service '{service_key}'"
                )));
            }
            let mcp_spec = svc.mcp.clone().ok_or_else(|| {
                AppError::Internal(format!(
                    "service '{service_key}' has runtime=mcp but no mcp block"
                ))
            })?;

            // Effective URL + auth: instance wins, template is fallback.
            // Shared with the instance-scoped resync route (mcp_resolve).
            let ResolvedMcp {
                url: resolved_url,
                auth: resolved_auth,
                oauth_header: mcp_oauth_header,
                connection_id: mcp_connection_id,
                principal: mcp_principal,
            } = resolve_effective_mcp(
                state,
                ext,
                scope,
                auth.identity_id,
                ceiling_user_id,
                service_key,
                &instance,
                &mcp_spec,
                svc.instance_defaults
                    .as_ref()
                    .and_then(|d| d.url.as_deref()),
                return_url_hint,
            )
            .await?;

            let tool = action
                .mcp_tool
                .clone()
                .unwrap_or_else(|| action_key.clone());
            let arguments = serde_json::to_value(&req.params).unwrap_or(serde_json::Value::Null);

            // Display-param resolution: dispatch each declared resolver as a
            // read-only `tools/call` against this same instance, so an
            // approval names the target instead of quoting an opaque handle.
            // Best-effort — a slow or unreachable server degrades the
            // approval's readability, it does not block the gate.
            // Ask the cache before `resolve_display_params_mcp` gets anywhere
            // near `build_client` — a full hit skips the vault reads and the
            // blocking host resolution entirely. The fingerprint is the
            // connection when OAuth named one, else the vault secret the
            // Bearer arm resolved: two instances pointed at two different
            // containers must never share an entry, and neither must two
            // owners on the same instance.
            let mcp_fingerprint = crate::services::resolve_cache::mcp_credential_fingerprint(
                mcp_connection_id,
                &resolved_auth,
            );
            let resolver_cache_scope = crate::services::resolve_cache::CacheScope {
                org_id: scope.org_id(),
                ceiling_user_id,
                instance_id: Some(instance.id),
                credential_fingerprint: mcp_fingerprint,
                service_key: service_key.to_string(),
                runtime: "mcp",
                namespace: state.config.resolve_cache_namespace.clone(),
            };
            let resolver_plan = crate::services::resolve_cache::plan(
                state.resolve_cache(ext),
                &state.config,
                &resolver_cache_scope,
                crate::services::resolve_cache::mcp_targets(&resolved_url, action, &req.params),
            )
            .await;

            let resolved = crate::services::param_resolver::resolve_display_params_mcp(
                state,
                scope,
                &resolved_url,
                &resolved_auth,
                mcp_oauth_header.as_ref(),
                action,
                &req.params,
                state.resolve_cache(ext),
                &resolver_plan,
            )
            .await;

            // Ledger-backed resolvers, folded in after the runtime fork so one
            // lookup path serves both. Later insert wins, but the two sets are
            // disjoint by construction: `has_one_target` makes a param declare
            // exactly one of `get`, `tool` or `source`.
            let mut resolved = resolved;
            resolved.display.extend(
                crate::services::param_resolver::resolve_ledger_params(
                    state.db(ext),
                    scope.org_id(),
                    Some(instance.id),
                    action,
                    &req.params,
                )
                .await
                .display,
            );

            // Interpolate `{param}` placeholders in the action description
            // using the caller's supplied params, preferring a resolved
            // display name. Mirrors the HTTP path so approvals and audit rows
            // name the actual target — e.g. "Search issues in team ENG"
            // instead of "Search issues in team {team}".
            let interpolated = overslash_core::description::interpolate_description_with_resolved(
                action.label_template(),
                &req.params,
                &resolved.display,
            );
            let description = format!("{interpolated} ({})", svc.display_name);
            return Ok((
                ResolvedActionRequest {
                    request: ActionRequest {
                        method: String::new(),
                        url: resolved_url.clone(),
                        headers: HashMap::new(),
                        body: None,
                        secrets: Vec::new(),
                        staged_uploads: Vec::new(),
                    },
                    auth_header: None,
                },
                ResolvedMeta {
                    // MCP carries its own auth on `McpTarget`; this flag is the
                    // HTTP executor's.
                    oauth_injected: false,
                    description: Some(description),
                    service_scope: Some(ServiceScope {
                        service_key: service_key.clone(),
                        action_key: action_key.clone(),
                        permission: action.permission.clone(),
                        scope_param: action.scope_param.clone(),
                        http_verb: None,
                    }),
                    risk: Some(action.risk),
                    sensitive: action.sensitive,
                    disclose: action.disclose.clone(),
                    redact: action.redact.clone(),
                    json_string_params: json_string_params(action),
                    action_timeout_ms: action.timeout_ms,
                    service_timeout_ms: svc.default_timeout_ms,
                    action_wait_mode: action.wait_mode,
                    action_pagination: action.pagination.clone(),
                    action_success: None,
                    action_handoff_after_ms: action.handoff_after_ms,
                    download: action.download.clone(),
                    upload: action.upload.clone(),
                    params: req.params.clone(),
                    resolved: resolved.display,
                    canonical: resolved.canonical,
                    mcp_target: Some(McpTarget {
                        url: resolved_url,
                        auth: resolved_auth,
                        auth_header: mcp_oauth_header,
                        tool,
                        arguments,
                    }),
                    platform_target: None,
                    // Threaded on the MCP fork too, now that something reads it
                    // here: the media ledger scopes references to the instance
                    // that stores them, because a content address is only
                    // meaningful on one host. Replay still resolves its own
                    // credential from the payload, so this changes nothing
                    // there.
                    instance_id: Some(instance.id),
                    binding: BindingFacts::new(Some(&instance), &svc, mcp_principal),
                    subactions: Vec::new(),
                },
            ));
        }

        // ── Platform runtime fork ─────────────────────────────────────
        // Platform-runtime services route to the in-process handler registry.
        // They have no HTTP method/path, no secret injection. `auth_injected`
        // is set to true so the permission chain is always evaluated.
        if svc.runtime == Runtime::Platform {
            // Use the permission field as the action_key for PermissionKey derivation
            // so `list_templates`/`get_template`/`create_template` all resolve to
            // the `overslash:manage_templates_own:*` permission anchor.
            let perm_action_key = action
                .permission
                .as_deref()
                .unwrap_or(action_key)
                .to_string();
            let description = format!("{} ({})", action.description, svc.display_name);
            let params_map: serde_json::Map<String, serde_json::Value> =
                req.params.clone().into_iter().collect();
            return Ok((
                ResolvedActionRequest {
                    request: ActionRequest {
                        method: String::new(),
                        url: String::new(),
                        headers: HashMap::new(),
                        body: None,
                        secrets: Vec::new(),
                        staged_uploads: Vec::new(),
                    },
                    auth_header: None,
                },
                ResolvedMeta {
                    description: Some(description),
                    service_scope: Some(ServiceScope {
                        service_key: service_key.clone(),
                        action_key: perm_action_key,
                        permission: None,
                        scope_param: action.scope_param.clone(),
                        http_verb: None,
                    }),
                    risk: Some(action.risk),
                    sensitive: action.sensitive,
                    disclose: Vec::new(),
                    redact: Vec::new(),
                    json_string_params: Default::default(),
                    // Platform actions dispatch in-process; nothing is dialed,
                    // so there is no upstream to time out.
                    action_timeout_ms: None,
                    action_wait_mode: None,
                    action_pagination: None,
                    action_success: None,
                    action_handoff_after_ms: None,
                    service_timeout_ms: None,
                    // Platform actions dispatch in-process; nothing is dialed.
                    oauth_injected: false,
                    download: None,
                    upload: None,
                    params: HashMap::new(),
                    resolved: HashMap::new(),
                    canonical: HashMap::new(),
                    mcp_target: None,
                    platform_target: Some(PlatformTarget {
                        action_key: action_key.clone(),
                        params: params_map,
                    }),
                    instance_id: None,
                    binding: BindingFacts::new(Some(&instance), &svc, None),
                    subactions: Vec::new(),
                },
            ));
        }

        let mut path = action.path.clone();
        for (k, v) in &req.params {
            let placeholder = format!("{{{k}}}");
            if path.contains(&placeholder) {
                let val = v.as_str().unwrap_or(&v.to_string()).to_string();
                path = path.replace(&placeholder, &val);
            }
        }

        // Not `Internal`: an instance created before the template lost its host
        // (or restored from a backup that predates the endpoint check in
        // `kernel_create_service`) is a configuration gap the operator can
        // close, not a bug in the gateway — so say what to do rather than
        // returning an opaque 500.
        let base = effective_base(Some(&instance), &svc).ok_or_else(|| {
            AppError::BadRequest(format!(
                "service '{service_key}' has no endpoint: the template declares no host and \
                 this instance sets no `url`. Set one with {}, or org-wide on a layer's \
                 `instance_defaults.url`.",
                update_service_call(instance.id, "url")
            ))
        })?;
        let base_url = format!("{base}{path}");
        // An instance or org default stored before https was required is used
        // verbatim — refuse it here, with the fix, not only at dial time.
        crate::services::outbound_tls::check_url(&base)?;

        // Header-located params (e.g. a template-pinned `Notion-Version`) are
        // routed into the request headers below — they must not leak into the
        // query string or JSON body like path/query/body params do.
        let is_header_param = |k: &str| {
            action
                .params
                .get(k)
                .map(|p| p.location == ParamLocation::Header)
                .unwrap_or(false)
        };

        let mut non_path_params: HashMap<String, serde_json::Value> = req
            .params
            .iter()
            .filter(|(k, _)| !action.path.contains(&format!("{{{k}}}")))
            .filter(|(k, _)| !is_header_param(k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        // Staged uploads become descriptors here, before the approval that
        // quotes them exists; their bytes are inlined only at send time.
        let staged_uploads = crate::services::staged_upload::describe(
            state.db(ext),
            scope.org_id(),
            ceiling_user_id,
            &state.config.staged_uploads,
            action,
            &mut non_path_params,
        )
        .await?;

        let (url, body) = if action.method == "GET" || action.method == "HEAD" {
            // Append non-path params as query string
            let pairs = non_path_params
                .iter()
                .flat_map(|(k, v)| encode_query_param(k, v))
                .collect::<Vec<_>>();
            let url = if pairs.is_empty() {
                base_url
            } else {
                format!("{base_url}?{}", pairs.join("&"))
            };
            (url, None)
        } else {
            // Split non-path params: query-located ones (per the template's
            // `in: query`) go to the query string, the rest become the JSON body.
            let (query_params, body_params): (Vec<_>, Vec<_>) =
                non_path_params.iter().partition(|(k, _)| {
                    action
                        .params
                        .get(k.as_str())
                        .map(|p| p.location == ParamLocation::Query)
                        .unwrap_or(false)
                });
            let pairs = query_params
                .iter()
                .flat_map(|(k, v)| encode_query_param(k, v))
                .collect::<Vec<_>>();
            let url = if pairs.is_empty() {
                base_url
            } else {
                format!("{base_url}?{}", pairs.join("&"))
            };
            // Whether a body is sent follows the template's declared
            // `requestBody`, not whether the caller happened to supply fields.
            // An operation whose fields are all optional (`POST /email/search`)
            // still sends `{}` — a strict upstream extractor checks
            // `Content-Type` before it ever looks at the body, so omitting the
            // body omits the header and the call is rejected outright.
            //
            // The one exception is an action that relaxed argument validation
            // and declares no `requestBody` at all. Its undeclared arguments
            // passed the gate, and silently dropping them here is the worst of
            // the three possible outcomes — worse than the 400 they used to
            // get. Synthesize a JSON body for that case. It can only fire on
            // arguments that were rejected outright before
            // `additional_properties` existed, so no existing template changes
            // shape.
            //
            // `request_body.is_none()` and not "not JSON": a declared
            // *non-JSON* body is the other way an extra argument could be
            // accepted and then dropped here, and the answer to it is not to
            // send JSON to a form endpoint — it is that the combination never
            // reaches this code. `check_action` rejects it at authoring time
            // (`additional_properties_needs_a_json_body`), which is the only
            // place the author can still fix it.
            // A form travels as JSON until the dial too (`staged_upload::wire_body`
            // re-encodes it), so disclosure and replay read one shape.
            let declared_json = action
                .request_body
                .as_ref()
                .is_some_and(|rb| rb.is_json() || rb.is_multipart());
            // Only the *undeclared* arguments motivate a synthesized body, and
            // only they go into it. `ParamLocation` defaults to `Body`
            // (`extract::params` maps any unrecognized `in:` to it), so an
            // action with no `requestBody` can still carry a declared
            // body-located param — a `parameters[]` entry whose `in:` is
            // misspelled. Such a param is dropped today, and it keeps being
            // dropped: synthesizing it would mean a typo in `in:` silently
            // changes what goes on the wire the moment someone sets
            // `additional-properties`, which is a coupling nobody would
            // predict from either end. Restricting both the trigger and the
            // contents to undeclared keys is what makes the claim above
            // literally true — nothing moves except arguments that used to be
            // a 400.
            let undeclared: Vec<(&String, &serde_json::Value)> =
                if action.additional_properties && action.request_body.is_none() {
                    body_params
                        .iter()
                        .copied()
                        .filter(|(k, _)| !action.params.contains_key(k.as_str()))
                        .collect()
                } else {
                    Vec::new()
                };

            let build = |entries: Vec<(&String, &serde_json::Value)>| {
                let mut map = serde_json::Map::new();
                for (k, v) in entries {
                    // A string param whose `x-overslash-sql-field` names a
                    // path other than its own name is *moved* there
                    // (`query` → `{"native": {"query": …}}`), keeping the
                    // caller surface flat while matching the upstream's
                    // nested payload (D43). Object-mode sql params (the
                    // path points inside the caller-supplied object) place
                    // flat like everything else.
                    let nested_path = action.params.get(k.as_str()).and_then(|p| {
                        p.sql_field
                            .as_deref()
                            .filter(|path| p.param_type != "object" && *path != k.as_str())
                    });
                    match nested_path {
                        Some(path) => insert_at_body_path(&mut map, path, v.clone()),
                        None => {
                            map.insert(k.clone(), v.clone());
                        }
                    }
                }
                serde_json::to_string(&map).unwrap_or_default()
            };

            let body = if declared_json {
                Some(build(body_params))
            } else if !undeclared.is_empty() {
                Some(build(undeclared))
            } else {
                None
            };
            (url, body)
        };

        let mut headers = HashMap::new();
        // `Content-Type` describes the payload, so it is emitted with the body
        // and only with the body — never on a bodyless GET, and never without
        // one. Template-chosen headers travel their own channel (`in: header`
        // params and `securitySchemes`), so the two never contend.
        if body.is_some() {
            headers.insert(
                "Content-Type".to_string(),
                action
                    .request_body
                    .as_ref()
                    .map(|rb| rb.content_type.clone())
                    // A body synthesized for a relaxed action has no declared
                    // media type to quote, and JSON is the only shape the
                    // builder above produces.
                    .unwrap_or_else(|| "application/json".to_string()),
            );
        }
        // Template-declared header params (`in: header`) are sent verbatim as
        // request headers. `apply_defaults` has already filled any that carry a
        // `default` and were omitted by the caller (e.g. `Notion-Version`), so
        // this stamps the constant version header on every call.
        for (k, v) in &req.params {
            if is_header_param(k) {
                let val = v
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| v.to_string());
                headers.insert(k.clone(), val);
            }
        }

        // Scope gate: if the action declares `required_scopes`, and the
        // connection we'd use to auth doesn't carry all of them, return
        // `missing_scopes` with the upgrade URL *before* the outgoing call
        // happens. This is the fail-fast path promised by SPEC §9 — we don't
        // want the provider's 403 to surface as a generic upstream error.
        check_required_scopes(
            state,
            scope,
            ceiling_user_id,
            Some(&instance),
            &svc,
            action,
            return_url_hint,
        )
        .await?;

        // Auth resolution: the instance's bound connection/secret.
        // RefreshFailed / NoRefreshToken from the resolver bubble up as
        // `ReauthRequired` (with a freshly-minted gated URL) instead of being
        // swallowed and surfaced as opaque upstream errors downstream.
        let resolved_auth = resolve_instance_auth(
            state,
            ext,
            scope,
            ceiling_user_id,
            &instance,
            &svc,
            &explicit_secrets,
            return_url_hint,
            Some(action_key),
        )
        .await?;

        // After resolution, if the template declares OAuth and *nothing*
        // was injected — no header, no secret, no connection — the
        // upstream call is going to fail with whatever the provider
        // returns when faced with an empty Authorization header. Catch
        // it here and hand the agent a freshly-minted gated URL it can
        // forward to the user. Same envelope shape as the RefreshFailed
        // path so MCP clients only need one branch.
        //
        // ApiKey-only templates take the `gate_missing_credentials` fork
        // right below: there's no OAuth provider to mint a URL for, so they
        // get a dashboard hint naming the unset fields instead. MCP-bearer
        // templates take a different fork (the runtime check above) and
        // never reach this branch.
        if !resolved_auth.oauth_injected
            && resolved_auth.secrets.is_empty()
            && let Some(err) = needs_authentication_for_service(
                state,
                ext,
                scope.org_id(),
                ceiling_user_id,
                &svc,
                action,
                Some(&instance),
                service_key,
                return_url_hint,
            )
            .await?
        {
            return Err(err);
        }

        // Secret-backed templates: no OAuth provider to mint a URL for, so the
        // gate above declined. Name the unconfigured fields instead.
        if let Some(err) = gate_missing_credentials(
            state,
            ext,
            scope.org_id(),
            &svc,
            Some(&instance),
            service_key,
            &resolved_auth,
        )
        .await
        {
            return Err(err);
        }

        // Reuse the same base the action URL resolved to (instance override or
        // template host) so display-param GETs hit the same deployment.
        let resolver_base = base.clone();

        // Ask the cache first (D64). This runs *before* the credential build
        // below on purpose: a secret-backed resolver's headers cost a vault
        // decrypt, and there is no reason to pay it for an answer we already
        // hold.
        let resolver_cache_scope = crate::services::resolve_cache::CacheScope {
            org_id: scope.org_id(),
            ceiling_user_id,
            instance_id: Some(instance.id),
            credential_fingerprint: crate::services::resolve_cache::http_credential_fingerprint(
                resolved_auth.principal.as_deref(),
                &resolved_auth.secrets,
                resolved_auth.oauth_injected || resolved_auth.auth_header.is_some(),
            ),
            service_key: service_key.to_string(),
            runtime: "http",
            namespace: state.config.resolve_cache_namespace.clone(),
        };
        let resolver_plan = crate::services::resolve_cache::plan(
            state.resolve_cache(ext),
            &state.config,
            &resolver_cache_scope,
            crate::services::resolve_cache::http_targets(
                &state.config,
                &resolver_base,
                action,
                &req.params,
            ),
        )
        .await;
        // Display-param resolution makes authenticated GETs against the
        // provider. Build the credential into a throwaway header map for
        // those calls only; it never lands on the ActionRequest itself,
        // which is persisted for approval replay.
        //
        // Both credential shapes have to be covered. OAuth arrives here
        // already materialized as `auth_header`; a secret-backed template
        // (apiKey schemes — Metabase's `x-api-key`) arrives as `SecretRef`s
        // that only become a header at send time, so the same decrypt +
        // inject the executor runs has to happen here too. Without it a
        // secret-backed resolver GET goes out unauthenticated, the provider
        // 401s, and resolution "fails" silently back to the raw id — the
        // exact thing the resolver exists to avoid.
        //
        // Gated on the action actually declaring a resolver — and on the cache
        // not having answered all of them — so the common case pays for no
        // extra decrypt.
        let resolver_headers =
            if !resolver_plan.all_hit() && action.params.values().any(|p| p.resolve.is_some()) {
                let mut h = headers.clone();
                if let Some(ah) = &resolved_auth.auth_header {
                    h.insert(ah.name.clone(), ah.value.clone());
                }
                if !resolved_auth.secrets.is_empty() {
                    // A probe request carrying just the credential refs and the
                    // headers so far. `inject_secrets` also does query-param
                    // injection, but against this probe's empty URL — a
                    // `in: query` credential therefore still does not reach
                    // resolver GETs. No shipped template pairs one with a
                    // resolver; when one does, the resolver URL has to be built
                    // before injection rather than inside `resolve_display_params`.
                    let probe = ActionRequest {
                        method: "GET".to_string(),
                        url: String::new(),
                        headers: h.clone(),
                        body: None,
                        secrets: resolved_auth.secrets.clone(),
                        staged_uploads: Vec::new(),
                    };
                    match crate::services::action_caller::resolve_credential_values(
                        state,
                        scope,
                        Some(service_key),
                        &probe,
                        ceiling_user_id,
                    )
                    .await
                    .and_then(|values| {
                        overslash_core::secret_injection::inject_secrets(&probe, &values)
                            .map_err(|e| AppError::BadRequest(e.to_string()))
                    }) {
                        Ok((_url, injected)) => h = injected,
                        // Best-effort, like resolution itself: the send path is
                        // about to resolve the same credential and will report
                        // the failure properly. Don't fail the call from the
                        // display path.
                        Err(e) => {
                            tracing::warn!(
                                service = %service_key,
                                "display-resolver credential build failed ({e}); \
                                 resolver GETs will be unauthenticated"
                            );
                        }
                    }
                }
                h
            } else {
                headers.clone()
            };
        let resolved = crate::services::param_resolver::resolve_display_params(
            &state.config,
            &resolver_base,
            &resolver_headers,
            action,
            &req.params,
            state.resolve_cache(ext),
            &resolver_plan,
        )
        .await;

        // Ledger-backed resolvers, folded in after the runtime fork so one
        // lookup path serves both. Later insert wins, but the two sets are
        // disjoint by construction: `has_one_target` makes a param declare
        // exactly one of `get`, `tool` or `source`.
        let mut resolved = resolved;
        resolved.display.extend(
            crate::services::param_resolver::resolve_ledger_params(
                state.db(ext),
                scope.org_id(),
                Some(instance.id),
                action,
                &req.params,
            )
            .await
            .display,
        );

        // The approval title and audit row use the short `summary` (falling
        // back to `description` when an action authors only the long form) —
        // the agent-facing `description` is free to run to a paragraph, which
        // no approval prompt should render.
        let interpolated = overslash_core::description::interpolate_description_with_resolved(
            action.label_template(),
            &req.params,
            &resolved.display,
        );
        let description = format!("{interpolated} ({})", svc.display_name);

        let action_risk = action.risk;
        // Read before `resolved_auth` is consumed field-by-field below.
        let oauth_injected = resolved_auth.oauth_injected;

        return Ok((
            ResolvedActionRequest {
                request: ActionRequest {
                    method: action.method.clone(),
                    url,
                    headers,
                    body,
                    secrets: resolved_auth.secrets,
                    staged_uploads,
                },
                auth_header: resolved_auth.auth_header,
            },
            ResolvedMeta {
                oauth_injected,
                description: Some(description),
                service_scope: Some(ServiceScope {
                    service_key: service_key.clone(),
                    action_key: action_key.clone(),
                    permission: None,
                    scope_param: action.scope_param.clone(),
                    http_verb: None,
                }),
                risk: Some(action_risk),
                sensitive: action.sensitive,
                disclose: action.disclose.clone(),
                redact: action.redact.clone(),
                json_string_params: json_string_params(action),
                action_timeout_ms: action.timeout_ms,
                service_timeout_ms: svc.default_timeout_ms,
                action_wait_mode: action.wait_mode,
                action_pagination: action.pagination.clone(),
                action_success: action.success.clone(),
                action_handoff_after_ms: action.handoff_after_ms,
                download: None,
                upload: None,
                params: req.params.clone(),
                resolved: resolved.display,
                canonical: resolved.canonical,
                mcp_target: None,
                platform_target: None,
                instance_id: Some(instance.id),
                binding: BindingFacts::new(Some(&instance), &svc, resolved_auth.principal),
                subactions: Vec::new(),
            },
        ));
    }

    // Unreachable: `resolve_action_metadata` rejects no-`service` requests
    // up front, and the two arms above cover both well-formed shapes.
    Err(AppError::BadRequest(
        "request must include 'service' plus either 'action' or ('method' + 'url'/'path')".into(),
    ))
}
