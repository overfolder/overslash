//! Effective MCP config resolution — shared by the action exec path and the
//! instance-scoped resync route so the two can't drift.
//!
//! An MCP template (e.g. `telegram`) deliberately omits `url`/`secret_name`
//! and defers them to each service instance (one fast-mcp container per
//! end-user). "Effective" here means: instance value wins, template is the
//! fallback — the same precedence for the URL, the bearer secret, and (for
//! OAuth) which connection mints the token.

use uuid::Uuid;

use overslash_core::types::{
    AuthHeader, McpAuth, McpGateway, McpSecretHeader, McpSpec, SecretNamespace, ServiceDefinition,
};
use overslash_db::repos::connection::ConnectionRow;
use overslash_db::repos::service_instance::ServiceInstanceRow;
use overslash_db::scopes::{OrgScope, UserScope};

use crate::{AppState, error::AppError, services::platform_connections};

use super::auth::resolve_mcp_oauth_bearer;
use super::errors::mcp_missing_config_error;

/// Overlay a service instance's MCP `discovered_tools` onto a compiled
/// [`ServiceDefinition`], in place. No-op when the instance has never been
/// resynced. Applied at every read path that has an instance in scope (actions
/// listing, the call/validate resolver, visibility-scoped search) so the tools
/// discovered on an instance become callable and searchable.
pub(crate) fn overlay_instance_discovered_tools(
    instance: Option<&ServiceInstanceRow>,
    def: &mut ServiceDefinition,
) {
    if let Some(tools) = instance.and_then(|i| i.discovered_tools.as_ref()) {
        overslash_core::openapi::overlay_discovered_tools(def, &tools.0);
    }
}

/// Fully-resolved MCP target: where to connect and how to authenticate.
pub(crate) struct ResolvedMcp {
    /// Effective server URL (instance wins, template fallback).
    pub url: String,
    /// Resolved auth descriptor. For `Bearer`, `secret_name` is the effective
    /// vault key (instance wins); for `OAuth`, the live token rides in
    /// `oauth_header` instead and this just names the provider/scopes.
    pub auth: McpAuth,
    /// Out-of-band bearer for OAuth MCP servers (never persisted). `None` for
    /// `Bearer`/`None` auth, where the header is derived from the vault at
    /// send time.
    pub oauth_header: Option<AuthHeader>,
    /// The connection the OAuth bearer was minted from. `None` on
    /// `Bearer`/`None` auth, which authenticate from the vault and have no
    /// connection row. Not a credential — it names *which* principal, which is
    /// what the `connection:` metadata tag and the resolver cache key need.
    pub connection_id: Option<Uuid>,
    /// The account this call authenticates *as* — the connection's
    /// `account_email`. Mirrors [`ResolvedAuth::principal`] on the HTTP path,
    /// and is what the `connection:` metadata tag records.
    pub principal: Option<String>,
}

/// Resolve the connection an instance's OAuth actions actually execute against.
///
/// Precedence mirrors the exec-path scope gate (`check_required_scopes`):
/// 1. `instance.connection_id` — an explicit binding wins (org-scoped lookup).
/// 2. `instance.use_default_connection` — fall back to the owner's default
///    connection for the provider.
/// 3. otherwise `None` — the instance opted out of the default fallback and
///    has no explicit binding, so the caller surfaces `needs_authentication`.
///
/// With no instance (`None`), always the owner's default connection — the
/// behavior the replay path relies on.
pub(crate) async fn resolve_instance_connection(
    scope: &OrgScope,
    owner_identity_id: Uuid,
    instance: Option<&ServiceInstanceRow>,
    provider: &str,
) -> Result<Option<ConnectionRow>, AppError> {
    let user_scope = UserScope::new(scope.org_id(), owner_identity_id, scope.db().clone());
    let connection = if let Some(inst) = instance {
        if inst.connection_id.is_some() {
            // Only the instance owner's own connection, for this provider —
            // the same read rule as the HTTP resolver. Anything else is
            // treated as no connection: never resolved into another user's
            // token (which this path would send to `instance.url`).
            crate::services::platform_services::pinned_connection(scope, inst, |p| p == provider)
                .await?
        } else if inst.use_default_connection {
            user_scope.find_my_connection_by_provider(provider).await?
        } else {
            None
        }
    } else {
        user_scope.find_my_connection_by_provider(provider).await?
    };
    Ok(connection)
}

/// Where an MCP call lands: `instance.url ?? layer_url ?? mcp.url`, as
/// [`resolve_effective_mcp`] derives it — expressed over a definition so
/// the org-vault gate can apply the same derivation to the org tier.
pub(crate) fn mcp_base(
    instance: Option<&ServiceInstanceRow>,
    def: &ServiceDefinition,
) -> Option<String> {
    instance
        .and_then(|i| i.url.clone())
        .or_else(|| def.instance_defaults.as_ref().and_then(|d| d.url.clone()))
        .or_else(|| def.mcp.as_ref().and_then(|m| m.url.clone()))
        .map(|u| u.trim_end_matches('/').to_string())
}

/// Resolve the effective URL + auth for an MCP call against `instance`.
///
/// - **URL:** `instance.url ?? layer_url ?? mcp.url` → else a structured
///   missing-config 400. `layer_url` is the org layer's
///   `instance_defaults.url`, so an org running its own deployment of an MCP
///   server sets it once instead of on every instance.
/// - **Bearer:** `instance.secret_name ?? template secret_name` → else 400.
///   Each per-tool secret header (`McpSecretHeader`) resolves to the vault
///   path the instance binds its slot to in `credentials`, under the read
///   rule; an unbound one is dropped (they are always optional), so the
///   resolved copy carries only headers that can be sent.
/// - **OAuth:** mint a live bearer from the instance's connection (see
///   [`resolve_instance_connection`]); when none exists yet, gate to a fresh
///   auth URL via `needs_authentication` — the same envelope a Try-an-action
///   call produces, so the dashboard's connect flow handles it uniformly.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn resolve_effective_mcp(
    state: &AppState,
    ext: &axum::http::Extensions,
    scope: &OrgScope,
    identity_id: Option<Uuid>,
    ceiling_user_id: Uuid,
    service_key: &str,
    instance: &ServiceInstanceRow,
    mcp: &McpSpec,
    layer_url: Option<&str>,
    return_url_hint: Option<&str>,
) -> Result<ResolvedMcp, AppError> {
    // URL: instance wins, then the org layer's default, then the template.
    let url = match instance
        .url
        .as_deref()
        .map(str::to_string)
        .or_else(|| layer_url.map(str::to_string))
        .or_else(|| mcp.url.clone())
    {
        Some(u) => u,
        None => {
            return Err(mcp_missing_config_error(
                scope,
                identity_id,
                Some(ceiling_user_id),
                service_key,
                instance,
                "url",
            )
            .await);
        }
    };
    // The bearer rides this URL; a plaintext one stored before https was
    // required fails here, before any approval is created (CASA 4.1.1).
    crate::services::outbound_tls::check_url(&url)?;

    // Auth: Bearer picks the effective secret_name (instance wins); OAuth
    // resolves a live bearer now, gating when no connection exists yet.
    let mut oauth_header: Option<AuthHeader> = None;
    let mut connection_id: Option<Uuid> = None;
    let mut principal: Option<String> = None;
    let auth = match &mcp.auth {
        McpAuth::None => McpAuth::None,
        McpAuth::Bearer {
            secret_name: tpl_sn,
            generate: tpl_generate,
            gateway: tpl_gw,
            headers: tpl_headers,
            ..
        } => {
            // The instance's binding is a secret path under the read rule; a
            // template default is a bare name, read in the instance's own
            // namespace (owner's vault, or the org vault for an org service).
            //
            // An org-vault binding rides only to the URL the org/global tier
            // of the template points at (`OrgVaultGate`) — never to one the
            // owner of a user-level instance chose. The gateway key below is
            // gated the same way, so the gate is built once for both.
            let binds_header = tpl_headers
                .iter()
                .any(|h| instance.credentials.0.contains_key(&h.secret));
            let gate = if instance.secret_name.is_some() || tpl_gw.is_some() || binds_header {
                Some(
                    crate::services::secret_paths::OrgVaultGate::for_instance(
                        state.db(ext),
                        &state.registry,
                        instance,
                        Some(url.trim_end_matches('/')),
                        mcp_base,
                    )
                    .await?,
                )
            } else {
                None
            };
            let path = match (instance.secret_name.as_deref(), tpl_sn.as_deref()) {
                (Some(bound), _) => crate::services::secret_paths::readable_slot_binding(
                    instance.owner_identity_id,
                    bound,
                    gate.as_ref()
                        .expect("gate is built whenever a binding exists"),
                    None,
                ),
                (None, Some(default)) => Some(
                    overslash_core::types::SecretNamespace::from_owner(instance.owner_identity_id)
                        .path(default),
                ),
                (None, None) => None,
            };
            let sn = match path {
                Some(p) => p.to_canonical(),
                None => {
                    return Err(mcp_missing_config_error(
                        scope,
                        identity_id,
                        Some(ceiling_user_id),
                        service_key,
                        instance,
                        "secret_name",
                    )
                    .await);
                }
            };
            let gateway = match (tpl_gw, gate.as_ref()) {
                (Some(g), Some(gate)) => {
                    resolve_mcp_gateway(state, scope, instance, g, &url, gate, *tpl_generate)
                        .await?
                }
                _ => None,
            };
            let headers: Vec<McpSecretHeader> = tpl_headers
                .iter()
                .filter_map(|h| {
                    let bound = instance.credentials.0.get(&h.secret)?;
                    let path = crate::services::secret_paths::readable_slot_binding(
                        instance.owner_identity_id,
                        bound,
                        gate.as_ref()?,
                        Some(&h.secret),
                    )?;
                    Some(McpSecretHeader {
                        path: Some(path.to_canonical()),
                        ..h.clone()
                    })
                })
                .collect();
            McpAuth::Bearer {
                secret_name: Some(sn),
                generate: false,
                release_tool: None,
                gateway,
                headers,
            }
        }
        McpAuth::OAuth { provider, scopes } => {
            match resolve_mcp_oauth_bearer(
                state,
                ext,
                scope,
                ceiling_user_id,
                Some(instance),
                provider,
                return_url_hint,
            )
            .await?
            {
                Some(bearer) => {
                    oauth_header = Some(bearer.header);
                    connection_id = Some(bearer.connection_id);
                    principal = bearer.principal;
                }
                None => {
                    // No connection yet — mint a gated auth URL and hand the
                    // caller a `needs_authentication` envelope, mirroring the
                    // HTTP OAuth path.
                    let urls = platform_connections::mint_initial_auth_url(
                        state,
                        scope.org_id(),
                        ceiling_user_id,
                        provider,
                        scopes,
                        None,
                        return_url_hint,
                    )
                    .await?;
                    return Err(AppError::NeedsAuthentication {
                        service: Some(service_key.to_string()),
                        service_instance_id: Some(instance.id),
                        connection_id: None,
                        auth_url: Some(urls.auth_url),
                        short: urls.short,
                        provider: Some(provider.clone()),
                        required_scopes: scopes.clone(),
                        account_email: None,
                        headless: false,
                        missing_credentials: Vec::new(),
                        hint_url: None,
                    });
                }
            }
            McpAuth::OAuth {
                provider: provider.clone(),
                scopes: scopes.clone(),
            }
        }
    };

    Ok(ResolvedMcp {
        url,
        auth,
        oauth_header,
        connection_id,
        principal,
    })
}

/// Where an MCP gateway key (`McpGateway`) comes from for one call, as the
/// resolved copy the executor reads at send time: `default_secret_name` then
/// holds a qualified secret path, `platform` names the shipped template the
/// platform credential was admitted for, and `platform_only` says the vault is
/// not consulted at all.
///
/// - **The platform's own gateway** (`platform_gate::admit`: the instance's
///   template folds down to the shipped template the key is bound to, and the
///   call lands on that template's own `mcp.url`): the platform key, and only
///   it. A vault copy of the same name cannot be right there — the gateway
///   has one key per deployment — and must not be sent to a host its owner
///   did not choose. For a template that mints its bearer (`generate`), the
///   instance must also be using the minted token: the gateway keys tenants
///   on that token alone, so a hand-picked one is a session selector its
///   owner chose, possibly someone else's.
/// - **Anywhere else** (a self-hosted gateway): the cascade an org-source
///   credential slot uses — the owner's own copy of the name, then the org
///   vault where [`OrgVaultGate`](crate::services::secret_paths::OrgVaultGate)
///   admits it. Never the platform key.
///
/// `None` when nothing can supply an *optional* key: the header is simply not
/// sent, which is what a self-hosted single-tenant server expects.
pub(crate) async fn resolve_mcp_gateway(
    state: &AppState,
    scope: &OrgScope,
    instance: &ServiceInstanceRow,
    gw: &McpGateway,
    url: &str,
    gate: &crate::services::secret_paths::OrgVaultGate,
    generate: bool,
) -> Result<Option<McpGateway>, AppError> {
    use crate::services::secret_paths::{MCP_GATEWAY_SLOT, org_default_candidates};

    let resolved = |path: overslash_core::types::SecretPath,
                    platform_only: bool,
                    platform: Option<String>| McpGateway {
        header: gw.header.clone(),
        default_secret_name: path.to_canonical(),
        optional: gw.optional,
        platform_only,
        platform,
    };

    let admitted = crate::services::platform_gate::admit(
        state,
        scope.db(),
        instance,
        &gw.default_secret_name,
        Some(url),
        mcp_base,
    )
    .await?;
    if let Some(template) = admitted {
        if generate && !crate::services::platform_services::uses_minted_session_token(instance) {
            return Err(AppError::BadRequest(format!(
                "this `{}` instance points at the platform-hosted gateway with a token it \
                 chose; recreate it without a URL or secret so Overslash mints its session \
                 token",
                instance.template_key
            )));
        }
        return Ok(Some(resolved(
            SecretNamespace::Org.path(&*gw.default_secret_name),
            true,
            Some(template),
        )));
    }

    let candidates = org_default_candidates(
        instance.owner_identity_id,
        MCP_GATEWAY_SLOT,
        &gw.default_secret_name,
        gate,
    );
    for path in &candidates {
        if scope.get_current_secret_value(path).await?.is_some() {
            return Ok(Some(resolved(path.clone(), false, None)));
        }
    }
    if gw.optional {
        return Ok(None);
    }
    // Required and absent everywhere: bind where the operator should put it,
    // so the send-time error names a vault they can actually write to.
    let fallback = candidates.last().cloned().unwrap_or_else(|| {
        SecretNamespace::from_owner(instance.owner_identity_id).path(&*gw.default_secret_name)
    });
    Ok(Some(resolved(fallback, false, None)))
}

/// Close the upstream session behind an instance's minted bearer, through the
/// tool its template names for that (`x-overslash-mcp.auth.release_tool`).
/// Called when the instance is deleted, *before* the token itself is released
/// (`platform_services::release_session_token`), because the call needs it.
///
/// Only a token Overslash minted and nothing else still uses: a token its
/// owner chose, or one re-bound to another instance, keeps its session.
/// Best-effort and bounded — a gateway that is down, slow or refuses must not
/// keep the delete from completing; its own idle sweep is the backstop. The
/// bearer is what names the session, so the only argument is
/// `{"confirm": true}`: both gateways' `session_close` refuse to run without
/// it, as a guard against an agent closing a session by accident.
///
/// Returns whether the tool was called and reported success.
pub(crate) async fn close_minted_session(
    state: &AppState,
    scope: &OrgScope,
    instance: &ServiceInstanceRow,
) -> bool {
    match try_close_minted_session(state, scope, instance).await {
        Ok(closed) => closed,
        Err(e) => {
            tracing::warn!(
                service_instance_id = %instance.id,
                error = %e,
                "service delete: closing the upstream session failed"
            );
            false
        }
    }
}

async fn try_close_minted_session(
    state: &AppState,
    scope: &OrgScope,
    instance: &ServiceInstanceRow,
) -> Result<bool, AppError> {
    let Some(token) = crate::services::platform_services::minted_session_binding(instance) else {
        return Ok(false);
    };
    if !scope.list_services_using_secret(&token).await?.is_empty() {
        return Ok(false);
    }
    let def = crate::services::platform_services::instance_template(
        scope.db(),
        &state.registry,
        instance,
    )
    .await?;
    let Some(McpSpec {
        auth:
            McpAuth::Bearer {
                generate: true,
                release_tool: Some(tool),
                gateway,
                ..
            },
        ..
    }) = def.mcp.as_ref()
    else {
        return Ok(false);
    };
    let Some(url) = mcp_base(Some(instance), &def) else {
        return Ok(false);
    };
    crate::services::outbound_tls::check_url(&url)?;
    let gateway = match gateway {
        Some(g) => {
            let gate = crate::services::secret_paths::OrgVaultGate::for_instance(
                scope.db(),
                &state.registry,
                instance,
                Some(&url),
                mcp_base,
            )
            .await?;
            resolve_mcp_gateway(state, scope, instance, g, &url, &gate, true).await?
        }
        None => None,
    };
    // The release tool closes a session; it needs no per-tool credential.
    let auth = McpAuth::Bearer {
        secret_name: Some(token.to_canonical()),
        generate: false,
        release_tool: None,
        gateway,
        headers: Vec::new(),
    };
    let args = serde_json::json!({ "confirm": true });
    let call = crate::services::mcp_caller::invoke(state, scope, &url, &auth, tool, &args, None);
    match tokio::time::timeout(std::time::Duration::from_secs(10), call).await {
        Ok(Ok(result)) => {
            let is_error = serde_json::from_str::<serde_json::Value>(&result.body)
                .ok()
                .and_then(|v| v.get("is_error").and_then(serde_json::Value::as_bool))
                .unwrap_or(false);
            if is_error {
                tracing::warn!(
                    service_instance_id = %instance.id,
                    tool,
                    "service delete: the release tool reported an error"
                );
            }
            Ok(!is_error)
        }
        Ok(Err(e)) => Err(e.app),
        Err(_) => Err(AppError::Internal(format!(
            "release tool `{tool}` did not answer within 10s"
        ))),
    }
}
