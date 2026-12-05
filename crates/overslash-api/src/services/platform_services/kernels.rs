//! The service-instance kernels: list, get and update.
//!
//! Create is the fourth, and lives in `create.rs` — see that file's header
//! for why it is on its own.

use super::instance_names::{instance_name_conflict, is_instance_name_collision};
use super::reconcile::*;
use super::rows::*;
use super::status::*;
use super::templates::*;
use super::*;

// ── Kernels ───────────────────────────────────────────────────────────────

/// Owner-or-admin gate for an instance addressed **by id** through the
/// platform runtime.
///
/// The REST twins call `routes::services::require_owner_or_admin` before they
/// reach these kernels; the platform/MCP bridge calls the kernel directly
/// (`services::platform_registry`), so without this the guard simply was not
/// there on that path. An agent holding `overslash:manage_services_own:*`
/// could rebind any non-system instance in the org by id — including its
/// `url`, which turns another owner's injected credential into a request
/// aimed at a host the caller picked.
///
/// The test is the **ceiling user**, not `caller_may_manage_owned`'s ancestry:
/// instances are owned by users (`kernel_create_service` resolves the owner to
/// `on_behalf_of` or the caller's ceiling user), and an agent is deliberately
/// not an ancestor of its own owner-user. Ancestry would therefore refuse an
/// agent the very instance it just created, which is the flow this whole
/// surface exists to serve. Org-level rows (`owner_identity_id IS NULL`) match
/// nobody's ceiling and so always require admin — the same conclusion
/// `caller_may_manage_owned` reaches for them.
pub(crate) async fn require_owned_by_ceiling_or_admin(
    scope: &OrgScope,
    row: &overslash_db::repos::service_instance::ServiceInstanceRow,
    auth_identity: Uuid,
    access_level: AccessLevel,
) -> Result<(), AppError> {
    if access_level >= AccessLevel::Admin {
        return Ok(());
    }
    let ceiling_user_id = group_ceiling::resolve_ceiling_user_id(scope, auth_identity).await?;
    if row.owner_identity_id == Some(ceiling_user_id) {
        return Ok(());
    }
    // `NotFound`, not `Forbidden`: a caller with no reach on this row should
    // not be able to probe which ids exist in the org.
    Err(AppError::NotFound("service instance not found".into()))
}

/// Read gate for an instance addressed **by id**: the reach `GET /v1/services`
/// gives the caller, so every row the listing shows also opens by id.
///
/// Deliberately wider than [`require_owned_by_ceiling_or_admin`], which is the
/// *write* gate: besides the caller's and its ceiling user's own rows, it
/// admits rows granted to one of the ceiling user's groups (how every
/// org-level instance is shared — creating one requires a grant) and, for an
/// org admin (`OrgAcl` level `Admin`: the flag or an admin-level `overslash`
/// grant), everything, matching the admin "show all" listing.
/// Reusing the write gate here made every org-level instance 404 on the
/// dashboard detail page.
pub(crate) async fn require_readable_by_caller(
    scope: &OrgScope,
    row: &overslash_db::repos::service_instance::ServiceInstanceRow,
    auth_identity: Uuid,
) -> Result<(), AppError> {
    if row.owner_identity_id == Some(auth_identity) {
        return Ok(());
    }
    let ceiling_user_id = group_ceiling::resolve_ceiling_user_id(scope, auth_identity).await?;
    // "Org admin" is `OrgAcl`'s rule, not the `is_org_admin` flag alone — an
    // admin-level `overslash` grant counts too, or an Admins-group admin
    // reads a service's groups but 404s on the service itself.
    if row.owner_identity_id == Some(ceiling_user_id)
        || scope
            .get_visible_service_ids(ceiling_user_id)
            .await?
            .contains(&row.id)
        || crate::extractors::resolve_access_level(scope, auth_identity).await?
            >= overslash_core::permissions::AccessLevel::Admin
    {
        return Ok(());
    }
    Err(AppError::NotFound("service instance not found".into()))
}

/// List service instances visible to the caller.
///
/// When `admin_view_all` is true, the group ceiling is bypassed and every
/// service instance in the org is returned (org-level + every owner's
/// user-level rows). The caller is responsible for asserting `is_org_admin`
/// before passing `true` — the kernel does not re-check.
pub async fn kernel_list_services(
    ctx: PlatformCallContext,
    admin_view_all: bool,
) -> Result<Vec<ServiceInstanceSummary>, AppError> {
    let scope = OrgScope::new(ctx.org_id, ctx.db.clone());
    // Service-instance kernels require an identity binding (group ceiling +
    // owner-tier filtering both need a user-tier ancestor); org-level API
    // keys go through the HTTP route, not this kernel.
    let auth_identity = ctx.identity_id.ok_or_else(|| {
        AppError::BadRequest("listing services requires an identity-bound API key".into())
    })?;
    // Bindings read relative to the caller's own vault (`row_to_summary`).
    let viewer = group_ceiling::resolve_ceiling_user_id(&scope, auth_identity)
        .await
        .ok();
    let identity_id = Some(auth_identity);

    let rows = if admin_view_all {
        scope.list_all_service_instances_in_org().await?
    } else {
        let ceiling_user_id = group_ceiling::resolve_ceiling_user_id(&scope, auth_identity).await?;
        let visible_ids = scope.get_visible_service_ids(ceiling_user_id).await?;
        scope
            .list_available_service_instances_with_groups(
                identity_id,
                Some(ceiling_user_id),
                Some(&visible_ids),
            )
            .await?
    };

    // Bulk grants → ServiceGroupRef map.
    let service_ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let grants = scope.list_groups_for_services(&service_ids).await?;
    let mut groups_by_service: HashMap<Uuid, Vec<ServiceGroupRef>> = HashMap::new();
    for g in grants {
        groups_by_service
            .entry(g.service_instance_id)
            .or_default()
            .push(g.into());
    }

    // Bulk-load connections + templates so credentials_status is one pass.
    // Only pins the call path would use (`usable_pins`), keyed by instance.
    let pins_by_instance = usable_pins(
        &scope,
        rows.iter()
            .filter_map(|r| r.connection_id.map(|c| (r.id, r.owner_identity_id, c))),
    )
    .await?;

    let mut templates: HashMap<(Option<Uuid>, String), ServiceDefinition> = HashMap::new();
    for row in &rows {
        let key = (row.owner_identity_id, row.template_key.clone());
        if templates.contains_key(&key) {
            continue;
        }
        if let Ok(tpl) = instance_template(&ctx.db, &ctx.registry, row).await {
            templates.insert(key, tpl);
        }
    }

    // Mirror execution's auto-resolve for unbound OAuth instances: a row with
    // no explicit `connection_id` is served at call time by the owner
    // identity's connection for the template's provider. Resolve those here
    // (deduped by (owner, provider)) so the badge matches a real call instead
    // of falsely reading "needs setup".
    let mut conn_by_owner_provider: HashMap<(Uuid, String), Option<Vec<String>>> = HashMap::new();
    // Track looked-up pairs separately from found ones: an owner with no
    // connection for the provider must still be cached, or each of its unbound
    // instances would re-query (N+1 on the no-connection path).
    let mut looked_up: HashSet<(Uuid, String)> = HashSet::new();
    for row in &rows {
        if row.connection_id.is_some() {
            continue;
        }
        // Opted out of the default-connection fallback: execution won't resolve
        // a connection for this unbound instance, so the classifier must not
        // either — otherwise the badge would read "ok" while calls 401. Leave it
        // out of `conn_by_owner_provider` so it classifies NoConnection below.
        if !row.use_default_connection {
            continue;
        }
        let (Some(owner), Some(tpl)) = (
            row.owner_identity_id,
            templates.get(&(row.owner_identity_id, row.template_key.clone())),
        ) else {
            continue;
        };
        // Mode-scoped: a token-mode instance resolves no connection at call
        // time, so prefetching one for it would only feed the badge a grant the
        // execution path will never use.
        let Some(provider) = tpl.oauth_provider_for_mode(row.auth_mode.as_deref()) else {
            continue;
        };
        let key = (owner, provider.to_string());
        if !looked_up.insert(key.clone()) {
            continue;
        }
        if let Ok(Some(conn)) = UserScope::new(ctx.org_id, owner, ctx.db.clone())
            .find_my_connection_by_provider(provider)
            .await
        {
            conn_by_owner_provider.insert(key, conn.scopes);
        }
    }

    // The org-vault gate each row's calls are held to, and which of the
    // secrets those gated bindings name still exist: a binding the read rule
    // refuses, or one whose secret was deleted, classifies as unbound
    // ("needs setup") — the same as the per-service detail.
    let mut gates: HashMap<Uuid, crate::services::secret_paths::OrgVaultGate> = HashMap::new();
    let mut bound = Vec::new();
    for row in &rows {
        let Some(tpl) = templates.get(&(row.owner_identity_id, row.template_key.clone())) else {
            continue;
        };
        let Ok(gate) = instance_org_gate(&ctx.db, &ctx.registry, row, tpl).await else {
            continue;
        };
        bound.extend(bound_paths(row, &|v: &str, slot: Option<&str>| {
            crate::services::secret_paths::readable_slot_binding(
                row.owner_identity_id,
                v,
                &gate,
                slot,
            )
        }));
        gates.insert(row.id, gate);
    }
    let live_secrets = live_secret_paths(&scope, bound).await;

    let summaries = rows
        .into_iter()
        .map(|row| {
            let tpl_key = (row.owner_identity_id, row.template_key.clone());
            let template = templates.get(&tpl_key);
            let credentials_status = template.and_then(|tpl| {
                // Same gate as `resolve_effective_scopes`, which this hot path
                // is the bulk twin of: a pinned connection counts only while
                // the instance's mode still authenticates through one. A
                // switched instance keeps its `connection_id` on purpose, and
                // reading it in a token mode would drop the badge entirely.
                let mode_has_oauth = tpl
                    .oauth_provider_for_mode(row.auth_mode.as_deref())
                    .is_some();
                let scopes: ScopeKnowledge = if row.connection_id.is_some() && mode_has_oauth {
                    match pins_by_instance.get(&row.id) {
                        Some(c) => scope_knowledge(c.scopes.as_deref()),
                        None => ScopeKnowledge::NoConnection,
                    }
                } else if !row.use_default_connection {
                    // Opted out of the default fallback and nothing pinned:
                    // execution resolves no connection, so the badge is
                    // NoConnection regardless of what the owner has for the
                    // provider (a sibling instance may have populated the cache).
                    ScopeKnowledge::NoConnection
                } else if let (Some(owner), Some(provider)) = (
                    row.owner_identity_id,
                    tpl.oauth_provider_for_mode(row.auth_mode.as_deref()),
                ) {
                    match conn_by_owner_provider.get(&(owner, provider.to_string())) {
                        Some(opt) => scope_knowledge(opt.as_deref()),
                        None => ScopeKnowledge::NoConnection,
                    }
                } else {
                    ScopeKnowledge::NoConnection
                };
                let Some(gate) = gates.get(&row.id) else {
                    // No derivable gate: omit the badge, as the detail path does.
                    return None;
                };
                let resolve = |v: &str, slot: Option<&str>| {
                    crate::services::secret_paths::readable_slot_binding(
                        row.owner_identity_id,
                        v,
                        gate,
                        slot,
                    )
                };
                let (credentials, secret_name) =
                    live_bindings(&row, &resolve, |p| live_secrets.contains(p));
                derive_credentials_status(
                    tpl,
                    row.auth_mode.as_deref(),
                    scopes,
                    &credentials,
                    secret_name.as_deref(),
                )
            });
            // The bulk list already has the resolved template in hand from its
            // own one-pass fetch, so it fills the pair itself rather than
            // paying `template_view`'s per-row resolve N times over.
            let icon_url = template.and_then(|tpl| {
                crate::services::icon_url::resolve_icon_url(
                    tpl.icon.as_ref(),
                    &ctx.config.public_url,
                )
            });
            let groups = groups_by_service.remove(&row.id).unwrap_or_default();
            let test_action = template.and_then(crate::routes::actions::probe::describe);
            let mut summary = row_to_summary(row, groups, viewer);
            summary.credentials_status = credentials_status;
            summary.icon_url = icon_url;
            summary.test_action = test_action;
            summary
        })
        .collect();

    Ok(summaries)
}

/// The instance `name_or_id` names, as `GET /v1/services/{name}` reaches it:
/// by id under [`require_readable_by_caller`], by name through the
/// ceiling-scoped resolvers. Missing and unreachable both read as 404.
pub(crate) async fn resolve_readable_instance(
    scope: &OrgScope,
    auth_identity: Uuid,
    name_or_id: &str,
    include_inactive: bool,
) -> Result<ServiceInstanceRow, AppError> {
    let row = if let Ok(uuid) = name_or_id.parse::<Uuid>() {
        // The by-id branch skips the ceiling-scoped resolvers the name branch
        // uses below, so it has to re-impose the same reach itself.
        let row = scope.get_service_instance(uuid).await?;
        if let Some(ref row) = row {
            require_readable_by_caller(scope, row, auth_identity).await?;
        }
        row
    } else {
        let ceiling = Some(group_ceiling::resolve_ceiling_user_id(scope, auth_identity).await?);
        if include_inactive {
            scope
                .resolve_service_instance_by_name_any_status(
                    Some(auth_identity),
                    ceiling,
                    name_or_id,
                )
                .await?
        } else {
            scope
                .resolve_service_instance_by_name(Some(auth_identity), ceiling, name_or_id)
                .await?
        }
    };
    row.ok_or_else(|| AppError::NotFound(format!("service '{name_or_id}' not found")))
}

pub async fn kernel_get_service(
    ctx: PlatformCallContext,
    input: GetServiceInput,
) -> Result<ServiceInstanceDetail, AppError> {
    let scope = OrgScope::new(ctx.org_id, ctx.db.clone());
    let auth_identity = ctx.identity_id.ok_or_else(|| {
        AppError::BadRequest("getting a service requires an identity-bound API key".into())
    })?;

    let row = resolve_readable_instance(&scope, auth_identity, &input.name, input.include_inactive)
        .await?;

    let credentials_status = compute_credentials_status(&ctx.db, &ctx.registry, &scope, &row).await;
    let tv = template_view(&ctx.db, &ctx.registry, &row, &ctx.config.public_url).await;
    // Bindings read relative to the caller's own vault (`row_to_detail`).
    let viewer = group_ceiling::resolve_ceiling_user_id(&scope, auth_identity)
        .await
        .ok();
    let mut detail = row_to_detail(row, viewer);
    detail.credentials_status = credentials_status;
    detail.icon_url = tv.icon_url;
    detail.test_action = tv.test_action;
    Ok(detail)
}

pub async fn kernel_update_service(
    ctx: PlatformCallContext,
    id: Uuid,
    input: UpdateServiceInput,
) -> Result<ServiceInstanceDetail, AppError> {
    let scope = ctx.audit_scope();
    let auth_identity = ctx.identity_id.ok_or_else(|| {
        AppError::BadRequest("updating a service requires an identity-bound API key".into())
    })?;

    let existing = scope
        .get_service_instance(id)
        .await?
        .ok_or_else(|| AppError::NotFound("service instance not found".into()))?;
    if existing.is_system {
        return Err(AppError::BadRequest("cannot modify system service".into()));
    }
    require_owned_by_ceiling_or_admin(&scope, &existing, auth_identity, ctx.access_level).await?;

    // Reconcile credential changes against the template. Any of: a whole-map
    // `credentials` replace, the legacy `secret_name` alias (set or clear), or
    // both — merged and validated by `reconcile_credentials`, then stored as
    // one consistent (map, mirrored scalar) pair.
    let touches_credentials = input.credentials.is_some() || input.secret_name.is_some();
    // `config` is validated against the same template definition, so resolve
    // it once here rather than twice inside each branch.
    let pins_connection = matches!(input.connection_id, Some(Some(_)));
    let template_def = if touches_credentials
        || input.config.is_some()
        || input.auth_mode.is_some()
        || pins_connection
    {
        // The instance's own template — never the editor's: an admin with a
        // same-key user template would otherwise validate an org-level
        // service's bindings and config against the wrong definition.
        Some(instance_template(&ctx.db, &ctx.registry, &existing).await?)
    } else {
        None
    };

    let (new_credentials, new_secret_name) = if touches_credentials {
        let template_def = template_def
            .as_ref()
            .expect("resolved above whenever touches_credentials");

        if input
            .secret_name
            .as_ref()
            .is_some_and(|o| o.as_deref().is_some_and(|s| !s.is_empty()))
        {
            let has_instance_secret = template_def.auth.iter().any(|a| {
                matches!(
                    a,
                    ServiceAuth::Secret {
                        secret_source: SecretSource::Instance,
                        ..
                    }
                )
            });
            let is_mcp_bearer = matches!(
                template_def.mcp.as_ref().map(|m| &m.auth),
                Some(McpAuth::Bearer { .. })
            );
            if !has_instance_secret && !is_mcp_bearer {
                return Err(AppError::BadRequest(format!(
                    "template '{}' does not use secret or MCP bearer auth",
                    existing.template_key
                )));
            }
        }

        // Base map: an explicit `credentials` is a whole-map replace; a
        // scalar-only request patches the existing map so the two stay in
        // sync. On a scalar-only request the stored slot value is what the
        // alias is REPLACING, not a competing caller intent — drop it before
        // the fold or `reconcile_credentials` would flag every legacy rebind
        // as a conflict (the create path mirrors the scalar into the map, so
        // the slot is always populated). `secret_name: null` clears the slot.
        // When both fields ride one request, the slot stays so a disagreement
        // between them still 400s.
        let instance_slots = instance_slot_keys(template_def);
        let mut base = match input.credentials.as_ref() {
            Some(explicit) => explicit.clone(),
            None => existing.credentials.0.clone(),
        };
        if input.credentials.is_none()
            && input.secret_name.is_some()
            && let [sole] = instance_slots.as_slice()
        {
            base.remove(sole);
        }
        let legacy = input.secret_name.as_ref().and_then(|o| o.as_deref());
        let reconciled = reconcile_credentials(template_def, Some(&base), legacy)?;
        // Changed bindings may only name a vault this caller may bind;
        // untouched ones are kept whatever vault they point at.
        let writer = crate::services::secret_paths::BindingWriter {
            caller_user: group_ceiling::resolve_ceiling_user_id(&scope, auth_identity).await?,
            caller_is_admin: ctx.access_level >= AccessLevel::Admin,
            instance_owner: existing.owner_identity_id,
        };
        let (map, mut scalar) = canonicalize_bindings(
            &scope,
            &writer,
            template_def,
            reconciled,
            &existing.credentials.0,
            existing.secret_name.as_deref(),
        )
        .await?;
        // A credentials-only request on a template with no instance-source
        // slot (MCP bearer) mustn't clobber the scalar the map doesn't cover.
        if instance_slots.is_empty() && input.secret_name.is_none() {
            scalar = existing.secret_name.clone();
        }
        (Some(map), Some(scalar))
    } else {
        (None, None)
    };

    // A newly pinned connection must be the owner's own, for the template's
    // provider — the same check create runs. Unpinning (`null`) needs none.
    if let Some(Some(connection_id)) = input.connection_id {
        let template_def = template_def
            .as_ref()
            .expect("resolved above whenever a connection is pinned");
        super::connection_binding::validate_connection_binding(
            &scope,
            existing.owner_identity_id,
            template_def,
            connection_id,
        )
        .await?;
    }

    // https only, as on create (CASA 4.1.1).
    if let Some(Some(ref url)) = input.url
        && !url.is_empty()
    {
        crate::services::outbound_tls::check_endpoint("url", url)?;
    }

    // An explicit `config` is a whole-map replace (an empty map clears every
    // pinned value); absent leaves the stored map untouched.
    let new_config = match input.config.as_ref() {
        Some(explicit) => {
            let template_def = template_def
                .as_ref()
                .expect("resolved above whenever config is present");
            Some(validate_instance_config(template_def, Some(explicit))?)
        }
        None => None,
    };

    // Switching which credential kind this instance uses.
    //
    // Validated against the template so a typo cannot park an instance on a
    // mode nothing resolves — `auth_for_mode` returns nothing for an unknown
    // one, which would leave the service authenticating with no credential at
    // all and no error to explain it.
    let new_auth_mode = match input.auth_mode.as_deref() {
        Some(requested) => {
            let template_def = template_def
                .as_ref()
                .expect("resolved above whenever auth_mode is present");
            let resolved = template_def
                .resolve_auth_mode(Some(requested))
                .map_err(|e| AppError::BadRequest(e.to_string()))?;
            Some(resolved.key)
        }
        None => None,
    };
    // A switch is only a switch when the mode actually changes: re-sending the
    // current one must not drop a live service back into setup.
    //
    // A stored `NULL` *means* "the template's default", so it has to be read
    // as that before the comparison. Every instance created before this column
    // existed carries `NULL`, and naming its mode explicitly — which is what a
    // caller does when it echoes back what `get_service` reported — would
    // otherwise register as a change and knock a working service into
    // `pending_setup` with a fresh handshake nobody asked for.
    let mode_changed = match new_auth_mode.as_deref() {
        Some(requested) => {
            let template_def = template_def
                .as_ref()
                .expect("resolved above whenever auth_mode is present");
            let current = existing
                .auth_mode
                .clone()
                .unwrap_or_else(|| template_def.default_auth_mode());
            requested != current
        }
        None => false,
    };

    let update = UpdateServiceInstance {
        auth_mode: new_auth_mode.as_deref(),
        name: input.name.as_deref(),
        connection_id: input.connection_id,
        secret_name: new_secret_name.as_ref().map(|o| o.as_deref()),
        credentials: new_credentials.as_ref(),
        config: new_config.as_ref(),
        url: input.url.as_ref().map(|o| o.as_deref()),
        use_default_connection: input.use_default_connection,
    };

    let row = match scope.update_service_instance(id, &update).await {
        Ok(row) => row,
        // Renaming onto a taken name is the same collision the create path
        // reports as a 409; without this it fell through to `AppError::Database`
        // and reached the caller as a 500 "database error".
        Err(e) if is_instance_name_collision(&e) => {
            let attempted = input.name.as_deref().unwrap_or(&existing.name);
            return Err(
                instance_name_conflict(&scope, existing.owner_identity_id, attempted).await,
            );
        }
        Err(e) => return Err(AppError::Database(e)),
    }
    .ok_or_else(|| AppError::NotFound("service instance not found".into()))?;
    // The dashboard assigns this response straight onto the row it renders, so
    // an undecorated one hides the instance's own icon and Test button until a
    // reload — the moment a user most wants to press it.
    let tv = template_view(&ctx.db, &ctx.registry, &row, &ctx.config.public_url).await;
    let row_id = row.id;
    let row_owner = row.owner_identity_id;
    let row_credentials = row.credentials.0.clone();
    let row_secret_name = row.secret_name.clone();
    let row_connection_id = row.connection_id;
    // Bindings read relative to the caller's own vault (`row_to_detail`).
    let viewer = group_ceiling::resolve_ceiling_user_id(&scope, auth_identity)
        .await
        .ok();
    let mut detail = row_to_detail(row, viewer);
    detail.icon_url = tv.icon_url;
    detail.test_action = tv.test_action;

    // A mode switch is a new credential handshake, so it re-runs the one the
    // create path runs — same gate, same mint, same verb to finish with.
    //
    // Nothing is destroyed on the way through: the old mode's binding and the
    // old connection both stay on the row, so switching back is free and no
    // credential anyone typed is lost. What changes is only which of them the
    // executor reads.
    if mode_changed
        && let Some(template_def) = template_def.as_ref()
        && let Some(owner) = row_owner
    {
        let mode = new_auth_mode.as_deref();
        let pending = crate::services::service_setup::unbound_instance_slots(
            template_def,
            mode,
            &row_credentials,
            row_secret_name.as_deref(),
        );
        let oauth_provider = template_def.oauth_provider_for_mode(mode);
        // "Does the new mode already have what it needs?" — an OAuth mode with
        // a connection already pinned, or a secret mode whose slots are bound,
        // needs no handshake and no re-verification.
        let needs_credential = match oauth_provider {
            Some(_) => row_connection_id.is_none(),
            None => !pending.is_empty(),
        };

        // D86, applied to the switch: a service does not go live on a
        // credential nothing has proven. Only gated where a probe exists to
        // ungate it, or the instance would sit in `pending_setup` with no way
        // out but the sweeper.
        if needs_credential && template_def.test_action().is_some() {
            match scope
                .update_service_instance_status(
                    row_id,
                    crate::services::platform_services::verify::PENDING_SETUP,
                )
                .await
            {
                Ok(Some(updated)) => detail.status = updated.status,
                Ok(None) => {}
                Err(e) => return Err(AppError::Database(e)),
            }
        }

        if needs_credential {
            if let Some(provider) = oauth_provider.map(str::to_string) {
                let connect_ctx = crate::services::platform_caller::PlatformCallContext {
                    org_id: ctx.org_id,
                    identity_id: ctx.identity_id,
                    access_level: ctx.access_level,
                    db: ctx.db.clone(),
                    registry: ctx.registry.clone(),
                    config: ctx.config.clone(),
                    http_client: ctx.http_client.clone(),
                    impersonated_by: ctx.impersonated_by,
                    client_ip: ctx.client_ip.clone(),
                };
                let connect_input = crate::services::platform_connections::CreateConnectionInput {
                    service: None,
                    provider,
                    scopes: template_action_scopes(template_def),
                    byoc_credential_id: None,
                    on_behalf_of: (Some(owner) != ctx.identity_id).then_some(owner),
                    upgrade_connection_id: None,
                    return_url: None,
                    service_instance_id: Some(row_id),
                    pin_service_ids: vec![],
                    login_hint: None,
                };
                match crate::services::platform_connections::kernel_create_connection(
                    connect_ctx,
                    connect_input,
                    crate::services::platform_connections::RequestMeta::default(),
                )
                .await
                {
                    Ok(resp) => {
                        detail.connect = Some(super::types::ConnectBundle {
                            auth_url: resp.auth_url,
                            state: resp.state,
                            flow_id: resp.flow_id,
                            expires_at: resp.expires_at,
                            next: super::types::ConnectBundle::NEXT,
                        });
                    }
                    // Best-effort, exactly as on create: the switch itself has
                    // already happened, and failing the whole request over a
                    // link would leave the caller unable to tell which.
                    Err(err) => tracing::warn!(
                        service_instance_id = %row_id,
                        error = %err,
                        "auth-mode switch: auto-connect failed; no connect bundle returned"
                    ),
                }
            } else if !pending.is_empty() {
                match crate::services::service_setup::mint_bundle(
                    &ctx.db,
                    &ctx.http_client,
                    &ctx.config,
                    ctx.org_id,
                    owner,
                    auth_identity,
                    row_id,
                    &pending,
                    false,
                )
                .await
                {
                    Ok(bundle) => detail.setup = Some(bundle),
                    Err(err) => tracing::warn!(
                        service_instance_id = %row_id,
                        error = %err,
                        "auth-mode switch: setup-link mint failed; no setup bundle returned"
                    ),
                }
            }
        }
    }

    // Which fields the request touched, by name. Bindings and the URL are
    // recorded as touched, not by value: a URL can carry a token in its query.
    let changed_fields: Vec<&str> = [
        ("name", input.name.is_some()),
        ("connection_id", input.connection_id.is_some()),
        ("credentials", touches_credentials),
        ("config", input.config.is_some()),
        ("url", input.url.is_some()),
        (
            "use_default_connection",
            input.use_default_connection.is_some(),
        ),
        ("auth_mode", input.auth_mode.is_some()),
    ]
    .into_iter()
    .filter_map(|(field, touched)| touched.then_some(field))
    .collect();
    let _ = scope
        .log_audit(overslash_db::repos::audit::AuditEntry {
            org_id: ctx.org_id,
            identity_id: Some(auth_identity),
            action: "service.updated",
            resource_type: Some("service_instance"),
            resource_id: Some(id),
            detail: serde_json::json!({
                "name": &detail.name,
                "previous_name": (existing.name != detail.name).then_some(&existing.name),
                "template_key": &existing.template_key,
                "owner_identity_id": existing.owner_identity_id,
                "changed_fields": changed_fields,
                "connection_id": row_connection_id,
                "previous_connection_id": existing.connection_id,
                "auth_mode": new_auth_mode.as_deref().or(existing.auth_mode.as_deref()),
                "auth_mode_changed": mode_changed,
                "bound_credential_slots": row_credentials.keys().collect::<Vec<_>>(),
                "status": &detail.status,
                "previous_status": &existing.status,
            }),
            description: None,
            ip_address: ctx.client_ip.as_deref(),
        })
        .await;

    // The owner *after* the update, which is also the owner before it: nothing
    // here moves an instance between owners, so one audience covers both.
    super::fire_service_event(
        ctx.db.clone(),
        super::ServiceEvent {
            org_id: ctx.org_id,
            event_type: crate::services::events::EventType::ServiceUpdated,
            service_instance_id: id,
            name: &detail.name,
            owner_identity_id: detail.owner_identity_id,
            status: &detail.status,
            actor_identity_id: Some(auth_identity),
        },
    )
    .await;

    Ok(detail)
}
