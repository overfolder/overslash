//! Service/instance lookup and HTTP-verb host/path resolution.

use uuid::Uuid;

use overslash_db::scopes::OrgScope;

use crate::{AppState, error::AppError, extractors::AuthContext, services::group_ceiling};

use super::errors::*;

/// Rebind the caller's identity to the service instance owner when an org
/// admin is invoking another user's service **via the explicit `service_id`
/// path**. Returns the (possibly swapped) `(identity, identity_id,
/// ceiling_user_id, scope)` tuple — the rest of the handler can keep
/// operating on these without an explicit `if admin { ... }` at every gate.
///
/// Why gated on `explicit_via_uuid`: when the caller reached the instance
/// through the name resolver, success already proves visibility — they
/// either own it, share a ceiling user with it, or have a group grant. A
/// non-admin agent invoking a group-granted, cross-user service is the
/// intended cross-user flow and must keep working (see
/// `tests/cross_user_group_reauth.rs`). The admin-as-owner rebind only
/// kicks in for the new UUID branch, which deliberately skips visibility
/// checks so the dashboard's "Show all users' services" view can drive
/// invocations — that path is the one that needs the admin gate.
pub(super) async fn apply_owner_impersonation(
    scope: &OrgScope,
    identity: overslash_db::repos::identity::IdentityRow,
    identity_id: Uuid,
    ceiling_user_id: Uuid,
    instance: Option<&overslash_db::repos::service_instance::ServiceInstanceRow>,
    explicit_via_uuid: bool,
) -> Result<
    (
        overslash_db::repos::identity::IdentityRow,
        Uuid,
        Uuid,
        OrgScope,
    ),
    AppError,
> {
    if !explicit_via_uuid {
        return Ok((identity, identity_id, ceiling_user_id, scope.clone()));
    }
    let Some(owner) = instance.and_then(|i| i.owner_identity_id) else {
        return Ok((identity, identity_id, ceiling_user_id, scope.clone()));
    };
    if owner == ceiling_user_id {
        return Ok((identity, identity_id, ceiling_user_id, scope.clone()));
    }
    if !identity.is_org_admin {
        return Err(AppError::Forbidden(
            "service is owned by another user; only org admins can invoke it".into(),
        ));
    }
    let owner_identity = scope
        .get_identity(owner)
        .await?
        .ok_or_else(|| AppError::NotFound("service owner identity not found".into()))?;
    let owner_ceiling = group_ceiling::ceiling_user_id_from_identity(&owner_identity)?;
    Ok((
        owner_identity,
        owner,
        owner_ceiling,
        scope.with_impersonator(identity_id),
    ))
}

/// Look up a service instance for an action call.
///
/// When `service_id` is set, do an **org-scoped UUID lookup** — the only path
/// that lets an org admin reach an instance owned by another user. Without
/// `service_id`, fall back to the caller-scoped name resolver, which honors
/// the user-shadows-org semantics every other call site has always used.
pub(super) async fn resolve_instance_for_call(
    scope: &OrgScope,
    identity_id: Option<Uuid>,
    ceiling_user_id: Uuid,
    service_id: Option<Uuid>,
    service_key: &str,
) -> Result<Option<overslash_db::repos::service_instance::ServiceInstanceRow>, AppError> {
    if let Some(id) = service_id {
        return Ok(scope.get_service_instance(id).await?);
    }
    Ok(scope
        .resolve_service_instance_by_name(identity_id, Some(ceiling_user_id), service_key)
        .await?)
}

/// Look up the service template + instance for a call, and reject a template
/// key used where an instance name belongs.
///
/// `service` names a **service instance**, never a template key. The two
/// namespaces look alike, so an agent that reads `template: "gmail"` out of an
/// `overslash_search` row and passes it as `service` used to sail straight
/// through here on the template definition alone, then dead-end much later on
/// `needs_authentication` — told to re-authenticate when the actual fix was to
/// pass `gmail_work`. A key that matches a template but no instance is now
/// refused up front, naming the instances the caller could have used (or how to
/// create one, when there are none).
///
/// The system `overslash` and `http` services are not special cases here:
/// `bootstrap_org` seeds every org an instance whose `name` equals its
/// `template_key`, so both resolve in the instance arm and never reach the
/// guard.
pub(super) async fn resolve_service_for_call(
    state: &AppState,
    ext: &axum::http::Extensions,
    auth: &AuthContext,
    scope: &OrgScope,
    ceiling_user_id: Uuid,
    service_id: Option<Uuid>,
    service_key: &str,
) -> Result<
    (
        overslash_db::repos::service_instance::ServiceInstanceRow,
        overslash_core::types::ServiceDefinition,
    ),
    AppError,
> {
    let instance = resolve_instance_for_call(
        scope,
        auth.identity_id,
        ceiling_user_id,
        service_id,
        service_key,
    )
    .await?;

    // Instance exists — resolve its template; propagate errors rather than
    // falling back to the global registry, which could match on the wrong key.
    if let Some(inst) = instance {
        let svc = crate::services::platform_services::instance_template(
            state.db(ext),
            &state.registry,
            &inst,
        )
        .await?;
        return Ok((inst, svc));
    }

    // An explicit `service_id` is an exact address, so a miss there is about
    // the id and nothing else. Falling through to the template check would
    // answer a deleted instance named `gmail` with "'gmail' is a service
    // template" — confidently wrong, and it hides the stale UUID that is the
    // actual problem. Instance names routinely collide with template keys
    // (the system `overslash` and `http` rows do by construction), so this is
    // not a hypothetical pairing.
    if let Some(id) = service_id {
        return Err(AppError::NotFound(format!(
            "no service instance with id '{id}' in this org"
        )));
    }

    // No instance under that name. Either the caller passed a template key —
    // the common mistake, and the one worth a precise error — or the name
    // matches nothing at all.
    let matches_template = crate::routes::templates::resolve_template_definition(
        state,
        ext,
        auth.org_id,
        auth.identity_id,
        service_key,
    )
    .await
    .is_ok()
        || state.registry.get(service_key).is_some();

    if matches_template {
        // Best-effort: a failure to list siblings costs the hint, not the
        // error — the caller still learns they named a template.
        let available = instance_names_for_template(
            scope,
            auth.identity_id,
            Some(ceiling_user_id),
            service_key,
        )
        .await
        .unwrap_or_default();
        // Headless (white-label) orgs have no dashboard to send anyone to, so
        // they get the message and the create_service call, no link.
        let hint_url =
            (!super::auth::org_is_headless(state.db(ext), auth.org_id).await).then(|| {
                state.config.dashboard_url_for(&format!(
                    "/services/new?template={}",
                    urlencoding::encode(service_key)
                ))
            });
        return Err(template_without_instance_error(
            service_key,
            available,
            hint_url,
        ));
    }

    let available =
        caller_visible_instance_names(scope, auth.identity_id, Some(ceiling_user_id)).await?;
    Err(unknown_service_error(service_key, available))
}

/// The origin an instance's traffic lands on, most specific first (parity with
/// the MCP fork in `resolve_effective_mcp`):
///
///   1. the instance's own `url` — one instance pointed somewhere else, e.g. a
///      developer testing against a local overfwd;
///   2. the org layer's `instance_defaults.url` (D36) — every instance in the
///      org lands on the org's dedicated deployment with nothing to configure
///      per user;
///   3. the template's first host.
///
/// (1) and (2) are used verbatim, scheme and port preserved, unlike `hosts`,
/// which `url_to_host` reduces to a bare hostname — so (3) forces https unless
/// the stored host already carries a scheme (a test affordance, e.g.
/// "http://localhost:1234"). Trailing `/` is trimmed so callers can append a
/// path directly.
///
/// `None` only when the template declares no hosts at all (the `http`
/// pseudo-service, which never reaches the action shape).
///
/// Shared with `resolve_instance_auth`, which must know where a request will
/// land *before* deciding whether the platform gateway credential (D39) may be
/// injected — the two derivations drifting apart would mean injecting a
/// credential meant for one host onto a request bound for another.
pub(crate) fn effective_base(
    instance: Option<&overslash_db::repos::service_instance::ServiceInstanceRow>,
    svc: &overslash_core::types::ServiceDefinition,
) -> Option<String> {
    let explicit = instance.and_then(|i| i.url.as_deref()).or_else(|| {
        svc.instance_defaults
            .as_ref()
            .and_then(|d| d.url.as_deref())
    });
    match explicit {
        Some(u) => Some(u.trim_end_matches('/').to_string()),
        None => svc.default_base_url(),
    }
}

/// Resolve the path + outgoing URL for a Service + HTTP verb call.
///
/// Two input shapes:
/// - `path: "/x"` → prefixes the org layer's `instance_defaults.url` if it has
///   one, else the first of `svc.hosts`.
/// - `url: "https://h/x"` → host must match any of `svc.hosts` (the fold unions
///   a layer's default endpoint into `hosts`, so an org gateway is nameable
///   here too).
///
/// Returns `(path, url)`. `path` is what permission keys derive from
/// (`{service}:{METHOD}:{path}`); `url` is what the executor sends.
///
/// The synthetic `http` pseudo-service ships with `hosts: []` — the caller
/// supplies the full URL on every call, no host binding. In that case the
/// returned `path` is `host[:port]/path?query` (no leading `/`) so the
/// derived permission key matches the legacy `http:{METHOD}:{host}{path}`
/// shape from before the Mode-A collapse.
///
/// **`hosts: []` alone does not mean unbound.** It used to be equivalent,
/// because `http` was the only host-less HTTP template; since D44 a real
/// template can also compile host-less (`${VAR?}` left unset — `metabase`).
/// Letting that fall into the branch below would silently turn a named service
/// into a raw-HTTP escape hatch reachable at *any* host, which is precisely the
/// host-binding gap D14 closed by removing Mode B. So the unbound branch is
/// keyed on the pseudo-service itself, and every other host-less template is
/// told to use the action shape (whose endpoint comes from the instance's own
/// `url` via [`effective_base`]).
pub(super) fn resolve_verb_host_and_path(
    svc: &overslash_core::types::ServiceDefinition,
    service_key: &str,
    url: &Option<String>,
    path: &Option<String>,
) -> Result<(String, String), AppError> {
    if svc.hosts.is_empty() && service_key != overslash_core::registry::HTTP_PSEUDO_SERVICE {
        return Err(AppError::BadRequest(format!(
            "service '{service_key}' declares no host, so it cannot be called with the \
             HTTP-verb shape — that shape checks the target against the template's hosts. \
             Call one of its actions instead, or give the template a host."
        )));
    }
    if svc.hosts.is_empty() {
        // `http` pseudo-service: no host binding. Caller MUST supply `url`;
        // a path-only request has no base to prefix.
        let u = match (url, path) {
            (Some(u), None) => u,
            (None, Some(_)) => {
                return Err(AppError::BadRequest(format!(
                    "service '{service_key}' has no hosts; supply a full 'url' instead of 'path'"
                )));
            }
            (Some(_), Some(_)) => {
                return Err(AppError::BadRequest(
                    "'url' and 'path' are mutually exclusive — pick one".into(),
                ));
            }
            (None, None) => {
                return Err(AppError::BadRequest(format!(
                    "service '{service_key}' requires 'url' (raw HTTP)"
                )));
            }
        };
        let parsed =
            url::Url::parse(u).map_err(|e| AppError::BadRequest(format!("invalid 'url': {e}")))?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err(AppError::BadRequest(format!(
                "'url' scheme must be http or https (got '{}')",
                parsed.scheme()
            )));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| AppError::BadRequest("'url' has no host".into()))?;
        // Build `host[:port]/path?query` — the `path` segment that feeds
        // the derived permission key (`{service}:{METHOD}:{path}`).
        let mut perm_path = match parsed.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        };
        perm_path.push_str(parsed.path());
        if let Some(q) = parsed.query() {
            perm_path.push('?');
            perm_path.push_str(q);
        }
        return Ok((perm_path, u.clone()));
    }
    match (url, path) {
        (Some(_), Some(_)) => Err(AppError::BadRequest(
            "'url' and 'path' are mutually exclusive — pick one".into(),
        )),
        (None, None) => Err(AppError::BadRequest(
            "service + HTTP verb requires either 'path' or 'url'".into(),
        )),
        (None, Some(p)) => {
            if !p.starts_with('/') {
                return Err(AppError::BadRequest(format!(
                    "'path' must start with '/' (got '{p}')"
                )));
            }
            // An org layer's default endpoint wins over the template's first
            // host, so a verb-shape call lands on the same deployment an
            // action-shape call would. (The instance is not consulted here —
            // the verb shape resolves against the template, not an instance.)
            let url = match svc
                .instance_defaults
                .as_ref()
                .and_then(|d| d.url.as_deref())
            {
                Some(base) => format!("{}{p}", base.trim_end_matches('/')),
                None => {
                    let host = &svc.hosts[0];
                    if host.contains("://") {
                        format!("{host}{p}")
                    } else {
                        format!("https://{host}{p}")
                    }
                }
            };
            Ok((p.clone(), url))
        }
        (Some(u), None) => {
            let parsed = url::Url::parse(u)
                .map_err(|e| AppError::BadRequest(format!("invalid 'url': {e}")))?;
            let req_host = parsed
                .host_str()
                .ok_or_else(|| AppError::BadRequest("'url' has no host".into()))?;
            // Match host AND port: a `svc.hosts` entry of `api.example.com`
            // implies the scheme's default port (443/https, 80/http); an
            // entry of `host:port` requires that exact port. Without this,
            // a caller could redirect the bearer to an arbitrary port on
            // an allowed host (e.g. an internal admin service).
            let req_port = parsed.port_or_known_default();
            let host_matches = svc.hosts.iter().any(|h| {
                let with_scheme = if h.contains("://") {
                    h.to_string()
                } else {
                    format!("https://{h}")
                };
                let Ok(allowed) = url::Url::parse(&with_scheme) else {
                    return false;
                };
                allowed.host_str() == Some(req_host) && allowed.port_or_known_default() == req_port
            });
            if !host_matches {
                let req_authority = match parsed.port() {
                    Some(p) => format!("{req_host}:{p}"),
                    None => req_host.to_string(),
                };
                return Err(AppError::BadRequest(format!(
                    "host '{req_authority}' is not in service '{service_key}' hosts (allowed: {})",
                    svc.hosts.join(", ")
                )));
            }
            let mut path = parsed.path().to_string();
            if let Some(q) = parsed.query() {
                path.push('?');
                path.push_str(q);
            }
            Ok((path, u.clone()))
        }
    }
}

/// Sensitivity for the verb shape, which names no action: the request is
/// mapped back onto the template's own actions (D-NEXT, sensitive actions).
/// Raw HTTP (`service: "http"`) has no template of its own, so it is matched
/// against every shipped template that declares the target host.
///
/// Lockstep between `resolve_action_metadata` and `resolve_request`.
pub(super) fn verb_sensitive(
    registry: &overslash_core::registry::ServiceRegistry,
    svc: &overslash_core::types::ServiceDefinition,
    service_key: &str,
    method: &str,
    url: &str,
) -> bool {
    // Already validated upstream; a URL that doesn't parse here never executes.
    let Ok(parsed) = url::Url::parse(url) else {
        return svc.default_sensitive;
    };
    if service_key == overslash_core::registry::HTTP_PSEUDO_SERVICE {
        let host = parsed.host_str().unwrap_or_default();
        return svc.default_sensitive
            || registry.raw_http_is_sensitive(method, host, parsed.path());
    }
    svc.verb_is_sensitive(method, parsed.path())
}
#[cfg(test)]
mod verb_host_path_tests {
    use super::*;
    use overslash_core::types::ServiceDefinition;

    fn svc_with_hosts(hosts: Vec<&str>) -> ServiceDefinition {
        ServiceDefinition {
            declared_auth_modes: Vec::new(),
            default_additional_properties: false,
            default_sensitive: false,
            default_timeout_ms: None,
            secrets: Vec::new(),
            config: Vec::new(),
            key: "github".into(),
            display_name: "GitHub".into(),
            description: None,
            summary: None,
            url_promoted: false,
            hosts: hosts.into_iter().map(String::from).collect(),
            category: None,
            hidden: false,
            icon: None,
            auth: vec![],
            actions: std::collections::HashMap::new(),
            runtime: overslash_core::types::Runtime::Http,
            mcp: None,
            instance_defaults: None,
        }
    }

    #[test]
    fn path_form_prefixes_first_host() {
        let svc = svc_with_hosts(vec!["api.github.com"]);
        let (path, url) =
            resolve_verb_host_and_path(&svc, "github", &None, &Some("/repos/x/pulls".into()))
                .unwrap();
        assert_eq!(path, "/repos/x/pulls");
        assert_eq!(url, "https://api.github.com/repos/x/pulls");
    }

    #[test]
    fn url_form_accepts_matching_host() {
        let svc = svc_with_hosts(vec!["api.github.com"]);
        let (path, url) = resolve_verb_host_and_path(
            &svc,
            "github",
            &Some("https://api.github.com/repos/x/pulls".into()),
            &None,
        )
        .unwrap();
        assert_eq!(path, "/repos/x/pulls");
        assert_eq!(url, "https://api.github.com/repos/x/pulls");
    }

    #[test]
    fn url_form_rejects_unallowed_host() {
        let svc = svc_with_hosts(vec!["api.github.com"]);
        let err = resolve_verb_host_and_path(
            &svc,
            "github",
            &Some("https://attacker.example.com/exfil".into()),
            &None,
        )
        .unwrap_err();
        assert!(matches!(err, AppError::BadRequest(_)));
    }

    /// Port-bypass closure: a `svc.hosts` entry without a port implies the
    /// scheme's default; a caller cannot redirect the bearer to an
    /// arbitrary port on an allowed host.
    #[test]
    fn url_form_rejects_arbitrary_port_on_allowed_host() {
        let svc = svc_with_hosts(vec!["api.github.com"]);
        let err = resolve_verb_host_and_path(
            &svc,
            "github",
            &Some("https://api.github.com:8443/repos/x/pulls".into()),
            &None,
        )
        .unwrap_err();
        assert!(matches!(err, AppError::BadRequest(_)));
    }

    #[test]
    fn url_form_accepts_explicit_port_when_template_specifies_it() {
        let svc = svc_with_hosts(vec!["http://localhost:1234"]);
        let (_, url) = resolve_verb_host_and_path(
            &svc,
            "local",
            &Some("http://localhost:1234/api".into()),
            &None,
        )
        .unwrap();
        assert_eq!(url, "http://localhost:1234/api");
    }

    #[test]
    fn url_form_rejects_port_mismatch_when_template_specifies_port() {
        let svc = svc_with_hosts(vec!["http://localhost:1234"]);
        let err = resolve_verb_host_and_path(
            &svc,
            "local",
            &Some("http://localhost:9999/api".into()),
            &None,
        )
        .unwrap_err();
        assert!(matches!(err, AppError::BadRequest(_)));
    }

    #[test]
    fn url_and_path_together_rejected() {
        let svc = svc_with_hosts(vec!["api.github.com"]);
        let err = resolve_verb_host_and_path(
            &svc,
            "github",
            &Some("https://api.github.com/x".into()),
            &Some("/x".into()),
        )
        .unwrap_err();
        assert!(matches!(err, AppError::BadRequest(_)));
    }

    #[test]
    fn path_must_start_with_slash() {
        let svc = svc_with_hosts(vec!["api.github.com"]);
        let err =
            resolve_verb_host_and_path(&svc, "github", &None, &Some("repos".into())).unwrap_err();
        assert!(matches!(err, AppError::BadRequest(_)));
    }
}
