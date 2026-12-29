//! When the platform's own key for a service it hosts may ride a request.
//!
//! A platform credential (D39 — the overfwd key, the hosted WhatsApp
//! gateway's key) fills an org-source slot when the org vault has none. It
//! used to be released on two facts alone: the slot's `default_secret_name`
//! and the destination host. Both are under a tenant's control — any template
//! author can name `whatsapp_gateway_key` and point at the gateway's host — so
//! the key could be pulled onto any path of the platform's gateway, including
//! the operator routes of a multi-tenant one (`GET`/`DELETE /sessions`).
//!
//! The rule now: **the key belongs to the shipped template it is configured
//! for** ([`PlatformCredential::template`]). A request is admitted only when
//!
//! 1. the instance's template folds down to that shipped template
//!    ([`Resolved::root`](crate::services::template_resolve::Resolved::root)).
//!    The global itself qualifies, and so does any org or user *derived*
//!    layer over it: a delta can mask, relabel and add actions, but it can
//!    never change auth or rebind an operation (layered-service-templates.md
//!    §4). A *standalone* layer — a tenant-authored document, even one that
//!    reuses the key — never qualifies;
//! 2. it lands exactly on the endpoint the shipped template itself declares
//!    (its `servers[0]` / `mcp.url`, after `${VAR}` expansion). The host pin
//!    is not enough: an instance `url` or a layer's `instance_defaults.url`
//!    can keep the host and change the path;
//! 3. (HTTP) the action is one the shipped template declares — checked by the
//!    caller, which knows the action ([`retain_for_action`]). A layer's
//!    extension actions and the raw "service + HTTP verb" shape never get it.
//!
//! The admission is recorded on the resolved credential (`SecretRef::platform`,
//! `McpGateway::platform`) and the send path fills the key only when it is
//! set, re-checking the host as before.

use overslash_core::types::{SecretRef, ServiceDefinition};
use overslash_db::repos::service_instance::ServiceInstanceRow;

use crate::{AppState, error::AppError};

/// The shipped template the platform credential named `secret_name` may be
/// released for on a request through `instance` that lands on `lands`, or
/// `None` when the platform rung stays closed. See the module docs.
///
/// `base_of` is the caller's own "where does this land" derivation
/// (`effective_base` for HTTP, `mcp_base` for MCP), applied here to the
/// shipped template with no instance, so the two cannot disagree about what
/// the template's own endpoint is.
pub async fn admit(
    state: &AppState,
    db: &sqlx::PgPool,
    instance: &ServiceInstanceRow,
    secret_name: &str,
    lands: Option<&str>,
    base_of: impl Fn(Option<&ServiceInstanceRow>, &ServiceDefinition) -> Option<String>,
) -> Result<Option<String>, AppError> {
    let Some(lands) = lands else {
        return Ok(None);
    };
    // Cheap filters first: most requests are nowhere near a platform host,
    // and only those that are pay for the template fold below.
    let Some(cred) = state.config.platform_credential_pinned(secret_name, lands) else {
        return Ok(None);
    };
    let Some(shipped) = state.registry.get(&cred.template) else {
        tracing::warn!(
            secret_name,
            template = %cred.template,
            "platform credential is bound to a template this deployment does not ship; \
             it is never released"
        );
        return Ok(None);
    };
    let own = base_of(None, shipped);
    if own.as_deref().map(|b| b.trim_end_matches('/')) != Some(lands.trim_end_matches('/')) {
        return Ok(None);
    }
    let root =
        crate::services::platform_services::instance_template_root(db, &state.registry, instance)
            .await?;
    Ok((root.as_deref() == Some(cred.template.as_str())).then(|| cred.template.clone()))
}

/// Close the platform rung on every ref whose admission does not cover
/// `action`: an action the shipped template does not declare is a layer's
/// extension, and its path was never reviewed as somewhere the platform's key
/// may go. `None` (the "service + HTTP verb" shape, whose path is the
/// caller's) closes them all.
pub fn retain_for_action(state: &AppState, refs: &mut [SecretRef], action: Option<&str>) {
    for r in refs {
        let keep = match (r.platform.as_deref(), action) {
            (Some(t), Some(a)) => state
                .registry
                .get(t)
                .is_some_and(|shipped| shipped.actions.contains_key(a)),
            _ => false,
        };
        if !keep {
            r.platform = None;
        }
    }
}
