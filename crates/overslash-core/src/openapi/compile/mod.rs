//! Compile step: lower a normalized OpenAPI JSON document into a
//! [`ServiceDefinition`]. The per-group extraction helpers live in
//! [`super::extract`]; this module wires them together, collects the issues
//! they raise, and applies the cross-cutting checks that need the whole
//! document (runtime selection, config/instance-config namespace collisions).

use std::collections::HashMap;

use serde_json::Value;

use crate::service_icon::ServiceIcon;
use crate::template_validation::ValidationIssue;
use crate::types::{Runtime, SecretSource, ServiceAction, ServiceDefinition};

use super::alias::HTTP_METHODS;
use super::ext::{self, Ext, Pos};
use super::extract;
use super::extract::{
    extract_auth_with, extract_hosts, extract_http_action, extract_mcp_actions, extract_mcp_spec,
    extract_platform_action, parse_additional_properties, parse_promoted, parse_sensitive,
    parse_success, parse_timeout_ms,
};

/// Lower a normalized OpenAPI document into a [`ServiceDefinition`].
///
/// Returns the compiled definition plus any non-fatal warnings. Fatal errors
/// return `Err`. This function does not enforce full OpenAPI 3.1 schema
/// compliance — it only extracts the bits the gateway cares about and rejects
/// inputs that violate gateway-specific constraints (e.g. `risk` not in
/// read/write/delete).
pub fn compile_service(
    doc: &Value,
) -> Result<(ServiceDefinition, Vec<ValidationIssue>), Vec<ValidationIssue>> {
    let mut errors: Vec<ValidationIssue> = Vec::new();
    let mut warnings: Vec<ValidationIssue> = Vec::new();

    let Some(root) = doc.as_object() else {
        errors.push(ValidationIssue::new(
            "openapi_parse_error",
            "document root must be an object",
            "",
        ));
        return Err(errors);
    };

    let info = root.get("info").and_then(Value::as_object);

    let key = info
        .and_then(|i| ext::get(i, Pos::Info, Ext::Key))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let display_name = info
        .and_then(|i| i.get("title"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let description = info
        .and_then(|i| i.get("description"))
        .and_then(Value::as_str)
        .map(str::to_string);

    let summary = parse_summary(info.and_then(|i| i.get("summary")), &mut warnings);

    let category = info
        .and_then(|i| ext::get(i, Pos::Info, Ext::Category))
        .and_then(Value::as_str)
        .map(str::to_string);

    let hidden = match info.and_then(|i| ext::get(i, Pos::Info, Ext::Hidden)) {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(other) => {
            // A typo like `hidden: "true"` must not silently unhide — warn
            // and fall back to visible so the mistake is observable.
            warnings.push(ValidationIssue::new(
                "openapi_invalid",
                format!("{} must be a boolean (got {other})", Ext::Hidden.key()),
                format!("info.{}", Ext::Hidden.key()),
            ));
            false
        }
    };

    // Catalog icon. Warnings, not errors, for the same reason as `hidden`
    // above: `ServiceRegistry::load_from_dir` skips a whole file when compile
    // fails, and refusing to load a service over a malformed logo is strictly
    // the worse failure.
    //
    // An absent or unusable value falls through to the implicit rule: a
    // template whose key matches a shipped asset gets `builtin:<key>` for
    // free. Resolving it here rather than at response time is what lets a
    // derived layer inherit it — `apply_delta` keys off the *layer's* name, so
    // a later lookup would find no asset and silently drop the base's icon.
    let authored_icon = match info.and_then(|i| ext::get(i, Pos::Info, Ext::Icon)) {
        None => None,
        Some(Value::String(raw)) => match ServiceIcon::try_from(raw.clone()) {
            Ok(icon) => Some(icon),
            Err(e) => {
                warnings.push(ValidationIssue::new(
                    "openapi_invalid",
                    format!("{}: {e}", Ext::Icon.key()),
                    format!("info.{}", Ext::Icon.key()),
                ));
                None
            }
        },
        Some(other) => {
            warnings.push(ValidationIssue::new(
                "openapi_invalid",
                format!("{} must be a string (got {other})", Ext::Icon.key()),
                format!("info.{}", Ext::Icon.key()),
            ));
            None
        }
    };
    let icon = authored_icon.or_else(|| ServiceIcon::implicit_for_key(&key));

    // Service-wide upstream timeout default. Warnings, not errors: an
    // unparseable value here would otherwise refuse to load a whole template
    // over one slow-upstream hint.
    let default_timeout_ms = parse_timeout_ms(
        info.and_then(|i| ext::get(i, Pos::Info, Ext::DefaultTimeoutMs)),
        Ext::DefaultTimeoutMs.key(),
        "info",
        &mut warnings,
    );

    // Service-wide argument-validation default, folded into each action below.
    // A warning rather than an error for the same reason as `hidden` and the
    // timeout above, and the fallback is strict, so a malformed value cannot
    // relax anything by accident.
    let default_additional_properties = parse_additional_properties(
        info.and_then(|i| ext::get(i, Pos::Info, Ext::AdditionalProperties)),
        "info",
        &mut warnings,
    )
    .unwrap_or(false);

    // Service-wide sensitivity default, folded into each action below. Same
    // warning-not-error stance as the key above, but the fallback points the
    // other way: a malformed value reads as *sensitive*. Marking an action
    // sensitive only ever adds a human, so failing closed here is the
    // direction a quoting mistake must not be able to undo.
    let default_sensitive = parse_sensitive(
        info.and_then(|i| ext::get(i, Pos::Info, Ext::Sensitive)),
        "info",
        &mut warnings,
    )
    .unwrap_or(false);

    // Service-wide success predicate, folded below onto the HTTP operations
    // that do not declare their own. A warning, like the other `info` keys. A
    // malformed one falls back to judging by status alone, which is what every
    // template did before the key existed.
    let default_success = parse_success(
        info.and_then(|i| ext::get(i, Pos::Info, Ext::Success)),
        "info",
        &mut warnings,
    );

    let hosts = extract_hosts(root.get("servers"));
    // Read off `servers[0]` only: that is the entry `default_base_url` shows,
    // so it is the one whose prominence the flag describes.
    let url_promoted = parse_promoted(
        root.get("servers")
            .and_then(Value::as_array)
            .and_then(|s| s.first())
            .and_then(Value::as_object),
        Pos::Server,
    );

    // Slots an MCP template's per-tool secret headers read count as read; the
    // raw block is consulted here because the MCP spec is lowered later.
    let header_reads: Vec<&str> = ext::get(root, Pos::Root, Ext::Mcp)
        .and_then(|m| m.get("auth"))
        .and_then(|a| a.get("headers"))
        .and_then(Value::as_array)
        .map(|hs| {
            hs.iter()
                .filter_map(|h| h.get("secret").and_then(Value::as_str))
                .map(str::trim)
                .collect()
        })
        .unwrap_or_default();
    let creds = match extract_auth_with(root.get("components"), &header_reads) {
        Ok(c) => c,
        Err(mut es) => {
            errors.append(&mut es);
            extract::CompiledCredentials {
                auth: Vec::new(),
                secrets: Vec::new(),
                config: Vec::new(),
                auth_modes: Vec::new(),
            }
        }
    };
    let extract::CompiledCredentials {
        auth,
        secrets,
        config,
        auth_modes,
    } = creds;

    // Document root-level `security`, applied as the default required-scopes
    // for every operation that doesn't declare its own (OpenAPI 3.1 semantics).
    let root_security = root.get("security");

    let mut actions: HashMap<String, ServiceAction> = HashMap::new();
    if let Some(paths) = root.get("paths").and_then(Value::as_object) {
        for (path_key, path_item) in paths {
            let Some(path_obj) = path_item.as_object() else {
                continue;
            };
            let path_level_params = path_obj.get("parameters");
            for method in HTTP_METHODS {
                let Some(op) = path_obj.get(*method).and_then(Value::as_object) else {
                    continue;
                };
                match extract_http_action(
                    path_key,
                    method,
                    op,
                    path_level_params,
                    root_security,
                    default_additional_properties,
                    default_sensitive,
                    &mut actions,
                ) {
                    Ok(()) => {}
                    Err(mut es) => errors.append(&mut es),
                }
            }
        }
    }
    // Only `paths` actions exist at this point, so the fold cannot reach a
    // platform action or an MCP tool. Neither has a body for it to judge.
    if let Some(default) = &default_success {
        for action in actions.values_mut() {
            action.success.get_or_insert_with(|| default.clone());
        }
    }

    if let Some(platform) =
        ext::get(root, Pos::Root, Ext::PlatformActions).and_then(Value::as_object)
    {
        for (action_key, action) in platform {
            let Some(obj) = action.as_object() else {
                errors.push(ValidationIssue::new(
                    "openapi_invalid",
                    "platform action must be an object",
                    format!("{}.{action_key}", Ext::PlatformActions.key()),
                ));
                continue;
            };
            match extract_platform_action(action_key, obj) {
                Ok(a) => {
                    actions.insert(action_key.clone(), a);
                }
                Err(mut es) => errors.append(&mut es),
            }
        }
    }

    // MCP runtime branch: populate McpSpec + per-tool actions from the
    // x-overslash-mcp block (merging discovered_tools[] + tools[]).
    let runtime = match ext::get(root, Pos::Root, Ext::Runtime).and_then(Value::as_str) {
        Some("mcp") => Runtime::Mcp,
        Some("platform") => Runtime::Platform,
        Some("http") | None => Runtime::Http,
        Some(other) => {
            errors.push(ValidationIssue::new(
                "openapi_invalid",
                format!(
                    "{} must be `http`, `mcp`, or `platform` (got {other:?})",
                    Ext::Runtime.key()
                ),
                Ext::Runtime.key(),
            ));
            Runtime::Http
        }
    };
    let mcp = if runtime == Runtime::Mcp {
        match extract_mcp_spec(root) {
            Ok(spec) => {
                // Each per-tool secret header reads a declared, per-instance
                // slot: an org-wide secret has no business in one tenant's
                // header, and an undeclared one could never be bound.
                for (i, h) in spec.auth.secret_headers().iter().enumerate() {
                    let at = format!("x-overslash-mcp.auth.headers[{i}].secret");
                    match secrets.iter().find(|s| s.key == h.secret) {
                        None => errors.push(ValidationIssue::new(
                            "mcp_invalid",
                            format!(
                                "secret header `{}` reads `{}`, which \
                                 components.x-overslash-secrets does not declare",
                                h.header, h.secret
                            ),
                            at,
                        )),
                        Some(slot) if slot.source != SecretSource::Instance => {
                            errors.push(ValidationIssue::new(
                                "mcp_invalid",
                                format!(
                                    "secret header `{}` reads `{}`, an org-source slot; \
                                     a secret header carries a per-instance credential",
                                    h.header, h.secret
                                ),
                                at,
                            ));
                        }
                        Some(_) => {}
                    }
                }
                if let Err(mut es) = extract_mcp_actions(
                    root,
                    spec.autodiscover,
                    default_additional_properties,
                    default_sensitive,
                    &mut actions,
                    &mut warnings,
                ) {
                    errors.append(&mut es);
                }
                Some(spec)
            }
            Err(mut es) => {
                errors.append(&mut es);
                None
            }
        }
    } else {
        None
    };

    // Callable variants become actions of their own, once every parent they
    // could name — HTTP, platform or MCP — is in the map.
    extract::emit_callable_subactions(&mut actions, &mut errors);

    // A declared page size only bounds anything if it reaches the request, and
    // the mechanism that puts it there is `validate_input::apply_defaults`,
    // which reads the parameter's own `default:`. So the extension does not
    // grow a second injection path — it seeds the first one.
    //
    // Seeding, not overwriting: a parameter that already declares `default:`
    // keeps it, because that is the more specific statement and the one an org
    // layer can patch. The two disagreeing is a warning at validation time, not
    // here — compile is past the point where anyone can act on it.
    for (action_key, action) in actions.iter_mut() {
        let Some(page_size) = action
            .pagination
            .as_ref()
            .and_then(|p| p.page_size.as_ref())
        else {
            continue;
        };
        let (Some(default), Some(param)) =
            (page_size.default, action.params.get_mut(&page_size.param))
        else {
            // A `page_size.param` naming a parameter the action does not
            // declare is reported by `validate_service_definition`, which sees
            // the whole action; silently doing nothing here is correct.
            let _ = action_key;
            continue;
        };
        if param.default.is_none() {
            param.default = Some(Value::from(default));
        }
    }

    // Credential config vars and `x-overslash-instance-config` params share one
    // namespace: both are keys of the instance's single `config` map, and both
    // render as one field on the instance form. A collision would make one
    // field feed two unrelated consumers, so it is a template error rather than
    // a precedence rule nobody could guess.
    for var in &config {
        if let Some(action_key) = actions
            .iter()
            .find(|(_, a)| a.params.get(&var.key).is_some_and(|p| p.instance_config))
            .map(|(k, _)| k)
        {
            errors.push(ValidationIssue::new(
                "openapi_unsupported_construct",
                format!(
                    "config `{}` collides with the instance-config param of the \
                     same name on action `{action_key}`; instance config is one \
                     namespace",
                    var.key
                ),
                format!("components.x-overslash-config.{}", var.key),
            ));
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    Ok((
        ServiceDefinition {
            key,
            display_name,
            description,
            summary,
            hosts,
            url_promoted,
            category,
            hidden,
            icon,
            auth,
            secrets,
            config,
            declared_auth_modes: auth_modes,
            actions,
            default_timeout_ms,
            default_additional_properties,
            default_sensitive,
            runtime,
            mcp,
            // Only the fold sets these; a shipped template expresses its
            // defaults through `servers:` and param `default:`.
            instance_defaults: None,
        },
        warnings,
    ))
}

/// Longest `info.summary` that renders on a catalog tile without truncation.
pub const SUMMARY_MAX_CHARS: usize = 80;

/// `info.summary` — standard OpenAPI 3.1, read here as the dashboard tagline.
/// Warnings, not errors, for the same reason as `hidden`: an imported spec
/// whose summary runs long should still load. An over-long or multi-line value
/// is kept (the consumer can clamp it); only a non-string is dropped.
fn parse_summary(raw: Option<&Value>, warnings: &mut Vec<ValidationIssue>) -> Option<String> {
    let s = match raw? {
        Value::String(s) => s.trim(),
        other => {
            warnings.push(ValidationIssue::new(
                "openapi_invalid",
                format!("summary must be a string (got {other})"),
                "info.summary",
            ));
            return None;
        }
    };
    if s.is_empty() {
        return None;
    }
    warnings.extend(crate::template_validation::summary_warnings(
        s,
        "info.summary",
    ));
    Some(s.to_string())
}

// ── End-to-end tests (public API, YAML ↔ compile round-trips) ──────────

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_permission;
#[cfg(test)]
mod tests_relaxed_args;
#[cfg(test)]
mod tests_sensitive;
#[cfg(test)]
mod tests_subactions;
#[cfg(test)]
mod tests_success;
#[cfg(test)]
mod tests_summary;
