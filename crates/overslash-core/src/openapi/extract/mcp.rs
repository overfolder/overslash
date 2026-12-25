//! `x-overslash-mcp` → `McpSpec` + the `ServiceAction`s its tools compile to.

use std::collections::HashMap;

use serde_json::{Map, Value};

use crate::template_validation::ValidationIssue;
use crate::types::{
    ActionParam, DeclaredRisk, McpAuth, McpGateway, McpSecretHeader, McpSpec, NextStyle,
    ParamLocation, ServiceAction, ServiceDefinition,
};

use super::super::ext::{self, Ext, Pos};
use super::shape::{lower_content_media_type, lower_shape};
use super::{
    parse_additional_properties, parse_aliases, parse_disclose, parse_download,
    parse_instance_config, parse_pagination, parse_promoted, parse_redact, parse_resolver,
    parse_scope_params, parse_sql_policy, parse_test, parse_timeout_ms, parse_upload,
    parse_wait_mode,
};

// ── x-overslash-mcp → McpSpec + ServiceActions ───────────────────────

/// Lower the `x-overslash-mcp` block into a typed `McpSpec`.
pub(crate) fn extract_mcp_spec(root: &Map<String, Value>) -> Result<McpSpec, Vec<ValidationIssue>> {
    let mut errors = Vec::new();
    let Some(mcp_obj) = ext::get(root, Pos::Root, Ext::Mcp).and_then(Value::as_object) else {
        errors.push(ValidationIssue::new(
            "mcp_missing",
            "runtime is `mcp` but x-overslash-mcp block is absent",
            "x-overslash-mcp",
        ));
        return Err(errors);
    };

    // url is optional — absent means the service instance must supply one.
    // When present, validate it has an http/https scheme.
    let url = match mcp_obj.get("url").and_then(Value::as_str) {
        Some(u) if !u.is_empty() => {
            if !u.starts_with("http://") && !u.starts_with("https://") {
                errors.push(ValidationIssue::new(
                    "mcp_invalid",
                    "x-overslash-mcp.url must start with http:// or https://",
                    "x-overslash-mcp.url",
                ));
                return Err(errors);
            }
            Some(u.to_string())
        }
        _ => None,
    };

    // auth: object with a `kind` discriminator. Defaults to {kind: none} when absent.
    // secret_name is optional — absent means the service instance must supply one.
    let auth = match mcp_obj.get("auth") {
        None => McpAuth::None,
        Some(Value::Object(a)) => match a.get("kind").and_then(Value::as_str) {
            Some("none") | None => McpAuth::None,
            Some("bearer") => {
                let secret_name = a
                    .get("secret_name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let generate = match a.get("generate") {
                    None => false,
                    Some(Value::Bool(b)) => *b,
                    Some(_) => {
                        errors.push(ValidationIssue::new(
                            "mcp_invalid",
                            "x-overslash-mcp.auth.generate must be a boolean",
                            "x-overslash-mcp.auth.generate",
                        ));
                        return Err(errors);
                    }
                };
                let release_tool = match a.get("release_tool") {
                    None => None,
                    Some(Value::String(t)) if !t.trim().is_empty() => Some(t.trim().to_string()),
                    Some(_) => {
                        errors.push(ValidationIssue::new(
                            "mcp_invalid",
                            "x-overslash-mcp.auth.release_tool must be a non-empty string",
                            "x-overslash-mcp.auth.release_tool",
                        ));
                        return Err(errors);
                    }
                };
                if release_tool.is_some() && !generate {
                    errors.push(ValidationIssue::new(
                        "mcp_invalid",
                        "x-overslash-mcp.auth.release_tool needs `generate: true`: only a \
                         token Overslash minted has a session Overslash may close",
                        "x-overslash-mcp.auth.release_tool",
                    ));
                    return Err(errors);
                }
                let gateway = match a.get("gateway") {
                    None => None,
                    Some(g) => match parse_gateway(g) {
                        Ok(g) => Some(g),
                        Err(issue) => {
                            errors.push(issue);
                            return Err(errors);
                        }
                    },
                };
                let headers = match a.get("headers") {
                    None => Vec::new(),
                    Some(h) => match parse_secret_headers(h, gateway.as_ref()) {
                        Ok(h) => h,
                        Err(issue) => {
                            errors.push(issue);
                            return Err(errors);
                        }
                    },
                };
                McpAuth::Bearer {
                    secret_name,
                    generate,
                    release_tool,
                    gateway,
                    headers,
                }
            }
            Some("oauth") => {
                let provider = a
                    .get("provider")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let Some(provider) = provider else {
                    errors.push(ValidationIssue::new(
                        "mcp_invalid",
                        "x-overslash-mcp.auth.provider is required when kind is `oauth`",
                        "x-overslash-mcp.auth.provider",
                    ));
                    return Err(errors);
                };
                // Parse, don't validate: a non-string scope is a config error,
                // surfaced rather than silently dropped (which would grant fewer
                // permissions than the operator intended).
                let scopes = match a.get("scopes") {
                    None => Vec::new(),
                    Some(Value::Array(arr)) => {
                        let mut out = Vec::with_capacity(arr.len());
                        for (i, v) in arr.iter().enumerate() {
                            let Some(s) = v.as_str() else {
                                errors.push(ValidationIssue::new(
                                    "mcp_invalid",
                                    format!("x-overslash-mcp.auth.scopes[{i}] must be a string"),
                                    format!("x-overslash-mcp.auth.scopes[{i}]"),
                                ));
                                return Err(errors);
                            };
                            out.push(s.to_string());
                        }
                        out
                    }
                    Some(_) => {
                        errors.push(ValidationIssue::new(
                            "mcp_invalid",
                            "x-overslash-mcp.auth.scopes must be an array of strings",
                            "x-overslash-mcp.auth.scopes",
                        ));
                        return Err(errors);
                    }
                };
                McpAuth::OAuth { provider, scopes }
            }
            Some(other) => {
                errors.push(ValidationIssue::new(
                    "mcp_invalid",
                    format!(
                        "x-overslash-mcp.auth.kind must be one of `none`, `bearer`, `oauth` (got {other:?})"
                    ),
                    "x-overslash-mcp.auth.kind",
                ));
                return Err(errors);
            }
        },
        Some(_) => {
            errors.push(ValidationIssue::new(
                "mcp_invalid",
                "x-overslash-mcp.auth must be an object",
                "x-overslash-mcp.auth",
            ));
            return Err(errors);
        }
    };

    let autodiscover = mcp_obj
        .get("autodiscover")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    Ok(McpSpec {
        url,
        auth,
        autodiscover,
    })
}

/// Headers a gateway key may not ride in: the bearer's own, the platform
/// gateway's Cloud Run IAM token (set only by Overslash), and the ones the
/// transport owns. Compared lowercased.
const RESERVED_GATEWAY_HEADERS: &[&str] = &[
    "authorization",
    "x-serverless-authorization",
    "content-type",
    "content-length",
    "host",
    "accept",
    "connection",
    "transfer-encoding",
    "mcp-session-id",
    "mcp-protocol-version",
];

/// A header name an MCP template may set itself: an HTTP token, and not one
/// the bearer or the transport owns.
fn header_name_error(header: &str, at: &str) -> Option<ValidationIssue> {
    let invalid = |msg: String| ValidationIssue::new("mcp_invalid", msg, at.to_string());
    let is_token = !header.is_empty()
        && header
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    if !is_token {
        return Some(invalid(format!("{at} must be a valid HTTP header name")));
    }
    if RESERVED_GATEWAY_HEADERS.contains(&header.to_ascii_lowercase().as_str()) {
        return Some(invalid(format!(
            "{at} `{header}` is reserved; the bearer or the transport owns it"
        )));
    }
    None
}

/// `x-overslash-mcp.auth.headers` → [`McpSecretHeader`]s. Whether each
/// `secret` names a declared slot is checked by the compiler, which sees
/// `components.x-overslash-secrets`.
fn parse_secret_headers(
    v: &Value,
    gateway: Option<&McpGateway>,
) -> Result<Vec<McpSecretHeader>, ValidationIssue> {
    let path = "x-overslash-mcp.auth.headers";
    let invalid = |msg: String, at: String| ValidationIssue::new("mcp_invalid", msg, at);
    let Value::Array(items) = v else {
        return Err(invalid(format!("{path} must be a list"), path.into()));
    };
    let mut out: Vec<McpSecretHeader> = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let at = format!("{path}[{i}]");
        let Value::Object(h) = item else {
            return Err(invalid(format!("{at} must be an object"), at));
        };
        for key in h.keys() {
            if !matches!(key.as_str(), "header" | "secret" | "tools") {
                return Err(invalid(
                    format!("{at}.{key} is not a field of a secret header (header, secret, tools)"),
                    format!("{at}.{key}"),
                ));
            }
        }
        let header = h
            .get("header")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        if let Some(issue) = header_name_error(header, &format!("{at}.header")) {
            return Err(issue);
        }
        let lower = header.to_ascii_lowercase();
        if gateway.is_some_and(|g| g.header.eq_ignore_ascii_case(header))
            || out.iter().any(|o| o.header.to_ascii_lowercase() == lower)
        {
            return Err(invalid(
                format!("{at}.header `{header}` is already sent by this template"),
                format!("{at}.header"),
            ));
        }
        let secret = h
            .get("secret")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        if secret.is_empty() {
            return Err(invalid(
                format!("{at}.secret must name a `components.x-overslash-secrets` slot"),
                format!("{at}.secret"),
            ));
        }
        let tools: Vec<String> = match h.get("tools") {
            Some(Value::Array(ts)) if !ts.is_empty() => {
                let mut tools = Vec::with_capacity(ts.len());
                for t in ts {
                    match t.as_str().map(str::trim) {
                        Some(t) if !t.is_empty() => tools.push(t.to_string()),
                        _ => {
                            return Err(invalid(
                                format!("{at}.tools must be a list of tool names"),
                                format!("{at}.tools"),
                            ));
                        }
                    }
                }
                tools
            }
            _ => {
                // Never "every tool": a credential goes only where a tool
                // that needs it is named.
                return Err(invalid(
                    format!("{at}.tools must list the tools the header is sent on"),
                    format!("{at}.tools"),
                ));
            }
        };
        out.push(McpSecretHeader {
            header: header.to_string(),
            secret: secret.to_string(),
            tools,
            path: None,
        });
    }
    Ok(out)
}

/// `x-overslash-mcp.auth.gateway` → [`McpGateway`].
fn parse_gateway(v: &Value) -> Result<McpGateway, ValidationIssue> {
    let path = "x-overslash-mcp.auth.gateway";
    let invalid = |msg: String, at: String| ValidationIssue::new("mcp_invalid", msg, at);
    let Value::Object(g) = v else {
        return Err(invalid(format!("{path} must be an object"), path.into()));
    };
    let header = g
        .get("header")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    if let Some(issue) = header_name_error(header, &format!("{path}.header")) {
        return Err(issue);
    }
    let default_secret_name = g
        .get("default_secret_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    if default_secret_name.is_empty() {
        return Err(invalid(
            format!("{path}.default_secret_name is required"),
            format!("{path}.default_secret_name"),
        ));
    }
    let optional = match g.get("optional") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(invalid(
                format!("{path}.optional must be a boolean"),
                format!("{path}.optional"),
            ));
        }
    };
    Ok(McpGateway {
        header: header.to_string(),
        default_secret_name: default_secret_name.to_string(),
        optional,
        platform_only: false,
        platform: None,
    })
}

/// Merge `discovered_tools[]` + `tools[]` from an `x-overslash-mcp` block into
/// a map of `ServiceAction` (keyed by tool name). YAML-authored `tools[]` wins
/// field-by-field over discovered entries with the same name. Tools present in
/// YAML but not in `discovered_tools` are emitted as warnings (admin may be
/// pre-annotating). When `autodiscover=false`, YAML `tools[]` is the source of
/// truth and `input_schema` is required on every entry.
pub(crate) fn extract_mcp_actions(
    root: &Map<String, Value>,
    autodiscover: bool,
    default_additional_properties: bool,
    default_sensitive: bool,
    sink: &mut HashMap<String, ServiceAction>,
    warnings: &mut Vec<ValidationIssue>,
) -> Result<(), Vec<ValidationIssue>> {
    let mut errors = Vec::new();
    let mcp_obj = match ext::get(root, Pos::Root, Ext::Mcp).and_then(Value::as_object) {
        Some(o) => o,
        None => return Ok(()),
    };

    // Build the discovered map first (lower priority).
    let discovered_arr = mcp_obj
        .get("discovered_tools")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut merged: HashMap<String, Map<String, Value>> = HashMap::new();
    for (i, entry) in discovered_arr.iter().enumerate() {
        let Some(obj) = entry.as_object() else {
            errors.push(ValidationIssue::new(
                "mcp_invalid",
                "discovered tool must be an object",
                format!("x-overslash-mcp.discovered_tools[{i}]"),
            ));
            continue;
        };
        let Some(name) = obj.get("name").and_then(Value::as_str) else {
            errors.push(ValidationIssue::new(
                "mcp_invalid",
                "discovered tool missing `name`",
                format!("x-overslash-mcp.discovered_tools[{i}]"),
            ));
            continue;
        };
        merged.insert(name.to_string(), obj.clone());
    }

    // Apply YAML overrides (higher priority). Missing discovered entry when
    // autodiscover=true is a warning; when autodiscover=false it's the source.
    if let Some(tools_arr) = mcp_obj.get("tools").and_then(Value::as_array) {
        for (i, entry) in tools_arr.iter().enumerate() {
            let Some(obj) = entry.as_object() else {
                errors.push(ValidationIssue::new(
                    "mcp_invalid",
                    "authored tool must be an object",
                    format!("x-overslash-mcp.tools[{i}]"),
                ));
                continue;
            };
            let Some(name) = obj.get("name").and_then(Value::as_str) else {
                errors.push(ValidationIssue::new(
                    "mcp_invalid",
                    "authored tool missing `name`",
                    format!("x-overslash-mcp.tools[{i}]"),
                ));
                continue;
            };
            let name = name.to_string();
            let entry_path = format!("x-overslash-mcp.tools[{i}]");

            match merged.get_mut(&name) {
                Some(existing) => {
                    // Overlay: YAML fields overwrite discovered fields.
                    for (k, v) in obj {
                        existing.insert(k.clone(), v.clone());
                    }
                }
                None => {
                    // A gateway-served action is authored precisely *because*
                    // the upstream has no such tool, so its absence from a
                    // resync is the expected state rather than drift. Warning
                    // on it would make this diagnostic permanently, wrongly
                    // noisy for the one template that uses it — and a warning
                    // that is always wrong is one operators learn to ignore.
                    let gateway_served = obj.contains_key(Ext::Upload.key());
                    if autodiscover && !gateway_served {
                        warnings.push(ValidationIssue::new(
                            "mcp_tool_not_discovered",
                            format!(
                                "authored tool `{name}` is not present in discovered_tools — \
                                 run resync or remove the entry"
                            ),
                            entry_path.clone(),
                        ));
                    }
                    merged.insert(name, obj.clone());
                }
            }
        }
    }

    if !autodiscover && merged.is_empty() {
        errors.push(ValidationIssue::new(
            "mcp_invalid",
            "autodiscover=false but no tools declared under x-overslash-mcp.tools",
            "x-overslash-mcp.tools",
        ));
        return Err(errors);
    }

    // Lower merged entries to ServiceAction.
    for (name, obj) in merged {
        if let Some(action) = lower_mcp_tool(
            &name,
            &obj,
            autodiscover,
            default_additional_properties,
            default_sensitive,
            &mut errors,
        ) {
            sink.insert(name, action);
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Lower a single merged MCP tool object into a [`ServiceAction`]. Returns
/// `None` (pushing to `errors`) when the object is malformed — an invalid
/// risk, or a missing `input_schema` while `autodiscover=false`. Shared by the
/// compile-time [`extract_mcp_actions`] and the per-instance
/// [`overlay_discovered_tools`].
fn lower_mcp_tool(
    name: &str,
    obj: &Map<String, Value>,
    autodiscover: bool,
    default_additional_properties: bool,
    default_sensitive: bool,
    errors: &mut Vec<ValidationIssue>,
) -> Option<ServiceAction> {
    let base = format!("x-overslash-mcp.tools[{name}]");

    let risk = match ext::get(obj, Pos::McpTool, Ext::Risk).and_then(Value::as_str) {
        Some("read") | None => DeclaredRisk::Read,
        Some("write") => DeclaredRisk::Write,
        Some("delete") => DeclaredRisk::Delete,
        // An MCP tool taking raw SQL (e.g. HubSpot `query_crm_data`) can be
        // classified per call exactly like an HTTP action (D42).
        Some("dynamic") => DeclaredRisk::Dynamic,
        Some(other) => {
            errors.push(ValidationIssue::new(
                "invalid_risk",
                format!(
                    "{} must be one of read/write/delete/dynamic (got {other:?})",
                    Ext::Risk.key()
                ),
                format!("{base}.{}", Ext::Risk.key()),
            ));
            return None;
        }
    };

    // Same split as an HTTP operation: `summary` titles the approval,
    // `description` is what the agent reads, and one alone serves as both.
    let summary = obj
        .get("summary")
        .and_then(Value::as_str)
        .map(str::to_string);
    let description = obj
        .get("description")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| summary.clone())
        .unwrap_or_default();
    let scope_param = match parse_scope_params(ext::get(obj, Pos::McpTool, Ext::ScopeParam), &base)
    {
        Ok(sp) => sp,
        Err(issue) => {
            errors.push(issue);
            return None;
        }
    };
    let disabled = obj
        .get("disabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let output_schema = obj.get("output_schema").cloned();

    // input_schema required when autodiscover=false; otherwise optional.
    let input_schema = obj.get("input_schema");
    if !autodiscover && input_schema.is_none() {
        errors.push(ValidationIssue::new(
            "mcp_invalid",
            format!("tool `{name}` missing `input_schema` (required when autodiscover=false)"),
            format!("{base}.input_schema"),
        ));
        return None;
    }
    let params = input_schema
        .map(|s| lower_input_schema(s, &base, errors))
        .unwrap_or_default();

    let disclose = parse_disclose(ext::get(obj, Pos::McpTool, Ext::Disclose), &base, errors);
    let redact = parse_redact(ext::get(obj, Pos::McpTool, Ext::Redact), &base, errors);
    let download = parse_download(ext::get(obj, Pos::McpTool, Ext::Download), &base, errors);
    let upload = parse_upload(ext::get(obj, Pos::McpTool, Ext::Upload), &base, errors);
    // A tool is one or the other. A tool that were both would be intercepted
    // *and* dispatched, and there is no sensible order for that: the
    // interception is what makes the action not reach the upstream at all.
    if download.is_some() && upload.is_some() {
        errors.push(ValidationIssue::new(
            "upload_malformed",
            "a tool declares either x-overslash-download or x-overslash-upload, not both: \
             an upload action is served by the gateway and never reaches the upstream tool, \
             so there is no result for a download block to point at",
            base.clone(),
        ));
        return None;
    }
    let timeout_ms = parse_timeout_ms(
        ext::get(obj, Pos::McpTool, Ext::TimeoutMs),
        Ext::TimeoutMs.key(),
        &base,
        errors,
    );
    // Nearest wins over the service-wide `info` default, so a tool may write
    // `false` to re-tighten. A discovered entry never authors the key, and
    // takes the default — which is the point: its `input_schema` is the one
    // nobody hand-checked.
    let additional_properties = parse_additional_properties(
        ext::get(obj, Pos::McpTool, Ext::AdditionalProperties),
        &base,
        errors,
    )
    .unwrap_or(default_additional_properties);
    // Nearest wins over the `info` default; a discovered tool takes the
    // default, so a service marked sensitive covers tools nobody listed.
    let sensitive =
        super::parse_sensitive(ext::get(obj, Pos::McpTool, Ext::Sensitive), &base, errors)
            .unwrap_or(default_sensitive);
    let wait_mode = parse_wait_mode(
        ext::get(obj, Pos::McpTool, Ext::WaitMode),
        Ext::WaitMode.key(),
        &base,
        errors,
    );
    let handoff_after_ms = parse_timeout_ms(
        ext::get(obj, Pos::McpTool, Ext::HandoffAfterMs),
        Ext::HandoffAfterMs.key(),
        &base,
        errors,
    );
    // `link` reads a whole next URL, and an MCP tool has only one of the two
    // places that URL can live. A tool result is a JSON-RPC envelope with no
    // response headers at all, so the header form would parse cleanly and then
    // find nothing to read — the silent no-op D67's lint exists to catch,
    // except one layer too deep for the lint to see, since the key *is* read at
    // this position. The body form has no such problem: `next_page` projects an
    // MCP result through `mcp_payload` before it walks a dotted path, exactly
    // as it does for a `cursor` spec's `from`, so `link` + `from` addresses the
    // tool's own payload and is allowed here.
    let pagination = parse_pagination(ext::get(obj, Pos::McpTool, Ext::Pagination), &base, errors)
        .filter(|spec| {
            if spec.next.style == NextStyle::Link && spec.next.from.is_none() {
                errors.push(ValidationIssue::new(
                    "pagination_invalid_style",
                    format!(
                        "{} style \"link\" reads the `Link` response header, and an MCP tool result has none — name the body path holding the next URL with `from` instead",
                        Ext::Pagination.key()
                    ),
                    format!("{base}.{}.next.style", Ext::Pagination.key()),
                ));
                return false;
            }
            true
        });

    let test = parse_test(ext::get(obj, Pos::McpTool, Ext::Test), &base, errors);
    let subactions = super::subactions::parse_subactions(
        ext::get(obj, Pos::McpTool, Ext::Subactions),
        risk,
        &base,
        errors,
    );

    // The upstream MCP tool name defaults to the action key, but may be
    // overridden with `mcp_tool` when the server's tool name isn't a valid
    // Overslash action key — e.g. a server naming its tools with dashes
    // (`some-list-tool`), which the action-key grammar `^[a-z][a-z0-9_]*$`
    // rejects: the key becomes `some_list_tool` and
    // `mcp_tool: some-list-tool` carries the real name upstream.
    let mcp_tool = obj
        .get("mcp_tool")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| name.to_string());

    Some(ServiceAction {
        description,
        summary,
        risk,
        timeout_ms,
        wait_mode,
        handoff_after_ms,
        pagination,
        params,
        scope_param,
        disclose,
        redact,
        mcp_tool: Some(mcp_tool),
        output_schema,
        disabled,
        download,
        upload,
        test,
        subactions,
        additional_properties,
        sensitive,
        // Everything else defaults — notably `request_body`, since MCP tool
        // calls are framed by the MCP client (which sets its own JSON-RPC
        // content type) and never routed through `resolve`.
        ..Default::default()
    })
}

/// Overlay a service instance's `discovered_tools` onto an already-compiled
/// [`ServiceDefinition`], in place.
///
/// Applied only where an instance is in scope (actions listing, the call/
/// validate resolver, and visibility-scoped search), so `ServiceDefinition`
/// stays a pure function of the template key everywhere else.
///
/// Precedence: **existing actions win** — a tool the template already declares
/// (authored `tools:` or template-level `discovered_tools`) is left untouched,
/// so authored `input_schema`/aliases/disclose remain authoritative. Instance-
/// discovered tools that the template does not declare are added. Malformed
/// discovered entries are skipped silently (they came from a live server, not
/// authored config, so there is no author to warn).
pub fn overlay_discovered_tools(def: &mut ServiceDefinition, discovered: &[Value]) {
    // The same `info` default the template's authored tools were compiled
    // with — see `ServiceDefinition::default_additional_properties`.
    let default_additional_properties = def.default_additional_properties;
    let default_sensitive = def.default_sensitive;
    for entry in discovered {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let Some(name) = obj.get("name").and_then(Value::as_str) else {
            continue;
        };
        if def.actions.contains_key(name) {
            // Authored / existing tool wins — don't overwrite.
            continue;
        }
        // Discovered tools come from a live tools/list, so autodiscover=true
        // semantics apply (input_schema optional). Errors are non-fatal here.
        let mut errors = Vec::new();
        if let Some(action) = lower_mcp_tool(
            name,
            obj,
            true,
            default_additional_properties,
            default_sensitive,
            &mut errors,
        ) {
            def.actions.insert(name.to_string(), action);
        }
    }
}

/// Lower a JSON-Schema `{type: object, properties: {...}, required: [...]}`
/// into the subset of `ActionParam` shape Overslash understands. Unsupported
/// constructs (oneOf, nested object properties) are silently ignored — they
/// remain in the raw `output_schema` / `input_schema` for agent consumption.
pub(crate) fn lower_input_schema(
    schema: &Value,
    base: &str,
    issues: &mut Vec<ValidationIssue>,
) -> HashMap<String, ActionParam> {
    let mut out = HashMap::new();
    let Some(obj) = schema.as_object() else {
        return out;
    };
    let required: Vec<&str> = obj
        .get("required")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let Some(props) = obj.get("properties").and_then(Value::as_object) else {
        return out;
    };
    for (name, pv) in props {
        let Some(po) = pv.as_object() else { continue };
        // Empty when no concrete `type` is declared (e.g. anyOf/oneOf/untyped)
        // — a sentinel that keeps runtime type checks from guessing "string"
        // and false-rejecting a param that legitimately accepts other types.
        let param_type = po
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let description = po
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let enum_values = po.get("enum").and_then(Value::as_array).map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        });
        let default = po.get("default").cloned();
        let content_media_type = lower_content_media_type(Some(po));
        let shape = lower_shape(Some(po), 0).map(Box::new);
        let aliases = parse_aliases(Some(po), name, Pos::McpToolProperty);
        let instance_config = parse_instance_config(Some(po), Pos::McpToolProperty);
        let promoted = parse_promoted(Some(po), Pos::McpToolProperty);
        let (sql_field, sql_database) = parse_sql_policy(Some(po), Pos::McpToolProperty);
        // MCP params carry resolvers too — an MCP resolver names a sibling
        // `risk: read` tool rather than a GET path, but the declaration and
        // the projection are the same shape the HTTP path parses.
        let resolve = ext::get(po, Pos::McpToolProperty, Ext::Resolve).and_then(|v| {
            parse_resolver(v, &format!("{base}.input_schema.properties.{name}"), issues)
        });
        out.insert(
            name.clone(),
            ActionParam {
                param_type,
                required: required.contains(&name.as_str()),
                description,
                enum_values,
                default,
                resolve,
                aliases,
                location: ParamLocation::Body,
                instance_config,
                promoted,
                sql_field,
                sql_database,
                content_media_type,
                shape,
                // Body properties of an HTTP operation only; see ext::READS.
                staged_upload: None,
            },
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn lower_input_schema_reads_param_aliases() {
        let schema = json!({
            "type": "object",
            "properties": {
                "recipient": { "type": "string", "x-overslash-aliases": ["to", "dest"] },
                "text": { "type": "string" }
            },
            "required": ["recipient"]
        });
        let params = lower_input_schema(&schema, "tools.t", &mut Vec::new());
        let mut aliases = params["recipient"].aliases.clone();
        aliases.sort();
        assert_eq!(aliases, vec!["dest".to_string(), "to".to_string()]);
        assert!(params["text"].aliases.is_empty());
    }

    fn lower(tool: Value) -> ServiceAction {
        let mut errors = Vec::new();
        let action = lower_mcp_tool(
            "t",
            tool.as_object().unwrap(),
            true,
            false,
            false,
            &mut errors,
        );
        assert!(errors.is_empty(), "{errors:?}");
        action.unwrap()
    }

    #[test]
    fn tool_summary_is_the_label_and_description_stays_for_the_agent() {
        let a = lower(json!({"summary": "List chats", "description": "Long agent text."}));
        assert_eq!(a.label_template(), "List chats");
        assert_eq!(a.description, "Long agent text.");
    }

    #[test]
    fn a_tool_authoring_one_text_uses_it_for_both() {
        let a = lower(json!({"summary": "List chats"}));
        assert_eq!(a.description, "List chats");
        let a = lower(json!({"description": "Lists chats."}));
        assert_eq!(a.summary, None);
        assert_eq!(a.label_template(), "Lists chats.");
    }
}

#[cfg(test)]
mod download_tests {
    use super::*;
    use serde_json::json;

    fn lower(tool: serde_json::Value) -> (Option<ServiceAction>, Vec<ValidationIssue>) {
        let mut errors = Vec::new();
        let action = lower_mcp_tool(
            "download_media",
            tool.as_object().unwrap(),
            true,
            false,
            false,
            &mut errors,
        );
        (action, errors)
    }

    #[test]
    fn download_block_lowers_onto_the_action() {
        let (action, errors) = lower(json!({
            "name": "download_media",
            "x-overslash-download": {
                "url": ".structured.media_path",
                "mime": ".structured.mime",
                "size": ".structured.size",
                "filename": ".structured.filename",
                "auth": "inherit"
            }
        }));
        assert!(errors.is_empty(), "{errors:?}");
        let d = action.unwrap().download.expect("download spec");
        assert_eq!(d.url, ".structured.media_path");
        assert_eq!(d.mime.as_deref(), Some(".structured.mime"));
        assert_eq!(d.auth, crate::types::DownloadAuth::Inherit);
    }

    #[test]
    fn auth_defaults_to_inherit_and_metadata_filters_are_optional() {
        let (action, errors) = lower(json!({
            "name": "download_media",
            "x-overslash-download": { "url": ".structured.href" }
        }));
        assert!(errors.is_empty(), "{errors:?}");
        let d = action.unwrap().download.expect("download spec");
        assert_eq!(d.auth, crate::types::DownloadAuth::Inherit);
        assert!(d.mime.is_none() && d.size.is_none() && d.filename.is_none());
    }

    #[test]
    fn a_block_without_url_is_an_error_not_a_partial_spec() {
        // A download with no location isn't a weaker download, it's nothing —
        // and silently dropping it would make `deliver: "url"` fail later with
        // a confusing "action declares no download" instead of here.
        let (_, errors) = lower(json!({
            "name": "download_media",
            "x-overslash-download": { "mime": ".structured.mime" }
        }));
        assert!(
            errors.iter().any(|e| e.code == "download_malformed"),
            "{errors:?}"
        );
    }

    #[test]
    fn unknown_auth_mode_is_rejected() {
        let (_, errors) = lower(json!({
            "name": "download_media",
            "x-overslash-download": { "url": ".x", "auth": "basic" }
        }));
        assert!(
            errors.iter().any(|e| e.code == "download_malformed"),
            "{errors:?}"
        );
    }

    #[test]
    fn absent_block_leaves_download_none() {
        let (action, errors) = lower(json!({ "name": "download_media" }));
        assert!(errors.is_empty());
        assert!(action.unwrap().download.is_none());
    }
}

#[cfg(test)]
mod auth_tests {
    use super::*;
    use serde_json::json;

    fn spec(auth: Value) -> Result<McpSpec, Vec<ValidationIssue>> {
        let root = json!({ "x-overslash-mcp": { "url": "https://gw.example/mcp", "auth": auth } });
        extract_mcp_spec(root.as_object().unwrap())
    }

    #[test]
    fn bearer_with_generate_and_gateway() {
        let s = spec(json!({
            "kind": "bearer",
            "generate": true,
            "release_tool": "session_close",
            "gateway": {
                "header": "X-Gateway-Key",
                "default_secret_name": "whatsapp_gateway_key",
                "optional": true
            }
        }))
        .unwrap();
        assert_eq!(
            s.auth,
            McpAuth::Bearer {
                secret_name: None,
                generate: true,
                release_tool: Some("session_close".into()),
                gateway: Some(McpGateway {
                    header: "X-Gateway-Key".into(),
                    default_secret_name: "whatsapp_gateway_key".into(),
                    optional: true,
                    platform_only: false,
                    platform: None,
                }),
                headers: Vec::new(),
            }
        );
    }

    #[test]
    fn secret_headers_name_a_slot_and_their_tools() {
        let s = spec(json!({
            "kind": "bearer",
            "gateway": { "header": "X-Gateway-Key", "default_secret_name": "k" },
            "headers": [{
                "header": "X-Telegram-Password",
                "secret": "telegram_2fa_password",
                "tools": ["pairing_start", "pairing_complete"]
            }]
        }))
        .unwrap();
        assert_eq!(
            s.auth.secret_headers(),
            &[McpSecretHeader {
                header: "X-Telegram-Password".into(),
                secret: "telegram_2fa_password".into(),
                tools: vec!["pairing_start".into(), "pairing_complete".into()],
                path: None,
            }]
        );
    }

    #[test]
    fn secret_headers_are_refused_when_malformed() {
        let ok = json!({ "header": "X-Pw", "secret": "pw", "tools": ["t"] });
        for (bad, why) in [
            (json!("X-Pw"), "not a list"),
            (json!([{ "secret": "pw", "tools": ["t"] }]), "no header"),
            (
                json!([{ "header": "Authorization", "secret": "pw", "tools": ["t"] }]),
                "reserved",
            ),
            (
                json!([{ "header": "X-Gateway-Key", "secret": "pw", "tools": ["t"] }]),
                "gateway's",
            ),
            (json!([ok.clone(), ok.clone()]), "twice"),
            (json!([{ "header": "X-Pw", "tools": ["t"] }]), "no secret"),
            (json!([{ "header": "X-Pw", "secret": "pw" }]), "no tools"),
            (
                json!([{ "header": "X-Pw", "secret": "pw", "tools": [] }]),
                "empty tools",
            ),
            (
                json!([{ "header": "X-Pw", "secret": "pw", "tools": [1] }]),
                "tool not a name",
            ),
            (
                json!([{ "header": "X-Pw", "secret": "pw", "tools": ["t"], "path": "org/x" }]),
                "authored path",
            ),
        ] {
            let r = spec(json!({
                "kind": "bearer",
                "gateway": { "header": "X-Gateway-Key", "default_secret_name": "k" },
                "headers": bad,
            }));
            assert!(r.is_err(), "accepted: {why}");
        }
    }

    #[test]
    fn plain_bearer_is_unchanged() {
        let s = spec(json!({ "kind": "bearer", "secret_name": "t" })).unwrap();
        assert_eq!(s.auth, McpAuth::bearer(Some("t".into())));
    }

    #[test]
    fn gateway_may_not_take_the_bearers_header() {
        let errs = spec(json!({
            "kind": "bearer",
            "gateway": { "header": "authorization", "default_secret_name": "k" }
        }))
        .unwrap_err();
        assert!(errs[0].message.contains("reserved"), "{errs:?}");
    }

    #[test]
    fn gateway_may_not_take_the_iam_token_header() {
        let errs = spec(json!({
            "kind": "bearer",
            "gateway": { "header": "X-Serverless-Authorization", "default_secret_name": "k" }
        }))
        .unwrap_err();
        assert!(errs[0].message.contains("reserved"), "{errs:?}");
    }

    #[test]
    fn gateway_needs_a_header_and_a_name() {
        for gw in [
            json!({ "default_secret_name": "k" }),
            json!({ "header": "X Bad", "default_secret_name": "k" }),
            json!({ "header": "X-Key" }),
            json!({ "header": "X-Key", "default_secret_name": "k", "optional": "yes" }),
            json!("X-Key"),
        ] {
            assert!(
                spec(json!({ "kind": "bearer", "gateway": gw.clone() })).is_err(),
                "accepted {gw}"
            );
        }
    }

    #[test]
    fn release_tool_needs_generate() {
        assert!(spec(json!({ "kind": "bearer", "release_tool": "session_close" })).is_err());
        assert!(spec(json!({ "kind": "bearer", "generate": true, "release_tool": 7 })).is_err());
        assert!(spec(json!({ "kind": "bearer", "generate": true, "release_tool": " " })).is_err());
    }

    #[test]
    fn authored_platform_is_ignored() {
        let s = spec(json!({
            "kind": "bearer",
            "gateway": { "header": "X-Key", "default_secret_name": "k", "platform": "whatsapp" }
        }))
        .unwrap();
        let McpAuth::Bearer {
            gateway: Some(g), ..
        } = s.auth
        else {
            panic!()
        };
        assert_eq!(
            g.platform, None,
            "only the resolver may admit the platform rung"
        );
    }

    #[test]
    fn generate_must_be_a_boolean() {
        assert!(spec(json!({ "kind": "bearer", "generate": "true" })).is_err());
    }

    #[test]
    fn authored_platform_only_is_ignored() {
        let s = spec(json!({
            "kind": "bearer",
            "gateway": { "header": "X-Key", "default_secret_name": "k", "platform_only": true }
        }))
        .unwrap();
        let McpAuth::Bearer {
            gateway: Some(g), ..
        } = s.auth
        else {
            panic!("expected a gateway")
        };
        assert!(!g.platform_only, "only the resolver may set platform_only");
    }
}
