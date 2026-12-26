use std::collections::BTreeMap;

use crate::template_validation::Issues;
use crate::types::{DeclaredRisk, McpAuth, Runtime, ServiceDefinition};

use super::action::is_valid_action_key;

// --- mcp-runtime congruence -------------------------------------------------

pub(super) fn check_mcp(def: &ServiceDefinition, issues: &mut Issues) {
    match def.runtime {
        Runtime::Http => {
            if def.mcp.is_some() {
                issues.err(
                    "mcp_misplaced",
                    "`mcp` block is only valid when runtime=`mcp`",
                    "mcp",
                );
            }
            for (k, a) in &def.actions {
                if a.mcp_tool.is_some() {
                    issues.err(
                        "mcp_misplaced",
                        "mcp_tool set on an Http-runtime action",
                        format!("actions.{k}.mcp_tool"),
                    );
                }
            }
        }
        Runtime::Mcp => {
            let Some(mcp) = def.mcp.as_ref() else {
                issues.err(
                    "mcp_missing",
                    "runtime=`mcp` but `mcp` block is absent",
                    "mcp",
                );
                return;
            };
            // url is optional — absent means the service instance must supply one.
            // When present, validate scheme (format already checked in extract.rs;
            // this guard catches templates loaded from DB that may have bypassed it).
            if let Some(url) = &mcp.url
                && !url.starts_with("https://")
                && !url.starts_with("http://")
            {
                issues.err(
                    "mcp_invalid",
                    "mcp.url must begin with http:// or https://",
                    "mcp.url",
                );
            }
            // secret_name is optional — absent means the service instance must supply one.
            match &mcp.auth {
                McpAuth::None => {}
                McpAuth::Bearer { .. } => {}
                McpAuth::OAuth { provider, .. } => {
                    if provider.trim().is_empty() {
                        issues.err(
                            "mcp_invalid",
                            "mcp.auth.provider must be non-empty when kind is `oauth`",
                            "mcp.auth.provider",
                        );
                    }
                }
            }
            if !def.hosts.is_empty() {
                issues.err(
                    "mcp_misplaced",
                    "`hosts` must be empty for mcp-runtime templates (MCP uses mcp.url)",
                    "hosts",
                );
            }
            if !def.auth.is_empty() {
                issues.err(
                    "mcp_misplaced",
                    "HTTP-style `auth` entries are not used for mcp-runtime templates — put auth under mcp.auth",
                    "auth",
                );
            }
            for (k, a) in &def.actions {
                if !a.method.is_empty() || !a.path.is_empty() {
                    issues.err(
                        "mcp_misplaced",
                        "mcp-runtime actions must not carry HTTP method/path",
                        format!("actions.{k}"),
                    );
                }
                if a.mcp_tool.is_none() {
                    issues.err(
                        "mcp_missing",
                        "mcp-runtime action must carry mcp_tool",
                        format!("actions.{k}.mcp_tool"),
                    );
                }
            }
            check_shared_permissions(def, issues);
        }
        // Platform runtime has no mcp block — check_platform_action enforces
        // platform-specific invariants; nothing to do here.
        Runtime::Platform => {}
    }
}

/// `permission` on MCP tools: one key covering several tools.
///
/// A grant on the key is a grant on every tool under it, so a reader of the
/// approval must not be surprised by what it includes: the tools carry one
/// risk, and the key is never another tool's own name.
fn check_shared_permissions(def: &ServiceDefinition, issues: &mut Issues) {
    let mut risks: BTreeMap<&str, (&str, DeclaredRisk)> = BTreeMap::new();
    let mut keys: Vec<&String> = def.actions.keys().collect();
    keys.sort();
    for key in keys {
        let action = &def.actions[key];
        let Some(perm) = action.permission.as_deref() else {
            continue;
        };
        let path = format!("actions.{key}.permission");
        if !is_valid_action_key(perm) {
            issues.err(
                "invalid_permission_key",
                format!("permission {perm:?} must match ^[a-z][a-z0-9_]*$"),
                path,
            );
            continue;
        }
        if def.actions.contains_key(perm) {
            issues.err(
                "permission_shadows_action",
                format!(
                    "permission {perm:?} is also a tool on this service, so a grant on that \
                     tool would cover this one; pick a name no tool uses"
                ),
                path,
            );
            continue;
        }
        if action.subactions.is_some() || action.risk == DeclaredRisk::Dynamic {
            issues.err(
                "permission_not_supported",
                "permission cannot be combined with subactions or `risk: dynamic`, which \
                 derive narrower keys from the tool's own name",
                path,
            );
            continue;
        }
        let (first, risk) = *risks.entry(perm).or_insert((key, action.risk));
        if risk != action.risk {
            issues.err(
                "permission_mixed_risk",
                format!(
                    "tools sharing permission {perm:?} must declare the same risk, but \
                     {key:?} differs from {first:?}"
                ),
                path,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::template_validation::core::tests::{minimal_mcp, minimal_valid, run};
    use crate::types::{DeclaredRisk, McpAuth, Risk, SecretSource, ServiceAuth, TokenInjection};

    // ── MCP runtime validation ────────────────────────────────────────

    #[test]
    fn mcp_happy_path_valid() {
        let d = minimal_mcp(McpAuth::bearer(Some("tok".into())));
        let r = run(&d);
        assert!(r.valid, "errors: {:?}", r.errors);
    }

    #[test]
    fn mcp_bearer_without_secret_name_is_valid() {
        // secret_name absent means the service instance must supply one.
        let d = minimal_mcp(McpAuth::bearer(None));
        let r = run(&d);
        assert!(r.valid, "errors: {:?}", r.errors);
    }

    #[test]
    fn mcp_without_url_is_valid() {
        // url absent means the service instance must supply one.
        let mut d = minimal_mcp(McpAuth::None);
        d.mcp.as_mut().unwrap().url = None;
        let r = run(&d);
        assert!(r.valid, "errors: {:?}", r.errors);
    }

    #[test]
    fn mcp_requires_spec() {
        let mut d = minimal_mcp(McpAuth::None);
        d.mcp = None;
        let r = run(&d);
        assert!(r.errors.iter().any(|e| e.code == "mcp_missing"));
    }

    #[test]
    fn mcp_rejects_hosts() {
        let mut d = minimal_mcp(McpAuth::None);
        d.hosts = vec!["example.com".into()];
        let r = run(&d);
        assert!(
            r.errors
                .iter()
                .any(|e| e.code == "mcp_misplaced" && e.path == "hosts")
        );
    }

    #[test]
    fn mcp_rejects_http_auth() {
        let mut d = minimal_mcp(McpAuth::None);
        d.auth = vec![ServiceAuth::Secret {
            template: None,
            slots: Vec::new(),
            config_keys: Vec::new(),
            scheme: String::new(),
            label: String::new(),
            description: String::new(),
            default_secret_name: "k".into(),
            injection: TokenInjection {
                inject_as: "header".into(),
                header_name: Some("Authorization".into()),
                query_param: None,
                prefix: None,
            },
            secret_source: SecretSource::Instance,
            optional: false,
        }];
        let r = run(&d);
        assert!(
            r.errors
                .iter()
                .any(|e| e.code == "mcp_misplaced" && e.path == "auth")
        );
    }

    #[test]
    fn mcp_rejects_http_action_shape() {
        let mut d = minimal_mcp(McpAuth::None);
        let a = d.actions.get_mut("search").unwrap();
        a.method = "GET".into();
        a.path = "/x".into();
        let r = run(&d);
        assert!(
            r.errors
                .iter()
                .any(|e| e.code == "mcp_misplaced" && e.path.starts_with("actions.search"))
        );
    }

    #[test]
    fn mcp_requires_mcp_tool_on_actions() {
        let mut d = minimal_mcp(McpAuth::None);
        d.actions.get_mut("search").unwrap().mcp_tool = None;
        let r = run(&d);
        assert!(r.errors.iter().any(|e| e.code == "mcp_missing"));
    }

    #[test]
    fn mcp_invalid_url_scheme_rejected() {
        let mut d = minimal_mcp(McpAuth::None);
        d.mcp.as_mut().unwrap().url = Some("mcp.example.com".into());
        let r = run(&d);
        assert!(r.errors.iter().any(|e| e.code == "mcp_invalid"));
    }

    #[test]
    fn http_runtime_rejects_stray_mcp_block() {
        use crate::types::McpSpec;
        let mut d = minimal_valid();
        d.mcp = Some(McpSpec {
            url: Some("https://x".into()),
            auth: McpAuth::None,
            autodiscover: true,
        });
        let r = run(&d);
        assert!(
            r.errors
                .iter()
                .any(|e| e.code == "mcp_misplaced" && e.path == "mcp")
        );
    }

    // ── Shared permission keys ────────────────────────────────────────

    /// `search` plus a second tool, both under `permission: lookup`.
    fn sharing() -> crate::types::ServiceDefinition {
        let mut d = minimal_mcp(McpAuth::None);
        let search = d.actions.get_mut("search").unwrap();
        search.permission = Some("lookup".into());
        let mut fetch = search.clone();
        fetch.mcp_tool = Some("fetch".into());
        d.actions.insert("fetch".into(), fetch);
        d
    }

    #[test]
    fn tools_may_share_a_permission() {
        let r = run(&sharing());
        assert!(r.valid, "errors: {:?}", r.errors);
    }

    #[test]
    fn a_shared_permission_is_refused_when_it_would_widen_a_grant() {
        type Edit = fn(&mut crate::types::ServiceDefinition);
        let cases: [(&str, Edit); 4] = [
            ("permission_mixed_risk", |d| {
                d.actions.get_mut("fetch").unwrap().risk = Risk::Delete.into();
            }),
            ("permission_shadows_action", |d| {
                d.actions.get_mut("fetch").unwrap().permission = Some("search".into());
            }),
            ("permission_not_supported", |d| {
                d.actions.get_mut("fetch").unwrap().risk = DeclaredRisk::Dynamic;
            }),
            ("invalid_permission_key", |d| {
                d.actions.get_mut("fetch").unwrap().permission = Some("look:up".into());
            }),
        ];
        for (code, edit) in cases {
            let mut d = sharing();
            edit(&mut d);
            let r = run(&d);
            assert!(
                r.errors.iter().any(|e| e.code == code),
                "{code}: {:?}",
                r.errors
            );
        }
    }
}
