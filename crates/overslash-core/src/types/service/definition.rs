use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::service_icon::ServiceIcon;

use super::action::ServiceAction;
use super::auth::{AuthMode, ConfigVar, SecretSlot, ServiceAuth};

/// The key of the implicit mode a template that declares none still has.
pub const DEFAULT_AUTH_MODE: &str = "default";

/// A mode key that names nothing this template declares, carrying the keys
/// that would have worked.
#[derive(Debug, Clone)]
pub struct UnknownAuthMode {
    pub requested: String,
    pub available: Vec<String>,
}

impl std::fmt::Display for UnknownAuthMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "unknown auth_mode `{}`; this template accepts {}",
            self.requested,
            self.available.join(", ")
        )
    }
}

/// The `securitySchemes` key an auth entry was compiled from, for both
/// variants.
fn auth_scheme(auth: &ServiceAuth) -> &str {
    match auth {
        ServiceAuth::OAuth { scheme, .. } | ServiceAuth::Secret { scheme, .. } => scheme,
    }
}

/// Execution runtime for a service definition.
///
/// - `Http` (default): actions are OpenAPI operations invoked by the HTTP executor.
/// - `Mcp`: actions are tools on an external MCP server (Streamable HTTP, JSON-RPC 2.0).
/// - `Platform`: actions are dispatched in-process to registered Rust handlers.
///   Used by the `overslash` meta-service so agents can manage templates, secrets,
///   etc. through the same Mode-C permission/approval graph as external services.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Runtime {
    #[default]
    Http,
    Mcp,
    Platform,
}

impl Runtime {
    pub fn is_default(&self) -> bool {
        matches!(self, Runtime::Http)
    }
}

fn default_true() -> bool {
    true
}

/// A service definition — describes an external API, its auth methods, and available actions.
/// Also referred to as a "service template" (the blueprint from which service instances are created).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceDefinition {
    pub key: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// `info.summary` — a one-line tagline for UI catalogs (at most
    /// [`SUMMARY_MAX_CHARS`](crate::openapi::SUMMARY_MAX_CHARS) chars).
    /// Agents keep `description`; this is never put on `/v1/search` or MCP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    pub hosts: Vec<String>,
    /// `servers[0].x-overslash-promoted`: the instance form shows the endpoint
    /// URL in its main section instead of behind "Show more options". Every
    /// template's endpoint can be overridden per instance; this only decides
    /// how prominently the form offers it (Langfuse's region, say).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub url_promoted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Catalog visibility (`x-overslash-hidden`). Hidden templates are
    /// omitted from agent-facing list/search surfaces (MCP discovery,
    /// `/v1/search`, embeddings) but stay reachable by key and instantiable;
    /// dashboard surfaces show them flagged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hidden: bool,
    /// Catalog icon (`info.x-overslash-icon`). Usually implicit: a template
    /// whose key matches a shipped asset gets `builtin:<key>` without
    /// declaring anything. Resolved to an absolute URL at the API boundary —
    /// never rendered from this value directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<ServiceIcon>,
    #[serde(default)]
    pub auth: Vec<ServiceAuth>,
    /// Credential slots this template needs, declared once
    /// (`components.x-overslash-secrets`) and referenced by the auth entries'
    /// templates. One slot is one vault secret the operator binds; a slot may
    /// feed several injections.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<SecretSlot>,
    /// Non-secret per-instance inputs a credential template may read alongside
    /// its secrets (`components.x-overslash-config`). Declared here, stored in
    /// the instance's `config` jsonb next to the instance-config *param* pins,
    /// and never vaulted — see [`ConfigVar`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config: Vec<ConfigVar>,
    /// The alternative credential kinds this template accepts
    /// (`components.x-overslash-auth-modes`), of which an instance picks one
    /// at creation and records on `service_instances.auth_mode`.
    ///
    /// Empty — the overwhelmingly common case — means no alternation: every
    /// entry in `auth` applies at once. Read it through
    /// [`ServiceDefinition::auth_modes`], which synthesizes that implicit mode
    /// so callers need not special-case it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declared_auth_modes: Vec<AuthMode>,
    #[serde(default)]
    pub actions: HashMap<String, ServiceAction>,
    /// `info.x-overslash-default_timeout_ms`: the timeout every action of this
    /// service inherits unless it declares its own. The one-line answer to
    /// "this whole upstream is slow" — a per-action value
    /// ([`ServiceAction::timeout_ms`]) still wins, and the org and deployment
    /// maxima still clamp the result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_timeout_ms: Option<u64>,
    /// `info.x-overslash-additional-properties`: the service-wide default for
    /// [`ServiceAction::additional_properties`].
    ///
    /// Already folded into every action this template compiled, so the runtime
    /// never reads it — the per-action field is the single source at call
    /// time. It is carried here for the one path that lowers an action *after*
    /// compile: `overlay_discovered_tools`, which adds tools from a live
    /// `tools/list` at instance scope. Without it, a service that relaxed
    /// globally would relax every authored tool and none of the discovered
    /// ones — the wrong way round, since a discovered tool's `input_schema` is
    /// exactly the one nobody hand-checked.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default_additional_properties: bool,
    /// `info.x-overslash-sensitive`: the service-wide default for
    /// [`ServiceAction::sensitive`]. Folded into every compiled action like
    /// `default_additional_properties`, and carried for the same reason — so
    /// `overlay_discovered_tools` can mark a WhatsApp tool the template never
    /// listed as sensitive too. A discovered tool is exactly the one nobody
    /// classified, so it inherits the service's stance rather than `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default_sensitive: bool,
    /// Execution runtime. Defaults to `Http` for backwards compat with every
    /// existing template. MCP templates set this to `Mcp` and populate `mcp`.
    #[serde(default, skip_serializing_if = "Runtime::is_default")]
    pub runtime: Runtime,
    /// MCP-specific config. Present iff `runtime == Mcp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<McpSpec>,
    /// Defaults an org layer supplies for the per-instance override surface
    /// (endpoint URL + `instance_config` pins). Only ever set by the fold —
    /// a shipped template expresses its defaults through `servers:` and param
    /// `default:` instead, so the compile path always leaves this `None`.
    ///
    /// An instance that sets the corresponding field still wins; see
    /// [`crate::service_layer::InstanceDefaults`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_defaults: Option<crate::service_layer::InstanceDefaults>,
}

/// MCP external-server configuration. Lives inside a `ServiceDefinition` when
/// `runtime == Mcp`. All per-tool shape lives on `ServiceAction` (one action
/// per tool) — this struct only carries transport + auth + discovery config.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpSpec {
    /// Streamable HTTP endpoint (MCP 2025-06-18). JSON-RPC 2.0 POST target.
    /// `None` means the template has no default URL; the service instance must
    /// supply one via its `url` field at creation time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// How to authenticate to the MCP server.
    pub auth: McpAuth,
    /// When `true` (default), saving the template triggers `tools/list` and
    /// caches the result; the compile step merges discovered tools with any
    /// authored `tools:` overrides. When `false`, the tool set is pinned to
    /// what the YAML declares and every tool must carry `input_schema`.
    #[serde(default = "default_true")]
    pub autodiscover: bool,
}

/// How Overslash authenticates outbound to an MCP server.
///
/// The tagged-enum shape is forward-compatible: adding future variants
/// (`header`, `headers`, `oauth`) is a pure addition that does not break
/// existing serialized templates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum McpAuth {
    /// No auth — public or internal MCP servers.
    None,
    /// `Authorization: Bearer <secret>`. The secret is resolved at call time
    /// from the Overslash vault by name (org or user scope, versioned).
    /// `secret_name: None` means the template has no default; the service
    /// instance must supply one via its `secret_name` field at creation time.
    Bearer {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret_name: Option<String>,
        /// Mint the bearer instead of asking for it. An instance created with
        /// no `secret_name` and no endpoint of its own (it uses the template's
        /// `url`) gets a fresh random token, written to the owner's vault and
        /// bound as its secret. Meant for a shared multi-tenant server that
        /// creates a session the first time it sees a new token — the
        /// platform-hosted WhatsApp/Telegram gateways (hosted-runtimes.md,
        /// Phase 0). An instance that names its own `url` is talking to its
        /// owner's own server and must still bring that server's token.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        generate: bool,
        /// With `generate`: the tool Overslash calls, with no arguments, to
        /// close the tenant's session upstream when the instance that minted
        /// the token is deleted (whatsapp-mcp-docker's `session_close`). The
        /// gateway would otherwise keep the session — a linked phone and its
        /// message cache — until its own idle sweep, if it has one. Best-effort:
        /// a failure is logged and never blocks the delete.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        release_tool: Option<String>,
        /// A second, deployment-level key sent beside the bearer — the outer
        /// key of a multi-tenant gateway. See [`McpGateway`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gateway: Option<McpGateway>,
        /// Per-instance credentials sent as their own header, only on the
        /// tools that need them (the Telegram gateway's 2FA password on its
        /// pairing tools). See [`McpSecretHeader`].
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        headers: Vec<McpSecretHeader>,
    },
    /// `Authorization: Bearer <token>`, where the token is a live OAuth access
    /// token resolved at call time from the caller's connection for `provider`
    /// (refreshed via the standard grant, using the org/BYOC OAuth client).
    /// Mirrors HTTP-runtime `ServiceAuth::OAuth` but for MCP servers that sit
    /// behind OAuth (e.g. HubSpot's remote MCP). `scopes` is the superset the
    /// service may request at connect time.
    #[serde(rename = "oauth")]
    OAuth {
        provider: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        scopes: Vec<String>,
    },
}

/// The gateway key of a shared multi-tenant MCP server: one key for the whole
/// deployment, in its own header, next to the per-instance bearer that picks
/// the tenant. The MCP twin of `email.yaml`'s `gateway` scheme.
///
/// Resolved like an org-source credential slot: the owner's own copy of
/// `default_secret_name`, then the org vault (only where the org tier of the
/// template points — `OrgVaultGate`), then the platform credential for that
/// name, which is pinned to its own host (D39). With nothing found the header
/// is omitted when `optional`, so a self-hosted single-tenant server that
/// expects only the bearer keeps working unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpGateway {
    /// Header the key rides in, sent verbatim (no `Bearer ` prefix).
    pub header: String,
    /// Vault name the key is looked up under. On a *resolved* auth (the copy
    /// `resolve_effective_mcp` hands the executor) this holds the qualified
    /// secret path instead, exactly as `secret_name` does.
    pub default_secret_name: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub optional: bool,
    /// Resolved copies only, never authored (the extractor does not read it):
    /// the org vault was not admitted for this call, so only the platform
    /// credential may fill the qualified `default_secret_name`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub platform_only: bool,
    /// Resolved copies only, never authored: the shipped template the
    /// platform credential was admitted for on this call
    /// (`platform_gate::admit`). `None` means the platform rung is closed —
    /// the key can come only from the vault, or not at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
}

/// A per-instance credential an MCP template sends in its own header, on
/// named tools only (`x-overslash-mcp.auth.headers[]`).
///
/// The value comes from the credential slot `secret` declares under
/// `components.x-overslash-secrets`, bound per instance through the
/// instance's `credentials` map like an HTTP template's slots. It is always
/// optional: with nothing bound the header is simply not sent. It never
/// rides a tool's arguments, so approvals, audit and the agent see none of
/// it — only the resolved vault path is carried with a call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpSecretHeader {
    /// Header the value rides in, sent verbatim.
    pub header: String,
    /// The `x-overslash-secrets` slot key the value is bound under.
    pub secret: String,
    /// The tools (MCP tool names) the header is sent on. Never empty.
    pub tools: Vec<String>,
    /// Resolved copies only, never authored: the qualified vault path the
    /// instance binds `secret` to. A resolved copy with no binding is dropped
    /// instead, so `None` never reaches the executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

impl McpAuth {
    /// A plain bearer: no minting, no gateway key.
    pub fn bearer(secret_name: Option<String>) -> Self {
        Self::Bearer {
            secret_name,
            generate: false,
            release_tool: None,
            gateway: None,
            headers: Vec::new(),
        }
    }

    /// The per-tool secret headers a bearer template declares.
    pub fn secret_headers(&self) -> &[McpSecretHeader] {
        match self {
            Self::Bearer { headers, .. } => headers,
            _ => &[],
        }
    }
}

impl ServiceDefinition {
    /// The base URL an instance that sets no `url` of its own (and inherits
    /// none from an org layer) sends to: the first `servers[]` host, as
    /// `https://` unless it names a scheme. `None` for a host-less template.
    ///
    /// The executor's fallback and the default the dashboard shows are both
    /// this, so the form can never advertise a different URL than calls use.
    pub fn default_base_url(&self) -> Option<String> {
        let host = self.hosts.first()?;
        Some(if host.contains("://") {
            host.clone()
        } else {
            format!("https://{host}")
        })
    }

    /// The config key whose per-instance value names the account this instance
    /// speaks for, if the template declares one (`identity: true` on a
    /// `components.x-overslash-config` entry).
    ///
    /// Discovery reads the instance's `config` at this key and surfaces it as
    /// `account_email`, which is what lets several secret-based instances of
    /// one template be told apart. Deterministic when a template mistakenly
    /// marks more than one: keys are sorted at parse time, so the first wins.
    pub fn identity_config_key(&self) -> Option<&str> {
        self.config
            .iter()
            .find(|c| c.identity)
            .map(|c| c.key.as_str())
    }

    /// The credential slots one secret-backed auth entry reads, paired with
    /// their declarations — the single place the implicit-slot rule lives.
    ///
    /// A slot declared under `components.x-overslash-secrets` uses that
    /// declaration. A slot with no declaration is the scheme's implicit
    /// self-named slot and inherits the scheme's own label, description,
    /// default secret name, source and optionality. That is how a
    /// single-secret template declares no secrets block at all — and why a
    /// definition rebuilt without one (parts-based CRUD) still resolves.
    ///
    /// Returns empty for OAuth entries, which carry no vault secret.
    pub fn slots_for(&self, auth: &ServiceAuth) -> Vec<SecretSlot> {
        let ServiceAuth::Secret {
            scheme,
            label,
            description,
            default_secret_name,
            slots,
            secret_source,
            optional,
            ..
        } = auth
        else {
            return Vec::new();
        };

        // A definition from before credential slots existed carries no
        // `slots`; its one secret is the scheme's own.
        let keys: Vec<&String> = if slots.is_empty() {
            vec![scheme]
        } else {
            slots.iter().collect()
        };

        keys.into_iter()
            .map(|key| match self.secrets.iter().find(|s| &s.key == key) {
                Some(declared) => declared.clone(),
                None => SecretSlot {
                    key: key.clone(),
                    label: label.clone(),
                    description: description.clone(),
                    default_secret_name: default_secret_name.clone(),
                    source: *secret_source,
                    optional: *optional,
                },
            })
            .collect()
    }

    /// The non-secret config vars one auth entry's template reads, paired with
    /// their declarations.
    ///
    /// Unlike [`Self::slots_for`] there is no implicit-var rule: a config key
    /// only exists because `components.x-overslash-config` declares it, which
    /// is what extraction checks. A key with no declaration here can only come
    /// from stored data that has drifted from its template, and is dropped
    /// rather than invented — resolution then treats the scheme as unresolved
    /// instead of rendering a credential from a value nobody declared.
    pub fn config_for(&self, auth: &ServiceAuth) -> Vec<ConfigVar> {
        let ServiceAuth::Secret { config_keys, .. } = auth else {
            return Vec::new();
        };
        config_keys
            .iter()
            .filter_map(|key| self.config.iter().find(|c| &c.key == key).cloned())
            .collect()
    }

    /// Every credential slot the template needs, deduped, in `auth` order.
    /// The set the dashboard renders and an instance binds.
    ///
    /// Template-wide: on a template declaring alternative auth modes this spans
    /// *all* of them, so an instance-facing caller wants
    /// [`Self::all_slots_for_mode`] instead.
    pub fn all_slots(&self) -> Vec<SecretSlot> {
        let mut out: Vec<SecretSlot> = Vec::new();
        for auth in &self.auth {
            for slot in self.slots_for(auth) {
                if !out.iter().any(|s| s.key == slot.key) {
                    out.push(slot);
                }
            }
        }
        out
    }

    /// The credential slots an MCP template's per-tool secret headers read
    /// (`x-overslash-mcp.auth.headers[].secret`), as declared under
    /// `components.x-overslash-secrets`.
    ///
    /// Deliberately *not* part of [`Self::all_slots`]: everything that reads
    /// that set treats a sole instance-source slot as the alias of the
    /// legacy scalar `secret_name`, which on an MCP template is the bearer.
    /// These slots are bound through `credentials` only.
    pub fn mcp_header_slots(&self) -> Vec<SecretSlot> {
        let Some(mcp) = self.mcp.as_ref() else {
            return Vec::new();
        };
        let mut out: Vec<SecretSlot> = Vec::new();
        for h in mcp.auth.secret_headers() {
            if out.iter().any(|s| s.key == h.secret) {
                continue;
            }
            if let Some(slot) = self.secrets.iter().find(|s| s.key == h.secret) {
                out.push(slot.clone());
            }
        }
        out
    }

    /// The alternative credential kinds this template accepts.
    ///
    /// A template that declares none still has exactly one mode — the implicit
    /// one holding every scheme, which is the pre-existing "all of these
    /// together" reading. Synthesizing it here rather than returning empty is
    /// what lets every caller treat "no modes" and "one mode" alike.
    pub fn auth_modes(&self) -> Vec<AuthMode> {
        if !self.declared_auth_modes.is_empty() {
            return self.declared_auth_modes.clone();
        }
        vec![AuthMode {
            key: DEFAULT_AUTH_MODE.to_string(),
            label: String::new(),
            description: String::new(),
            schemes: self
                .auth
                .iter()
                .map(|a| auth_scheme(a).to_string())
                .collect(),
            default: true,
        }]
    }

    /// The mode a create that names none resolves to: the one marked
    /// `default: true`, else the first declared.
    pub fn default_auth_mode(&self) -> String {
        let modes = self.auth_modes();
        modes
            .iter()
            .find(|m| m.default)
            .or_else(|| modes.first())
            .map(|m| m.key.clone())
            .unwrap_or_else(|| DEFAULT_AUTH_MODE.to_string())
    }

    /// Resolve a requested mode key against this template.
    ///
    /// `None` means "whatever the template defaults to" and always succeeds.
    /// A named mode this template does not declare is an error carrying the
    /// valid keys, because the only useful thing to tell a caller that picked
    /// a mode wrongly is which ones exist.
    pub fn resolve_auth_mode(&self, requested: Option<&str>) -> Result<AuthMode, UnknownAuthMode> {
        let modes = self.auth_modes();
        let Some(want) = requested.map(str::trim).filter(|s| !s.is_empty()) else {
            let default = self.default_auth_mode();
            return Ok(modes
                .into_iter()
                .find(|m| m.key == default)
                .expect("default_auth_mode names a mode auth_modes returned"));
        };
        modes
            .iter()
            .find(|m| m.key == want)
            .cloned()
            .ok_or_else(|| UnknownAuthMode {
                requested: want.to_string(),
                available: modes.into_iter().map(|m| m.key).collect(),
            })
    }

    /// The auth entries active under one mode.
    ///
    /// An instance authenticates with these and nothing else — which is what
    /// makes "OAuth **or** a token" real rather than "whichever happens to be
    /// bound". A stored definition predating auth modes carries no `scheme` on
    /// its OAuth entry; such a template declares no modes either, so the
    /// implicit mode returns every entry and the empty key is never consulted.
    pub fn auth_for_mode(&self, mode: Option<&str>) -> Vec<&ServiceAuth> {
        if self.declared_auth_modes.is_empty() {
            return self.auth.iter().collect();
        }
        let Ok(resolved) = self.resolve_auth_mode(mode) else {
            // An instance pinned to a mode the template has since dropped
            // authenticates with nothing, rather than silently falling back to
            // a credential its operator never chose.
            return Vec::new();
        };
        self.auth
            .iter()
            .filter(|a| resolved.schemes.iter().any(|s| s == auth_scheme(a)))
            .collect()
    }

    /// [`Self::all_slots`] narrowed to one mode: the slots this instance must
    /// actually bind.
    pub fn all_slots_for_mode(&self, mode: Option<&str>) -> Vec<SecretSlot> {
        let mut out: Vec<SecretSlot> = Vec::new();
        for auth in self.auth_for_mode(mode) {
            for slot in self.slots_for(auth) {
                if !out.iter().any(|s| s.key == slot.key) {
                    out.push(slot);
                }
            }
        }
        out
    }

    /// The OAuth provider one mode authenticates through, if it has one.
    /// `None` is the whole point of a token mode: no connection is wanted, so
    /// none should be minted, demanded, or fallen back to.
    pub fn oauth_provider_for_mode(&self, mode: Option<&str>) -> Option<&str> {
        self.auth_for_mode(mode).into_iter().find_map(|a| match a {
            ServiceAuth::OAuth { provider, .. } => Some(provider.as_str()),
            ServiceAuth::Secret { .. } => None,
        })
    }

    /// The action this template nominates as its credential probe — what the
    /// dashboard's "Test service" button calls.
    ///
    /// Template validation guarantees at most one, so the `min_by_key` here is
    /// a tiebreak that should never fire; it is a stable pick rather than
    /// `HashMap` iteration order for the case where a template predating that
    /// rule is read out of the database.
    pub fn test_action(&self) -> Option<(&str, &ServiceAction)> {
        self.actions
            .iter()
            .filter(|(_, a)| a.test.is_some() && !a.disabled)
            .min_by_key(|(key, _)| *key)
            .map(|(key, action)| (key.as_str(), action))
    }
}

/// Alias: a service template is the same as a service definition.
pub type ServiceTemplate = ServiceDefinition;

/// Which tier a template belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TemplateTier {
    Global,
    Org,
    User,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Risk;

    // ── Runtime types ─────────────────────────────────────────────────

    #[test]
    fn runtime_default_is_http() {
        assert_eq!(Runtime::default(), Runtime::Http);
        assert!(Runtime::Http.is_default());
        assert!(!Runtime::Mcp.is_default());
        assert!(!Runtime::Platform.is_default());
    }

    #[test]
    fn runtime_serde_roundtrip() {
        assert_eq!(serde_json::to_string(&Runtime::Http).unwrap(), r#""http""#);
        assert_eq!(serde_json::to_string(&Runtime::Mcp).unwrap(), r#""mcp""#);
        assert_eq!(
            serde_json::to_string(&Runtime::Platform).unwrap(),
            r#""platform""#
        );
        assert_eq!(
            serde_json::from_str::<Runtime>(r#""http""#).unwrap(),
            Runtime::Http
        );
        assert_eq!(
            serde_json::from_str::<Runtime>(r#""mcp""#).unwrap(),
            Runtime::Mcp
        );
        assert_eq!(
            serde_json::from_str::<Runtime>(r#""platform""#).unwrap(),
            Runtime::Platform
        );
    }

    // ── MCP types ────────────────────────────────────────────────────

    #[test]
    fn mcp_auth_none_serde() {
        let j = serde_json::to_value(McpAuth::None).unwrap();
        assert_eq!(j, serde_json::json!({ "kind": "none" }));
        let back: McpAuth = serde_json::from_value(j).unwrap();
        assert_eq!(back, McpAuth::None);
    }

    #[test]
    fn mcp_auth_bearer_serde() {
        let a = McpAuth::bearer(Some("linear_token".into()));
        let j = serde_json::to_value(&a).unwrap();
        assert_eq!(
            j,
            serde_json::json!({ "kind": "bearer", "secret_name": "linear_token" })
        );
        let back: McpAuth = serde_json::from_value(j).unwrap();
        assert_eq!(back, a);
    }

    #[test]
    fn mcp_auth_bearer_without_secret_name_serde() {
        let a = McpAuth::bearer(None);
        let j = serde_json::to_value(&a).unwrap();
        assert_eq!(j, serde_json::json!({ "kind": "bearer" }));
        let back: McpAuth = serde_json::from_value(j).unwrap();
        assert_eq!(back, a);
    }

    #[test]
    fn mcp_auth_oauth_serde() {
        let a = McpAuth::OAuth {
            provider: "hubspot".into(),
            scopes: vec!["crm.objects.contacts.read".into()],
        };
        let j = serde_json::to_value(&a).unwrap();
        assert_eq!(
            j,
            serde_json::json!({
                "kind": "oauth",
                "provider": "hubspot",
                "scopes": ["crm.objects.contacts.read"]
            })
        );
        let back: McpAuth = serde_json::from_value(j).unwrap();
        assert_eq!(back, a);
    }

    #[test]
    fn mcp_auth_oauth_without_scopes_serde() {
        let a = McpAuth::OAuth {
            provider: "hubspot".into(),
            scopes: vec![],
        };
        let j = serde_json::to_value(&a).unwrap();
        // Empty scopes are elided; still round-trips.
        assert_eq!(
            j,
            serde_json::json!({ "kind": "oauth", "provider": "hubspot" })
        );
        let back: McpAuth = serde_json::from_value(j).unwrap();
        assert_eq!(back, a);
    }

    #[test]
    fn mcp_auth_unknown_kind_rejected() {
        // Forward-compat spec: new variants in the enum are additions; *unknown*
        // variants must fail deserialization cleanly so callers know to upgrade.
        let v = serde_json::json!({ "kind": "quantum", "secret_name": "x" });
        assert!(serde_json::from_value::<McpAuth>(v).is_err());
    }

    #[test]
    fn mcp_spec_autodiscover_defaults_true() {
        // Omitting autodiscover should default to true.
        let v = serde_json::json!({
            "url": "https://mcp.example.com/mcp",
            "auth": { "kind": "none" }
        });
        let spec: McpSpec = serde_json::from_value(v).unwrap();
        assert!(spec.autodiscover);
        assert_eq!(spec.url.as_deref(), Some("https://mcp.example.com/mcp"));
        assert_eq!(spec.auth, McpAuth::None);
    }

    #[test]
    fn service_definition_http_defaults_keep_mcp_absent() {
        // Existing Http templates must serialize without runtime/mcp keys.
        let svc = ServiceDefinition {
            declared_auth_modes: Vec::new(),
            default_additional_properties: false,
            default_sensitive: false,
            default_timeout_ms: None,
            secrets: Vec::new(),
            config: Vec::new(),
            key: "slack".into(),
            display_name: "Slack".into(),
            description: None,
            summary: None,
            url_promoted: false,
            hosts: vec!["slack.com".into()],
            category: None,
            hidden: false,
            icon: None,
            auth: vec![],
            actions: HashMap::new(),
            runtime: Runtime::Http,
            mcp: None,
            instance_defaults: None,
        };
        let j = serde_json::to_value(&svc).unwrap();
        assert!(
            j.get("runtime").is_none(),
            "runtime must be elided when Http"
        );
        assert!(j.get("mcp").is_none(), "mcp must be elided when absent");
    }

    #[test]
    fn service_definition_mcp_roundtrip() {
        let mut actions = HashMap::new();
        actions.insert(
            "search_issues".into(),
            ServiceAction {
                subactions: None,
                subaction_of: None,
                additional_properties: false,
                sensitive: false,
                success: None,
                wait_mode: None,
                handoff_after_ms: None,
                pagination: None,
                timeout_ms: None,
                method: "".into(),
                path: "".into(),
                description: "Search issues".into(),
                summary: None,
                risk: Risk::Read.into(),
                response_type: None,
                params: HashMap::new(),
                scope_param: "team".into(),
                required_scopes: vec![],
                permission: None,
                disclose: vec![],
                redact: vec![],
                mcp_tool: Some("search_issues".into()),
                output_schema: Some(serde_json::json!({ "type": "object" })),
                disabled: false,
                request_body: None,
                download: None,
                upload: None,
                test: None,
            },
        );
        let svc = ServiceDefinition {
            declared_auth_modes: Vec::new(),
            default_additional_properties: false,
            default_sensitive: false,
            default_timeout_ms: None,
            secrets: Vec::new(),
            config: Vec::new(),
            key: "linear_mcp".into(),
            display_name: "Linear".into(),
            description: None,
            summary: None,
            url_promoted: false,
            hosts: vec![],
            category: Some("Development".into()),
            hidden: false,
            icon: None,
            auth: vec![],
            actions,
            runtime: Runtime::Mcp,
            mcp: Some(McpSpec {
                url: Some("https://mcp.linear.app/mcp".into()),
                auth: McpAuth::bearer(Some("linear_api_token".into())),
                autodiscover: true,
            }),
            instance_defaults: None,
        };
        let j = serde_json::to_value(&svc).unwrap();
        assert_eq!(j["runtime"], "mcp");
        assert_eq!(j["mcp"]["url"], "https://mcp.linear.app/mcp");
        assert_eq!(j["mcp"]["auth"]["kind"], "bearer");
        let back: ServiceDefinition = serde_json::from_value(j).unwrap();
        assert_eq!(back.runtime, Runtime::Mcp);
        let mcp = back.mcp.expect("mcp present");
        assert!(mcp.autodiscover);
        assert_eq!(mcp.auth, McpAuth::bearer(Some("linear_api_token".into())));
        let a = &back.actions["search_issues"];
        assert_eq!(a.mcp_tool.as_deref(), Some("search_issues"));
        assert!(!a.disabled);
        assert!(a.output_schema.is_some());
    }

    #[test]
    fn service_action_disabled_elided_when_false() {
        let a = ServiceAction {
            subactions: None,
            subaction_of: None,
            additional_properties: false,
            sensitive: false,
            success: None,
            wait_mode: None,
            handoff_after_ms: None,
            pagination: None,
            timeout_ms: None,
            method: "GET".into(),
            path: "/foo".into(),
            description: "x".into(),
            summary: None,
            risk: Risk::Read.into(),
            response_type: None,
            params: HashMap::new(),
            scope_param: Default::default(),
            required_scopes: vec![],
            permission: None,
            disclose: vec![],
            redact: vec![],
            mcp_tool: None,
            output_schema: None,
            disabled: false,
            request_body: None,
            download: None,
            upload: None,
            test: None,
        };
        let j = serde_json::to_value(&a).unwrap();
        assert!(j.get("disabled").is_none());
        assert!(j.get("mcp_tool").is_none());
        assert!(j.get("output_schema").is_none());
    }
}
