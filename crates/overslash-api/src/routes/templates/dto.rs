//! Serialized response shapes and deserialized request bodies for the
//! `/v1/templates` endpoints.

use super::*;

// -- Response types --

#[derive(Serialize)]
pub(super) struct TemplateSummary {
    pub(super) key: String,
    pub(super) display_name: String,
    pub(super) description: Option<String>,
    /// `info.summary` — one-line catalog tagline. UI catalogs show it in
    /// place of `description`, which is written for agents. Omitted when unset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) summary: Option<String>,
    pub(super) category: Option<String>,
    pub(super) hosts: Vec<String>,
    pub(super) action_count: usize,
    pub(super) tier: String,
    /// Absolute URL of the catalog icon, resolved from the template's
    /// `icon` (usually implicit from its key). Omitted when there is
    /// nothing safe to render — the dashboard falls back to a letter tile.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) icon_url: Option<String>,

    /// `x-overslash-hidden` — dashboard surfaces show hidden templates
    /// flagged; agent-facing surfaces (`/v1/search`, MCP) omit them.
    pub(super) hidden: bool,
    /// Base template key when this row is a derived layer (lets the catalog
    /// route its editor to the layer editor). Omitted for standalone/global.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) extends: Option<String>,
    /// Count of fold-time resolution warnings, if any — the catalog badges it.
    #[serde(skip_serializing_if = "is_zero")]
    pub(super) warnings: usize,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

#[derive(Serialize)]
pub(super) struct TemplateDetail {
    pub(super) key: String,
    pub(super) display_name: String,
    pub(super) description: Option<String>,
    /// `info.summary` — one-line catalog tagline. UI catalogs show it in
    /// place of `description`, which is written for agents. Omitted when unset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) summary: Option<String>,
    pub(super) category: Option<String>,
    pub(super) hosts: Vec<String>,
    /// Absolute URL of the catalog icon, resolved from the template's
    /// `icon` (usually implicit from its key). Omitted when there is
    /// nothing safe to render — the dashboard falls back to a letter tile.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) icon_url: Option<String>,
    /// Compiled auth view for the dashboard's connect flows.
    pub(super) auth: Vec<serde_json::Value>,
    /// The credential slots an instance binds — one vault secret each, with
    /// the label and help text the dashboard's credentials form renders. A
    /// slot may feed several injections and an injection may join several
    /// slots, so this is NOT derivable from `auth` on the client.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) secrets: Vec<overslash_core::types::SecretSlot>,
    /// The alternative credential kinds this template accepts, of which an
    /// instance picks one at creation (`auth_mode`).
    ///
    /// Always at least one entry — a template declaring no
    /// `x-overslash-auth-modes` has a single implicit mode holding every
    /// scheme, which is the "all of these, together" reading. The dashboard
    /// renders a picker only when there is more than one, and cannot derive
    /// these from `auth`: the labels and the default live here.
    pub(super) auth_modes: Vec<overslash_core::types::AuthMode>,
    /// Canonical OpenAPI 3.1 YAML source — the editable document. For DB
    /// templates this is the stored, alias-normalized text. For global
    /// templates it's the shipped YAML verbatim.
    pub(super) openapi: String,
    /// Compiled actions view for rendering the service detail page without
    /// re-parsing on the client.
    pub(super) actions: Vec<ActionSummary>,
    /// Union of every action's `required_scopes` — the OAuth scopes a caller
    /// must request so the connection covers this service. White-label
    /// partners read this to build their own authorize URL (token-vault
    /// model); the dashboard renders them as the service-specific scope chips.
    pub(super) scopes: Vec<String>,
    pub(super) tier: String,
    /// DB id for org/user templates; None for global.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) id: Option<Uuid>,
    /// "http" (default) or "mcp". Dashboard uses this to switch the actions
    /// tab column layout and to reveal the MCP-only "Resync tools" button.
    pub(super) runtime: String,
    /// Summary of the MCP block when `runtime == "mcp"`. Omitted otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) mcp: Option<McpDetail>,
    /// `x-overslash-hidden` — see [`TemplateSummary::hidden`].
    pub(super) hidden: bool,
    /// True when an instance may point this template at its own endpoint —
    /// every HTTP and MCP template except the `http` pseudo-service. The
    /// dashboard renders the URL field whenever this is set; see
    /// [`configurable_url`].
    pub(super) configurable_url: bool,
    /// The endpoint an instance uses when it sets none: `mcp.url` for an MCP
    /// template, else the first `servers[]` host. Shown on the form so a
    /// default is never invisible. `None` means the instance must supply one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) default_url: Option<String>,
    /// `servers[0].x-overslash-promoted`: render the URL field in the form's
    /// main section instead of behind "Show more options".
    pub(super) url_promoted: bool,
    /// Params an org may pin per service instance (`x-overslash-instance-config`),
    /// deduped across actions. The dashboard renders one field per entry on the
    /// instance-create/edit form and submits them as `config`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) instance_config_params: Vec<InstanceConfigParam>,
    /// The action this template nominates as its credential probe
    /// (`x-overslash-test`). The dashboard renders a Test button only when
    /// this is present, so it must not require fetching `actions` and
    /// scanning for the marker.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) test_action: Option<crate::routes::actions::probe::TestActionRef>,
    /// Effective defaults an org layer supplies for the per-instance surface
    /// (endpoint `url` + `config` pins), folded through the whole chain. The
    /// instance form renders these as placeholders — leaving a field blank
    /// inherits the layer's value. `None` when no layer in the chain sets any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) instance_defaults: Option<overslash_core::service_layer::InstanceDefaults>,
    /// Base template key this layer derives from (a **derived** layer). `None`
    /// for a standalone layer or a global template.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) extends: Option<String>,
    /// The stored delta for a derived layer (masks + extensions). `None` for a
    /// standalone layer. The dashboard layer editor reads this.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) delta: Option<serde_json::Value>,
    /// Non-blocking resolution warnings computed during the fold
    /// (`shadowed_extension`, `dead_*`, `unreviewed_new_actions`). Recomputed on
    /// every read, so drift surfaces the moment an upstream base changes.
    #[serde(skip_serializing_if = "ResolutionReport::is_empty")]
    pub(super) resolution_report: ResolutionReport,
}

/// The resolution-warning report attached to a resolved template. Mirrors the
/// `{warnings}` half of the template `ValidationReport` shape.
#[derive(Serialize, Default)]
pub(super) struct ResolutionReport {
    pub(super) warnings: Vec<overslash_core::template_validation::ValidationIssue>,
}

impl ResolutionReport {
    fn is_empty(&self) -> bool {
        self.warnings.is_empty()
    }
}

#[derive(Serialize)]
pub(super) struct McpDetail {
    /// The template's default MCP server URL. `null` means the service instance
    /// must supply a URL at creation time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) url: Option<String>,
    /// `none`, `bearer`, or `oauth`. The dashboard uses this to gate the
    /// credential UI (secret-name field for bearer, connect prompt for oauth).
    pub(super) auth_kind: String,
    /// `true` when the template has a hard-coded `secret_name`; `false` when
    /// the operator must supply one at instance creation time.
    pub(super) has_default_secret_name: bool,
    /// `true` when Overslash mints the bearer for an instance that uses the
    /// template's own `url` (`auth.generate`) — the platform-hosted gateways.
    /// The create form then needs no secret unless the user names their own
    /// endpoint.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(super) generates_session_token: bool,
    /// The OAuth provider key when `auth_kind == "oauth"`; the dashboard
    /// renders a "connect <provider>" affordance. `None` otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) provider: Option<String>,
    /// Superset OAuth scopes requested at connect time when `auth_kind ==
    /// "oauth"`. The dashboard passes these to `initiateOAuth` — without them
    /// the connect flow would request no scopes and mint a useless token.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) scopes: Vec<String>,
    pub(super) autodiscover: bool,
    /// ISO-8601 timestamp of the most recent tools/list sync. `None` if never.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) discovered_at: Option<String>,
    /// Optional per-instance credentials sent in their own header on the
    /// tools that need them (`x-overslash-mcp.auth.headers`), e.g. the
    /// Telegram gateway's 2FA password. Bound per instance through
    /// `credentials[<key>]`; listed apart from `secrets` because on an MCP
    /// template the scalar `secret_name` is the bearer, not one of these.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) header_secrets: Vec<overslash_core::types::SecretSlot>,
}

#[derive(Serialize)]
pub(super) struct AdminTemplateSummary {
    pub(super) key: String,
    pub(super) display_name: String,
    pub(super) description: Option<String>,
    /// See [`TemplateSummary::summary`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) summary: Option<String>,
    pub(super) category: Option<String>,
    pub(super) hosts: Vec<String>,
    pub(super) action_count: usize,
    pub(super) tier: String,
    /// See [`TemplateSummary::icon_url`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) icon_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) owner_identity_id: Option<Uuid>,
    /// For global templates: whether the template is explicitly enabled
    /// when `global_templates_enabled` is off. Always `true` for org/user tiers.
    pub(super) enabled: bool,
    /// `x-overslash-hidden` — see [`TemplateSummary::hidden`].
    pub(super) hidden: bool,
    /// Base template key when this row is a derived layer. Omitted otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) extends: Option<String>,
    /// The raw stored delta for a derived layer, so the admin catalog can
    /// toggle `hidden` (and other masks) without a second fetch. Omitted for
    /// standalone/global rows.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) delta: Option<serde_json::Value>,
    /// Count of fold-time resolution warnings, if any.
    #[serde(skip_serializing_if = "is_zero")]
    pub(super) warnings: usize,
}

/// One `x-overslash-subactions` variant, as listings show it under its parent.
#[derive(Serialize, Clone)]
pub(crate) struct SubactionSummary {
    pub(super) key: String,
    pub(super) description: String,
    pub(super) risk: overslash_core::types::Risk,
    /// Whether the variant is also an action of its own, callable by `key`.
    pub(super) callable: bool,
}

impl SubactionSummary {
    pub(super) fn of(a: &overslash_core::types::ServiceAction) -> Vec<Self> {
        a.subactions
            .iter()
            .flat_map(|s| &s.variants)
            .map(|v| Self {
                key: v.key.clone(),
                description: v.description.clone(),
                risk: v.risk,
                callable: v.is_callable(),
            })
            .collect()
    }
}

#[derive(Serialize, Clone)]
pub(crate) struct ActionSummary {
    pub(super) key: String,
    pub(super) method: String,
    pub(super) path: String,
    /// Agent-facing text — the full contract, examples included. Can run to a
    /// paragraph, so a table cell should prefer `summary` and keep this for a
    /// tooltip or an expanded row.
    pub(super) description: String,
    /// The short one-line label (`summary`), when the action authors one
    /// distinctly from its `description`. Absent when the two are the same
    /// string, which is the common case.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) summary: Option<String>,
    pub(super) risk: DeclaredRisk,
    /// `x-overslash-sensitive`: the action exposes private data, so it asks a
    /// human even under an auto-approving grant unless that grant opts into
    /// sensitive actions. The dashboard marks these with a "Sensitive" pill.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) sensitive: bool,
    /// MCP tool name when the owning service has `runtime: mcp`; None for HTTP.
    /// The dashboard switches its column layout on this field's presence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) mcp_tool: Option<String>,
    /// MCP outputSchema (JSON Schema). Present for MCP tools declaring one;
    /// callers may render it as a typed shape hint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) output_schema: Option<serde_json::Value>,
    /// Admin-hidden tool. Dashboard shows these with a "hidden" pill and
    /// `/v1/actions/call` rejects invocation at resolve time.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) disabled: bool,
    /// Per-action OAuth scope coverage against the bound connection's granted
    /// scopes. Only populated when listing actions *for a configured instance*
    /// (`list_service_actions`) and the action declares scopes; absent on the
    /// bare template-key listing. `needs_reconnect` means calling it will 403.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) scope_coverage: Option<ScopeCoverage>,
    /// Missing-scope delta when `scope_coverage == needs_reconnect`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) missing_scopes: Vec<String>,
    /// `x-overslash-wait-mode` — the execution mode a call to this action
    /// defaults to when the caller names none.
    ///
    /// Absent for the overwhelming majority, which is the point: it is here so
    /// the handful of actions that answer `accepted` to a request that never
    /// asked for it are legible *before* someone calls one and wonders why.
    /// The response-shape consequence is invisible in every other listing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) wait_mode: Option<overslash_core::types::service::ExecutionMode>,
    /// `x-overslash-pagination` — that this action returns one page of a larger
    /// collection, and how.
    ///
    /// Same argument as `wait_mode` above: a property of the *response shape*
    /// that no other column in a listing reveals. Unlike the `/v1/search` row,
    /// which pays for every byte in a model's context and settles for a
    /// boolean, this one is read by a person deciding whether an action is the
    /// right one — so it carries enough to write a sentence with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) pagination: Option<PaginationSummary>,
    /// `x-overslash-subactions`: the variants a call to this action is
    /// classified into. Empty for every action without them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) subactions: Vec<SubactionSummary>,
    /// Set on a callable variant: the parent action it rewrites into.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) subaction_of: Option<String>,
}

/// The dashboard-facing projection of an action's pagination declaration.
///
/// Not `PaginationSpec` itself: the response paths (`items`, `has_more`,
/// `next.from`) describe how the gateway reads an upstream body, which is
/// plumbing nobody looking at an action list is deciding anything with.
#[derive(Serialize, Clone)]
pub(crate) struct PaginationSummary {
    /// The `cursor` / `offset` / `page` / `link` family this action belongs to.
    pub(super) style: &'static str,
    /// The parameter that bounds a page, when the action lets a caller choose.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) page_size_param: Option<String>,
    /// What that parameter defaults to — the bound a caller gets by saying
    /// nothing, which is the number worth showing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) page_size_default: Option<i64>,
    /// The largest page the upstream documents.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) page_size_max: Option<i64>,
    /// The parameter that carries the continuation. On `link` it is the key
    /// lifted out of the next URL that page one never sent; absent there when
    /// the URL's own parameters are all the caller needs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) next_param: Option<String>,
    /// Where a `link` style finds the next URL: the body path, or absent for
    /// the RFC 8288 header. Carried rather than inferred from `next_param`,
    /// which says nothing about it — the two are orthogonal, and a header-form
    /// spec may name a `param` just as a body-form one may omit it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) next_from: Option<String>,
}

impl PaginationSummary {
    pub(super) fn of(action: &overslash_core::types::ServiceAction) -> Option<Self> {
        let spec = action.pagination.as_ref()?;
        // The page size the caller actually gets is the parameter's own
        // default — the compiler seeded it from the extension, and an org layer
        // may since have patched it — so read it from the parameter, not from
        // the declaration it came from.
        let declared = spec
            .page_size
            .as_ref()
            .and_then(|p| action.params.get(&p.param))
            .and_then(|p| p.default.as_ref())
            .and_then(serde_json::Value::as_i64);
        Some(PaginationSummary {
            style: spec.next.style.as_str(),
            page_size_param: spec.page_size.as_ref().map(|p| p.param.clone()),
            page_size_default: declared.or_else(|| spec.page_size.as_ref().and_then(|p| p.default)),
            page_size_max: spec.page_size.as_ref().and_then(|p| p.max),
            next_param: spec.next.param.clone(),
            next_from: spec.next.from.clone(),
        })
    }
}

/// Full action details including the parameter schema — used by the API
/// Explorer to auto-generate a parameter form.
#[derive(Serialize)]
pub(super) struct ActionDetail {
    pub(super) key: String,
    pub(super) method: String,
    pub(super) path: String,
    pub(super) description: String,
    /// The short interpolatable label (`summary`) when the action authors one
    /// distinctly from its agent-facing `description`. Absent when the two are
    /// the same string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) summary: Option<String>,
    pub(super) risk: DeclaredRisk,
    /// `x-overslash-sensitive`: the action exposes private data, so it asks a
    /// human even under an auto-approving grant unless that grant opts into
    /// sensitive actions. The dashboard marks these with a "Sensitive" pill.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) sensitive: bool,
    pub(super) params: std::collections::HashMap<String, ActionParam>,
    /// The action's scoped params, resolved to `{param, label}` pairs. The
    /// authored `param:label` shorthand is a template-document detail; clients
    /// (the API Explorer marks scoped inputs with their label) get the pair so
    /// none of them re-implements the grammar. Absent when the action is
    /// unscoped.
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    pub(super) scope_param: Vec<ScopeParamRef>,
    /// Whether `params` above is a floor rather than a fence
    /// (`x-overslash-additional-properties`). The Explorer reads this to decide
    /// two things: whether to offer the free-form "additional arguments" rows,
    /// and whether an `enum` param renders as a closed `<select>` or an
    /// open combobox. Without it the form would keep enforcing client-side
    /// exactly the constraint the server stopped enforcing.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(super) additional_properties: bool,
    /// See [`ActionSummary::subactions`].
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) subactions: Vec<SubactionSummary>,
    /// See [`ActionSummary::subaction_of`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) subaction_of: Option<String>,
}

// -- Request types --

#[derive(Deserialize)]
pub(super) struct SearchQuery {
    pub(super) q: String,
}

#[derive(Deserialize)]
pub(super) struct CreateTemplateRequest {
    /// Raw OpenAPI 3.1 YAML source for a **standalone** layer. Must include
    /// `info.key` (or `info.x-overslash-key`) as the template key. Mutually
    /// exclusive with `extends`/`delta`.
    #[serde(default)]
    pub(super) openapi: Option<String>,
    /// If true, create as a user-level template (requires identity-bound key).
    #[serde(default)]
    pub(super) user_level: bool,
    /// Base template key for a **derived** layer. When set, `delta` is required
    /// and `openapi` must be absent.
    #[serde(default)]
    pub(super) extends: Option<String>,
    /// The derived-layer delta (masks + extensions). Required iff `extends` is set.
    #[serde(default)]
    pub(super) delta: Option<serde_json::Value>,
    /// Layer key for a derived layer. Defaults to `extends` (shadow-with-delta);
    /// set a distinct key for a separate catalog entry. Ignored for standalone
    /// layers (their key comes from the OpenAPI doc).
    #[serde(default)]
    pub(super) key: Option<String>,
    /// Display name for a derived layer. Optional (falls back to the delta's
    /// relabel or the base's name). Ignored for standalone layers.
    #[serde(default)]
    pub(super) display_name: Option<String>,
    /// Category for a derived layer. Optional. Ignored for standalone layers.
    #[serde(default)]
    pub(super) category: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct UpdateTemplateRequest {
    /// Replacement OpenAPI 3.1 YAML source for a standalone layer. The template
    /// `key` must match the existing key — it cannot be changed via update.
    #[serde(default)]
    pub(super) openapi: Option<String>,
    /// Replacement delta for a derived layer.
    #[serde(default)]
    pub(super) delta: Option<serde_json::Value>,
}

#[derive(Deserialize)]
pub(super) struct EnableGlobalRequest {
    pub(super) template_key: String,
}

/// One deployment-supplied service-template variable (D44), for the template
/// editor's reference panel.
///
/// The value is returned in the clear, and to any authenticated caller.
/// Withholding it would be theatre: anyone who can author a template can
/// recover it by writing `${NAME}` into a `servers[].url` and reading the
/// resolved definition back. That is why `OVERSLASH_TEMPLATE_VAR_*` is a
/// non-secret-by-declaration namespace — see the module docs on
/// `overslash_core::template_vars`.
#[derive(Serialize)]
pub(super) struct TemplateVar {
    /// The name a template references, i.e. the env var minus its prefix.
    pub(super) name: String,
    pub(super) value: String,
}

/// One instance-settable value, flattened for the dashboard form. Covers both
/// sources — an `x-overslash-instance-config` param and a credential template's
/// `x-overslash-config` var — because they share the instance's one `config`
/// map and render as one list of fields.
#[derive(Serialize)]
pub(super) struct InstanceConfigParam {
    pub(super) name: String,
    #[serde(rename = "type")]
    pub(super) param_type: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(super) description: String,
    /// Whether every action declaring this param marks it required. A param
    /// that is optional on any action stays optional on the form.
    pub(super) required: bool,
    /// Display name, when the declaration gives one. Config vars carry a
    /// human label ("Mailbox username") because their key is not a header name
    /// an operator would recognise; params have none and fall back to `name`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(super) label: String,
    /// The template's own default, rendered as the form shows it. A field with
    /// a default is never *required* on the form, however `required` reads.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) default: Option<String>,
    /// `x-overslash-promoted` (param) / `promoted` (config var): shown in the
    /// form's main section rather than behind "Show more options".
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(super) promoted: bool,
}
