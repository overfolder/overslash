//! `GET /v1/search?q=...` — the unified service/action discovery endpoint
//! spec'd in SPEC.md §10. Backs the MCP `overslash_search` tool.
//!
//! Blends three sources of ranking signal:
//!   1. **Keyword + Jaro-Winkler fuzzy** over every visible
//!      `(service, action)` pair (in `overslash-core::search`).
//!   2. **Embedding cosine similarity** via pgvector top-K, when available
//!      (`state.embeddings_available`). Gracefully skipped when the env
//!      flag is off or the extension isn't installed.
//!   3. **Post-rank bonuses**: a service-name bonus (the query names the
//!      service itself), a connected-instance bonus (floats up actions the
//!      caller can run right now) and a small read-safer bonus.
//!
//! Rows are one per (template, action), each listing the caller's callable
//! `instances`; an un-connected catalog template collapses to one row.
//!
//! Candidate visibility matches the other routes: identity-bound keys
//! apply group-ceiling filtering the same way `list_services` does; org-
//! level keys bypass. See `routes/services.rs::list_services` for the
//! underlying scope machinery reused here.

use std::collections::{BTreeMap, HashMap, HashSet};

use axum::{Json, Router, extract::Query, extract::State, routing::get};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use overslash_core::search::{
    Candidate, MIN_SCORE, apply_post_bonuses, keyword_fuzzy_score, service_name_bonus,
};
use overslash_core::types::{DeclaredRisk, ServiceAction, ServiceDefinition};
use overslash_db::repos::{org as org_repo, service_action_embedding, service_template};
use overslash_db::scopes::{OrgScope, UserScope};

mod params;
mod setup_hint;
use params::{ParamInfo, param_infos};
use setup_hint::{AuthStatus, build_auth_status};

use crate::{
    AppState,
    error::Result,
    extractors::{AuthContext, ReqExt},
    services::group_ceiling,
    services::platform_services::{
        ScopeCoverage, ScopeKnowledge, action_scope_coverage, template_oauth_provider,
    },
};

/// Weight split when blending keyword+fuzzy with embedding cosine. Biased
/// toward embeddings because that's the whole point of natural-language
/// queries, but keyword still carries meaningful signal for exact matches
/// like `"stripe"` or `"list_repos"`.
const KEYWORD_WEIGHT: f32 = 0.4;
const EMBEDDING_WEIGHT: f32 = 0.6;

/// Default `limit` when the caller doesn't pass one. Deliberately small so
/// agents get a short actionable list rather than a dump of the whole
/// registry.
const DEFAULT_LIMIT: usize = 20;
/// Upper bound on `limit`. Caps the response size even if an agent asks for
/// more — at this corpus size 100 is already well past the point of
/// diminishing returns.
const MAX_LIMIT: usize = 100;
/// Top-K fetched from pgvector. Larger than MAX_LIMIT because we still
/// re-rank in the endpoint (and filter by visibility the SQL couldn't
/// enforce cleanly, e.g. hidden global templates).
const EMBEDDING_CANDIDATES: i64 = 50;
/// How many runner-up action keys a collapsed catalog row lists in
/// `more_actions`. Enough to show the shape of what setup unlocks; the
/// caller re-searches after setup for the full contract.
const MORE_ACTIONS: usize = 3;

pub fn router() -> Router<AppState> {
    Router::new().route("/v1/search", get(search))
}

#[derive(Deserialize)]
struct SearchQuery {
    q: String,
    #[serde(default)]
    limit: Option<usize>,
    /// Opt-in: also surface un-connected catalog services. The default
    /// (`false`) keeps the agent-facing tool focused on what the caller can
    /// actually call right now; setting this to `true` brings the global
    /// + org catalog back into both browse and keyword modes. See SPEC §10.
    #[serde(default)]
    include_catalog: bool,
    /// Comma-separated list of services to omit from results. Each entry is
    /// matched against both the instance name (`service` in the response,
    /// e.g. `gmail_work`) and the template key (e.g. `gmail`). Whitespace
    /// around each entry is trimmed; empty entries are ignored. Applied
    /// before scoring + truncation so excluded rows don't displace useful
    /// ones inside the `limit` window.
    #[serde(default)]
    exclude: Option<String>,
}

#[derive(Serialize)]
struct SearchResponse {
    query: String,
    results: Vec<SearchResult>,
}

#[derive(Serialize)]
struct SearchResult {
    /// Template key. Always present. Not callable — pass an
    /// `instances[].service` to `overslash_call`, never this.
    template: String,
    service_display_name: String,
    /// The caller's configured instances of this template, sorted by name.
    /// Always present: one entry per callable instance, empty on a
    /// `setup_required` catalog row. One row per (template, action) rather
    /// than one per (instance, action), so a caller with five Gmail accounts
    /// gets each action once instead of five identical copies crowding the
    /// `limit` window.
    instances: Vec<InstanceRef>,
    /// Action fields and `score` are absent in browse mode (empty query),
    /// where each result represents a service-level entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    risk: Option<DeclaredRisk>,
    /// `true` when the action is marked `x-overslash-sensitive`, so an agent
    /// knows before calling that it will likely come back `pending_approval`
    /// even where reads normally run unattended. Omitted otherwise.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    sensitive: bool,
    tier: String,
    auth: AuthStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    score: Option<f32>,
    /// `true` for catalog rows whose template has no configured instance for
    /// the caller. Only present when `include_catalog=true` in the request.
    /// Agents must create an instance (`overslash_call` on the `overslash`
    /// service, action `create_service`) before this row becomes callable.
    #[serde(skip_serializing_if = "Option::is_none")]
    setup_required: Option<bool>,
    /// Catalog rows only: other matching actions of this template, best
    /// first, at most [`MORE_ACTIONS`]. An un-connected template collapses to
    /// a single row (its best action), so this is how the caller sees what
    /// else setting it up would unlock without paying for N copies of the
    /// same `auth.setup` chain.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    more_actions: Vec<String>,
    /// The action's caller-supplied parameter contract — what may be passed
    /// in `overslash_call.params`. Present on action rows, empty (and
    /// omitted) in browse mode, where the row is service-level.
    ///
    /// Before this existed, an action's `description` was the only string
    /// about it that ever reached the model, so a paging parameter a
    /// template declared was undiscoverable unless its prose happened to
    /// restate it — and an agent facing a list endpoint had no way to see
    /// that a narrower call was available.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    params: Vec<ParamInfo>,
    /// Whether this action declares `x-overslash-pagination` — that it returns
    /// one page of a larger collection, and that the result will carry a
    /// `_pagination.next` naming the call for the page after it.
    ///
    /// A bare boolean, and no more. `params` one field up already shows the
    /// page-size parameter and the bound it defaults to, so spelling the
    /// mechanism out again here would be paid for on every row of a fan-out
    /// that reaches a hundred of them. What the caller cannot get from
    /// `params` is the fact that following pages is *possible at all* without
    /// inferring it from a parameter's name — which is the one bit this adds.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    paginated: bool,
    /// Whether this action declares `x-overslash-additional-properties` — that
    /// `params` above is a floor rather than a fence, so an argument it does
    /// not list may still be sent and will be forwarded upstream, and a
    /// declared `enum` names the members we know of rather than all of them.
    ///
    /// A bare boolean for the same reason as `paginated`: the fact is one the
    /// caller cannot infer from `params` at any price, since it is precisely a
    /// statement about what `params` leaves out. Without it the relaxation is
    /// reachable only by a caller who already knew to guess, which is no
    /// relaxation at all.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    additional_properties: bool,
}

/// One callable instance on a [`SearchResult`]. Carries everything that
/// differs between instances of the same template; everything they share
/// (action, description, params) lives once on the row.
#[derive(Serialize)]
struct InstanceRef {
    /// Instance name — the value to pass directly as `overslash_call.service`.
    service: String,
    /// OAuth account identifier sourced from `connections.account_email`
    /// (e.g. `alice@gmail.com`), or the template's identity config value for
    /// a secret-based instance. Absent when neither is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    account_email: Option<String>,
    /// Variable name of the secret backing a secret-based instance — the label
    /// only, never the value. Absent for OAuth instances.
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_name: Option<String>,
    /// Per-action OAuth scope coverage for this instance's connection:
    /// `needs_reconnect` when the granted scopes don't cover the row's action
    /// (calling it will 403 with `missing_scopes`), `unknown` when the
    /// connection's scopes weren't recorded, `covered` otherwise. Only present
    /// on action rows whose action declares scopes — lets an agent reconnect
    /// at discovery time instead of after a failed call.
    #[serde(skip_serializing_if = "Option::is_none")]
    scope_coverage: Option<ScopeCoverage>,
    /// The missing-scope delta when `scope_coverage == needs_reconnect`. Empty
    /// (and omitted) otherwise.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    missing_scopes: Vec<String>,
}

impl InstanceRef {
    /// Browse-mode entry: coverage is per-action, so nothing to annotate.
    fn service_level(inst: &InstanceRow) -> Self {
        InstanceRef {
            service: inst.name.clone(),
            account_email: inst.account_email.clone(),
            secret_name: inst.secret_name.clone(),
            scope_coverage: None,
            missing_scopes: Vec::new(),
        }
    }

    /// Action-row entry. Coverage only for actions that declare scopes
    /// (OAuth-secured); unscoped/secret-based actions leave it absent.
    fn for_action(inst: &InstanceRow, action: &ServiceAction) -> Self {
        let (scope_coverage, missing_scopes) = if action.required_scopes.is_empty() {
            (None, Vec::new())
        } else {
            let (c, m) = action_scope_coverage(action, inst.scopes.knowledge());
            (Some(c), m)
        };
        InstanceRef {
            scope_coverage,
            missing_scopes,
            ..Self::service_level(inst)
        }
    }
}

/// Per-instance data carried from `collect_visible_templates` into the
/// fan-out loops. One of these becomes one search result row.
#[derive(Clone)]
struct InstanceRow {
    /// The instance's runtime name — passed verbatim as `overslash_call.service`.
    name: String,
    /// OAuth account identifier (when applicable).
    account_email: Option<String>,
    /// Secret-name label for secret-based instances (when applicable).
    secret_name: Option<String>,
    /// Granted-scope knowledge of the connection the exec path would use for
    /// this instance (explicit binding, else owner-provider auto-resolve),
    /// resolved the same way `list_services` derives `credentials_status`.
    /// Drives per-action `scope_coverage`. See [`InstanceScopes`].
    scopes: InstanceScopes,
    /// This instance's MCP resync result, if any. Overlaid on the template's
    /// authored tools so tools discovered on the instance become searchable —
    /// visibility-scoped, since only instances the caller can see reach here.
    discovered_tools: Option<Vec<serde_json::Value>>,
}

/// Owned mirror of [`ScopeKnowledge`] carried per instance from
/// `collect_visible_templates` into the fan-out loop.
#[derive(Clone)]
enum InstanceScopes {
    /// No connection bound and none auto-resolves.
    NoConnection,
    /// A connection exists but its granted scopes weren't recorded.
    Unknown,
    /// The known granted scope set (possibly empty).
    Known(Vec<String>),
}

impl InstanceScopes {
    fn from_recorded(scopes: Option<&[String]>) -> Self {
        match scopes {
            Some(s) => InstanceScopes::Known(s.to_vec()),
            None => InstanceScopes::Unknown,
        }
    }

    fn knowledge(&self) -> ScopeKnowledge<'_> {
        match self {
            InstanceScopes::NoConnection => ScopeKnowledge::NoConnection,
            InstanceScopes::Unknown => ScopeKnowledge::Unknown,
            InstanceScopes::Known(v) => ScopeKnowledge::Known(v),
        }
    }
}

async fn search(
    State(state): State<AppState>,
    ReqExt(ext): ReqExt,
    auth: AuthContext,
    scope: OrgScope,
    Query(params): Query<SearchQuery>,
) -> Result<Json<SearchResponse>> {
    let q = params.q.trim();

    let (templates, mut instances_by_template, awaiting_setup) =
        collect_visible_templates(&state, &ext, &auth, &scope).await?;

    // Parse `exclude` once. Entries match against either template key or
    // instance name (callers don't always know which level they want, and
    // the two namespaces don't collide in practice).
    let excluded: HashSet<String> = params
        .exclude
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();

    // Drop excluded instances per-template. Track templates whose entire
    // instance set was wiped by an instance-name exclusion — under
    // `include_catalog=true` those would otherwise fall back to a
    // `setup_required` catalog row, contradicting the user's intent to
    // hide the service entirely.
    let mut emptied_by_instance_exclude: HashSet<String> = HashSet::new();
    if !excluded.is_empty() {
        for (template_key, instances) in instances_by_template.iter_mut() {
            let had_instances = !instances.is_empty();
            instances.retain(|inst| !excluded.contains(&inst.name));
            if had_instances && instances.is_empty() {
                emptied_by_instance_exclude.insert(template_key.clone());
            }
        }
        instances_by_template.retain(|_, v| !v.is_empty());
    }

    // Default behavior: hide templates with no active instance bound to
    // the caller. `include_catalog=true` brings the global/org catalog
    // back. Filter applies to both browse and keyword modes.
    let template_iter: Box<dyn Iterator<Item = &TemplateCandidate>> = if params.include_catalog {
        Box::new(templates.iter())
    } else {
        Box::new(
            templates
                .iter()
                .filter(|t| instances_by_template.contains_key(&t.def.key)),
        )
    };
    let visible_templates: Vec<&TemplateCandidate> = template_iter
        .filter(|t| !excluded.contains(&t.def.key))
        .filter(|t| !emptied_by_instance_exclude.contains(&t.def.key))
        // `x-overslash-hidden` templates are not advertised to agents: drop
        // their un-instantiated catalog rows. Connected instances still
        // surface — an org that deliberately set one up keeps using it.
        .filter(|t| !t.def.hidden || instances_by_template.contains_key(&t.def.key))
        .collect();

    if q.is_empty() {
        overslash_metrics::search::record_query("browse", "ok");
        // Browse mode: one service-level row per visible template, listing
        // its instances. The catalog is bounded (~dozens of templates), so we
        // deliberately skip the limit clamp — truncating "show me everything
        // available" defeats the use case.
        let mut results: Vec<SearchResult> = Vec::new();
        for t in &visible_templates {
            let instances: Vec<InstanceRef> = instances_by_template
                .get(&t.def.key)
                .map(|v| v.iter().map(InstanceRef::service_level).collect())
                .unwrap_or_default();
            let connected = !instances.is_empty();
            // An un-connected row only reaches here under include_catalog=true
            // (the visible_templates filter already enforced that).
            results.push(SearchResult {
                template: t.def.key.clone(),
                service_display_name: t.def.display_name.clone(),
                instances,
                action: None,
                description: None,
                risk: None,
                sensitive: false,
                tier: t.tier.into(),
                auth: build_auth_status(
                    &t.def,
                    connected,
                    !connected && awaiting_setup.contains(&t.def.key),
                ),
                score: None,
                setup_required: (!connected).then_some(true),
                more_actions: Vec::new(),
                // The parameter contract is per-action; browse rows are not.
                params: Vec::new(),
                paginated: false,
                additional_properties: false,
            });
        }
        // Connected-first, then alphabetical by display name, then by
        // template key so an org template shadowing a global one sorts
        // stably. Mirrors the CONNECTED_BONUS intent in scored mode.
        results.sort_by(|a, b| {
            b.auth
                .connected
                .cmp(&a.auth.connected)
                .then_with(|| {
                    a.service_display_name
                        .to_lowercase()
                        .cmp(&b.service_display_name.to_lowercase())
                })
                .then_with(|| a.template.cmp(&b.template))
                .then_with(|| a.tier.cmp(&b.tier))
        });
        return Ok(Json(SearchResponse {
            query: q.to_string(),
            results,
        }));
    }

    let limit = params.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);

    // --- Embedding cosine retrieval (optional) ---
    // Keyed by (tier, template_key, action_key) so we can merge with the
    // keyword score per-candidate without ambiguity. A template key alone
    // isn't unique across tiers when an org shadows a global.
    let mut emb_scores: HashMap<(String, String, String), f32> = HashMap::new();
    if state.embeddings_available && state.embedder.is_enabled() {
        match state.embedder.embed(&[q]) {
            Ok(vecs) if !vecs.is_empty() => {
                match service_action_embedding::top_k_cosine(
                    state.db(&ext),
                    vecs[0].clone(),
                    auth.org_id,
                    auth.identity_id,
                    EMBEDDING_CANDIDATES,
                )
                .await
                {
                    Ok(hits) => {
                        for h in hits {
                            emb_scores.insert(
                                (h.tier, h.template_key, h.action_key),
                                h.score.clamp(0.0, 1.0),
                            );
                        }
                    }
                    Err(e) => {
                        tracing::warn!("pgvector top-k failed, falling back: {e}");
                    }
                }
            }
            Ok(_) => {
                // Empty result from embedder — treat as disabled for this
                // request; keyword+fuzzy still runs below.
            }
            Err(e) => {
                tracing::warn!("query embedding failed, falling back: {e}");
            }
        }
    }

    // --- Score every (template, action) candidate: one row each ---
    let mut scored: Vec<SearchResult> = Vec::new();
    for t in &visible_templates {
        let connected_instances: &[InstanceRow] = instances_by_template
            .get(&t.def.key)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let connected = !connected_instances.is_empty();
        let auth_status = build_auth_status(&t.def, connected, awaiting_setup.contains(&t.def.key));
        // Per-template, so computed once rather than per action.
        let name_bonus = service_name_bonus(q, &t.def);
        let score_of = |def: &ServiceDefinition, action_key: &str, action: &ServiceAction| {
            let kw = keyword_fuzzy_score(
                q,
                &Candidate {
                    service: def,
                    action_key,
                    action,
                },
            );
            let emb = emb_scores
                .get(&(
                    t.tier.to_string(),
                    t.def.key.clone(),
                    action_key.to_string(),
                ))
                .copied()
                .unwrap_or(0.0);
            // When the embedder didn't contribute (disabled / unavailable /
            // query out of domain), blend to pure keyword — otherwise
            // embedding-zero drags every result below MIN_SCORE.
            let blended = if emb > 0.0 {
                KEYWORD_WEIGHT * kw + EMBEDDING_WEIGHT * emb
            } else {
                kw
            };
            // The name bonus joins *after* the blend so an explicit service
            // name isn't diluted by the embedding weight.
            apply_post_bonuses(blended + name_bonus, connected, action.risk.display_risk())
        };
        let row = |action_key: &str, action: &ServiceAction, score: f32, instances| SearchResult {
            template: t.def.key.clone(),
            service_display_name: t.def.display_name.clone(),
            instances,
            action: Some(action_key.to_string()),
            description: Some(action.description.clone()),
            risk: Some(action.risk),
            sensitive: action.sensitive,
            tier: t.tier.into(),
            auth: auth_status.clone(),
            score: Some(score),
            setup_required: (!connected).then_some(true),
            more_actions: Vec::new(),
            params: param_infos(action),
            paginated: action.pagination.is_some(),
            additional_properties: action.additional_properties,
        };

        if !connected {
            // Catalog template (only visible under include_catalog=true):
            // collapse to one row — its best action — and name the runners-up
            // in `more_actions`. Repeating the setup chain per action buried
            // callable rows under one un-connected service.
            let mut hits: Vec<(f32, &String, &ServiceAction)> = t
                .def
                .actions
                .iter()
                .map(|(k, a)| (score_of(&t.def, k, a), k, a))
                .filter(|(s, _, _)| *s >= MIN_SCORE)
                .collect();
            hits.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(b.1)));
            let mut hits = hits.into_iter();
            if let Some((score, key, action)) = hits.next() {
                let mut r = row(key, action, score, Vec::new());
                r.more_actions = hits.take(MORE_ACTIONS).map(|(_, k, _)| k.clone()).collect();
                scored.push(r);
            }
            continue;
        }

        for (action_key, action) in t.def.actions.iter() {
            let score = score_of(&t.def, action_key, action);
            if score < MIN_SCORE {
                continue;
            }
            let instances = connected_instances
                .iter()
                .map(|inst| InstanceRef::for_action(inst, action))
                .collect();
            scored.push(row(action_key, action, score, instances));
        }

        // Second pass: tools discovered on an *instance* (via MCP resync) that
        // the template doesn't declare. Only connected/visible instances reach
        // here, so a caller without access to an instance never sees its
        // instance-only tools. Instance-only tools have no template-scoped
        // embedding row, so they score on the keyword/fuzzy path. Two
        // instances discovering the same tool merge into one row.
        // Keyed by action key; several rows per key when instances disagree.
        let mut discovered_rows: BTreeMap<String, Vec<SearchResult>> = BTreeMap::new();
        for inst in connected_instances {
            let Some(discovered) = inst.discovered_tools.as_ref() else {
                continue;
            };
            let mut inst_def = t.def.clone();
            // Calls the core overlay directly rather than the
            // `overlay_instance_discovered_tools` row wrapper: search carries a
            // projected `InstanceRow`, not a `ServiceInstanceRow`.
            overslash_core::openapi::overlay_discovered_tools(&mut inst_def, discovered);
            for (action_key, action) in inst_def.actions.iter() {
                if t.def.actions.contains_key(action_key) {
                    // Already scored + emitted in the template loop above.
                    continue;
                }
                let score = score_of(&inst_def, action_key, action);
                if score < MIN_SCORE {
                    continue;
                }
                let inst_ref = InstanceRef::for_action(inst, action);
                let candidate = row(action_key, action, score, Vec::new());
                let rows = discovered_rows.entry(action_key.clone()).or_default();
                // Merge only when the two instances advertise the same
                // contract. Different server versions can expose one tool
                // name with different params; collapsing those would show
                // one instance's schema for the other.
                match rows.iter_mut().find(|r| same_contract(r, &candidate)) {
                    Some(existing) => {
                        existing.instances.push(inst_ref);
                        existing.score = Some(existing.score.map_or(score, |s| s.max(score)));
                    }
                    None => rows.push(SearchResult {
                        instances: vec![inst_ref],
                        ..candidate
                    }),
                }
            }
        }
        scored.extend(discovered_rows.into_values().flatten());
    }

    // Instances arrive in DB order; sort for byte-stable output.
    for r in &mut scored {
        r.instances.sort_by(|a, b| a.service.cmp(&b.service));
    }
    scored.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.template.cmp(&b.template))
            .then_with(|| a.action.cmp(&b.action))
    });
    scored.truncate(limit);

    let mode = if !emb_scores.is_empty() {
        "hybrid"
    } else {
        "keyword"
    };
    overslash_metrics::search::record_query(mode, "ok");
    Ok(Json(SearchResponse {
        query: q.to_string(),
        results: scored,
    }))
}

/// Whether two rows for the same action advertise the same caller-facing
/// contract, so their instances can share one row.
fn same_contract(a: &SearchResult, b: &SearchResult) -> bool {
    a.description == b.description
        && a.risk.map(|r| r.display_risk()) == b.risk.map(|r| r.display_risk())
        && a.paginated == b.paginated
        && a.additional_properties == b.additional_properties
        && serde_json::to_value(&a.params).ok() == serde_json::to_value(&b.params).ok()
}

/// Resolves the set of visible service templates and active instances for
/// the caller, applying the same global-tier filter and group-ceiling
/// machinery as `routes/services.rs::list_services`.
async fn collect_visible_templates(
    state: &AppState,
    ext: &axum::http::Extensions,
    auth: &AuthContext,
    scope: &OrgScope,
) -> Result<(
    Vec<TemplateCandidate>,
    HashMap<String, Vec<InstanceRow>>,
    HashSet<String>,
)> {
    let global_filter = visible_global_filter(state, ext, auth.org_id).await?;
    let user_templates_allowed = org_repo::get_allow_user_templates(state.db(ext), auth.org_id)
        .await?
        .unwrap_or(false);

    // Visibility goes through `get_visible_service_ids` for any identity-bound
    // call so the search/list view stays consistent with what `load_ceiling`
    // enforces at action time. Org-level keys (no identity) bypass — they see
    // every service in the org.
    let (ceiling_user_id, visible_instance_ids) = if let Some(identity_id) = auth.identity_id {
        let ceiling_user_id = group_ceiling::resolve_ceiling_user_id(scope, identity_id).await?;
        let visible_ids = scope.get_visible_service_ids(ceiling_user_id).await?;
        (Some(ceiling_user_id), Some(visible_ids))
    } else {
        (None, None)
    };

    let mut templates: Vec<TemplateCandidate> = Vec::new();

    for svc in state.registry.all() {
        if !is_global_visible(&global_filter, &svc.key) {
            continue;
        }
        templates.push(TemplateCandidate {
            tier: "global",
            def: svc.clone(),
        });
    }

    for t in service_template::list_available(state.db(ext), auth.org_id, auth.identity_id).await? {
        let is_user_tier = t.owner_identity_id.is_some();
        if is_user_tier && !user_templates_allowed {
            continue;
        }
        // Resolve through the layered-template fold so a derived layer's masked
        // surface (and hidden actions) are what search advertises.
        let def = crate::services::template_resolve::resolve_definition(
            state.db(ext),
            &state.registry,
            auth.org_id,
            auth.identity_id,
            &t.key,
        )
        .await?;
        templates.push(TemplateCandidate {
            tier: if is_user_tier { "user" } else { "org" },
            def,
        });
    }

    let instances = scope
        .list_available_service_instances_with_groups(
            auth.identity_id,
            ceiling_user_id,
            visible_instance_ids.as_deref(),
        )
        .await?;

    // Batch-load pinned connections so we can surface `account_email` per
    // instance without an N+1 — only pins the call path would use
    // (`usable_pins`), so a foreign pin never shows a colleague's account.
    let pins_by_instance = crate::services::platform_services::usable_pins(
        scope,
        instances
            .iter()
            .filter_map(|r| r.connection_id.map(|c| (r.id, r.owner_identity_id, c))),
    )
    .await?;

    // Provider key per template (OAuth templates only), so instances without an
    // explicit connection binding can auto-resolve their owner-provider
    // connection — the same connection the exec path / scope-gate would pick.
    let provider_by_template: HashMap<&str, &str> = templates
        .iter()
        .filter_map(|t| template_oauth_provider(&t.def).map(|p| (t.def.key.as_str(), p)))
        .collect();

    // Auto-resolve owner-provider connections for instances with no explicit
    // binding, mirroring `kernel_list_services`. Deduped by (owner, provider).
    let mut conn_by_owner_provider: HashMap<(Uuid, String), Option<Vec<String>>> = HashMap::new();
    let mut looked_up: HashSet<(Uuid, String)> = HashSet::new();
    for r in &instances {
        if r.status != "active" || r.connection_id.is_some() {
            continue;
        }
        let (Some(owner), Some(provider)) = (
            r.owner_identity_id,
            provider_by_template.get(r.template_key.as_str()).copied(),
        ) else {
            continue;
        };
        let key = (owner, provider.to_string());
        if !looked_up.insert(key.clone()) {
            continue;
        }
        if let Ok(Some(conn)) = UserScope::new(auth.org_id, owner, scope.db().clone())
            .find_my_connection_by_provider(provider)
            .await
        {
            conn_by_owner_provider.insert(key, conn.scopes);
        }
    }

    // Templates that name an identity-bearing config var (`identity: true`),
    // so a secret-based instance can report which account it speaks for.
    let identity_key_by_template: HashMap<&str, &str> = templates
        .iter()
        .filter_map(|t| t.def.identity_config_key().map(|k| (t.def.key.as_str(), k)))
        .collect();

    let mut instances_by_template: HashMap<String, Vec<InstanceRow>> = HashMap::new();
    // Templates the caller already has a half-finished instance of.
    //
    // Collected in the same pass that *drops* those rows, because they are two
    // halves of one fact: a `pending_setup` instance is invisible to search by
    // design (it is not callable), but telling the caller nothing means the
    // catalog row reappears with a `create_service` chain — and the second
    // `create_service` collides on the unique name index, which is
    // status-agnostic. See `build_setup_steps`.
    let mut awaiting_setup: HashSet<String> = HashSet::new();
    for r in instances {
        if r.status != "active" {
            if r.status == crate::services::platform_services::PENDING_SETUP {
                awaiting_setup.insert(r.template_key.clone());
            }
            continue;
        }
        let bound_conn = pins_by_instance.get(&r.id);
        // A bound OAuth connection is authoritative — it is the account the
        // call actually authenticates as. The config value is the fallback for
        // secret-based instances, which have no connection to ask.
        let account_email = bound_conn
            .and_then(|c| c.account_email.clone())
            .or_else(|| {
                let key = identity_key_by_template.get(r.template_key.as_str())?;
                r.config
                    .0
                    .get(*key)
                    .map(String::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string)
            });
        let scopes = if r.connection_id.is_some() {
            match pins_by_instance.get(&r.id) {
                Some(c) => InstanceScopes::from_recorded(c.scopes.as_deref()),
                None => InstanceScopes::NoConnection,
            }
        } else if let (Some(owner), Some(provider)) = (
            r.owner_identity_id,
            provider_by_template.get(r.template_key.as_str()).copied(),
        ) {
            match conn_by_owner_provider.get(&(owner, provider.to_string())) {
                Some(opt) => InstanceScopes::from_recorded(opt.as_deref()),
                None => InstanceScopes::NoConnection,
            }
        } else {
            InstanceScopes::NoConnection
        };
        instances_by_template
            .entry(r.template_key.clone())
            .or_default()
            .push(InstanceRow {
                name: r.name,
                account_email,
                // Relative to the instance, as on the services API.
                secret_name: r.secret_name.as_deref().map(|v| {
                    crate::services::secret_paths::relative_to_instance(
                        r.owner_identity_id,
                        ceiling_user_id,
                        v,
                    )
                }),
                scopes,
                discovered_tools: r.discovered_tools.map(|j| j.0),
            });
    }

    Ok((templates, instances_by_template, awaiting_setup))
}

struct TemplateCandidate {
    tier: &'static str,
    def: ServiceDefinition,
}

// Reproduce the global-template visibility filter used by routes/templates.rs.
// Kept inline (not imported) to avoid cross-route coupling; the logic is
// two lines of SQL wrapped in a hash-set check.
async fn visible_global_filter(
    state: &AppState,
    ext: &axum::http::Extensions,
    org_id: Uuid,
) -> Result<Option<HashSet<String>>> {
    let enabled = org_repo::get_global_templates_enabled(state.db(ext), org_id)
        .await?
        .unwrap_or(true);
    if enabled {
        return Ok(None);
    }
    let keys =
        overslash_db::repos::enabled_global_template::list_enabled_keys(state.db(ext), org_id)
            .await?;
    Ok(Some(keys.into_iter().collect()))
}

fn is_global_visible(filter: &Option<HashSet<String>>, key: &str) -> bool {
    match filter {
        None => true,
        Some(set) => set.contains(key),
    }
}
