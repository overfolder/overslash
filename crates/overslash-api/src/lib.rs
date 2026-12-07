// The OAuth-shaped typed-error variants on `AppError` (`NeedsAuthentication`,
// `ReauthRequired`, `MissingScopes`) carry three URL flavors (gated /
// shortened / raw upstream) plus contextual ids — see the doc-comment on
// each variant for the wire contract. Boxing the variants to shrink
// `Result<_, AppError>` to clippy's default 128-byte threshold would add an
// allocation on every cold error path and complicate ~10 match sites for no
// runtime benefit. Suppress the size lint instead.
#![allow(clippy::result_large_err)]

#[cfg(test)]
mod binding_guard;
pub mod config;
pub mod cookies;
pub mod error;
pub mod extractors;
pub mod impersonation;
pub mod middleware;
pub mod ownership;
pub mod routes;
pub mod services;
pub mod state;

pub use state::{AppState, TestPoolId, TestResourceResolver, TestResources};

use std::sync::Arc;

use axum::Router;
use axum::http::{HeaderName, HeaderValue, Method, header};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tower_http::{
    compression::CompressionLayer,
    cors::{AllowOrigin, CorsLayer},
    trace::TraceLayer,
};

use crate::config::Config;
use overslash_core::embeddings::{DisabledEmbedder, Embedder};
use overslash_core::registry::ServiceRegistry;

/// Create the application router with all routes and middleware.
pub async fn create_app(mut config: Config) -> anyhow::Result<Router> {
    // Validate the master-key keyring eagerly — `Config::keyring()` is the
    // only place that enforces the `active_id > previous_id` invariant
    // (and the hex-parse of `SECRETS_ENCRYPTION_KEY[_PREVIOUS]`). Without
    // this check the misconfigured deploy would boot fine and 500 on the
    // first encrypt/decrypt request, which is exactly what Seer flagged on
    // PR #287. Same fail-fast posture as the Stripe price-id resolution
    // below.
    config.keyring().map_err(|e| {
        anyhow::anyhow!(
            "invalid SECRETS_ENCRYPTION_KEY configuration: {e} — fix the env vars and redeploy"
        )
    })?;

    let metrics_handle = overslash_metrics::setup();
    overslash_metrics::webhooks::init();

    // Request-handler pool. Explicitly sized (was a bare `PgPool::connect`,
    // which uses sqlx's default `max_connections = 10`). Ten connections shared
    // by every HTTP handler *and* the ~7 background loops (below) starved under
    // burst on overslash-dev: the 30s acquire timeout fired and outbound
    // `connection.*` webhooks were dropped. Postgres' app ceiling (~97) is not
    // the constraint — per-instance pool sizing is. Cloud Run maxScale 3 × 25 =
    // 75 leaves headroom. The background loops now get their own pool so a
    // webhook/expiry burst can't starve request handling.
    let db = PgPoolOptions::new()
        .max_connections(config.db_max_connections)
        .min_connections(config.db_min_connections)
        .acquire_timeout(std::time::Duration::from_secs(
            config.db_acquire_timeout_secs,
        ))
        .connect(&config.database_url)
        .await?;

    // Dedicated, small pool for detached background jobs (expiry sweeps,
    // webhook retry/digest, embedding backfill). Kept separate from `db` so a
    // burst of background work can never exhaust the request-handler pool.
    let background_db = PgPoolOptions::new()
        .max_connections(config.db_background_max_connections)
        .min_connections(0)
        .acquire_timeout(std::time::Duration::from_secs(
            config.db_acquire_timeout_secs,
        ))
        .connect(&config.database_url)
        .await?;

    // Run migrations
    overslash_db::MIGRATOR.run(&db).await?;
    // BI login role (docs/runbooks/bi.md). A malformed password refuses the
    // boot like any other bad config; an unset one means BI is off.
    let bi_password = overslash_env::optional("OVERSLASH_BI_DB_PASSWORD")
        .map(|raw| overslash_db::bi::BiPassword::parse(&raw).unwrap_or_else(|e| panic!("{e}")));
    overslash_db::bi::reconcile_bi_user(&db, bi_password.as_ref()).await;

    // Resolve Stripe price IDs from lookup keys at startup so a misconfigured
    // billing deploy fails fast (not at first checkout). Skip when billing is
    // disabled or the secret key isn't set — the validation in `from_env`
    // already enforces that pairing.
    if config.cloud_billing
        && let Some(secret_key) = config.stripe_secret_key.as_deref()
    {
        let http = reqwest::Client::new();
        config.stripe_eur_price_id = Some(
            routes::billing::resolve_stripe_price_by_lookup_key(
                &http,
                secret_key,
                &config.stripe_eur_lookup_key,
                &config.stripe_api_base,
            )
            .await
            .map_err(|e| {
                anyhow::anyhow!(
                    "failed to resolve EUR Stripe price (lookup_key={}): {e}",
                    config.stripe_eur_lookup_key
                )
            })?,
        );
        config.stripe_usd_price_id = Some(
            routes::billing::resolve_stripe_price_by_lookup_key(
                &http,
                secret_key,
                &config.stripe_usd_lookup_key,
                &config.stripe_api_base,
            )
            .await
            .map_err(|e| {
                anyhow::anyhow!(
                    "failed to resolve USD Stripe price (lookup_key={}): {e}",
                    config.stripe_usd_lookup_key
                )
            })?,
        );
        tracing::info!(
            eur_lookup = %config.stripe_eur_lookup_key,
            usd_lookup = %config.stripe_usd_lookup_key,
            "Resolved Stripe price IDs from lookup keys"
        );
    }

    // Load service registry. Falling back to `with_builtins()` (rather
    // than `default()`) preserves the synthetic `http` pseudo-service even
    // when shipped templates fail to load — without it, `service: "http"`
    // requests would 404 in the same boot where the migration created the
    // `http` service_instances row.
    let template_vars = overslash_core::template_vars::Vars::from_env();
    tracing::info!(
        vars = ?template_vars.iter().map(|(k, _)| k).collect::<Vec<_>>(),
        "Loaded {} template variables",
        template_vars.len()
    );
    let registry =
        ServiceRegistry::load_from_dir(std::path::Path::new(&config.services_dir), template_vars)
            .unwrap_or_else(|e| {
                tracing::warn!("Failed to load service registry: {e}");
                ServiceRegistry::with_builtins()
            });
    tracing::info!("Loaded {} service definitions", registry.len());

    // D42: `sql_policy` is a default-off Cargo feature, so a build can load
    // SQL-annotated templates while carrying no parser. That mode is correct
    // but degraded — every such call classifies write on unknown tables and
    // routes to approval without the statement ever being read — and it is
    // otherwise indistinguishable from a genuinely write-shaped query. Say so
    // once at boot rather than leaving it to be inferred from a Dockerfile.
    // `GET /v1/version` reports the same bit for anyone asking after the fact.
    if !overslash_core::sql_policy::available() {
        let annotated = registry
            .all()
            .into_iter()
            .flat_map(|svc| svc.actions.values())
            .filter(|action| action.params.values().any(|p| p.sql_field.is_some()))
            .count();
        if annotated > 0 {
            tracing::warn!(
                "{annotated} SQL-annotated action(s) loaded but this build has no SQL parser: \
                 every SQL call classifies write on unknown tables and routes to approval. \
                 Rebuild with --features sql_policy to classify for real."
            );
        }
    }

    let (rate_limiter, in_memory_store) =
        services::rate_limit::create_store_with_eviction(&config).await;
    let rate_limit_cache = Arc::new(services::rate_limit::RateLimitConfigCache::new(
        std::time::Duration::from_secs(30),
    ));
    let free_unlimited_cache = Arc::new(services::billing_tier::FreeUnlimitedCache::new(
        std::time::Duration::from_secs(30),
    ));

    let (resolve_cache, in_memory_resolve_cache) =
        services::resolve_cache::create_resolve_cache(&config).await;

    let session_cache = services::user_sessions::cache::create_session_cache(&config).await;

    let (auth_code_store, pending_authorize_store) =
        services::oauth_as::create_stores(&config).await;

    let (embedder, embeddings_available) = init_embeddings(&db).await;

    // Parse the egress allow-list now, so "your outbound reach is wider than
    // the default, and here is exactly how much" lands next to the rest of
    // startup rather than in the middle of the day's traffic — and so a
    // deployment that set the dangerous metadata variable and nothing else
    // hears about it before it wonders why nothing happened.
    services::ssrf_guard::log_egress_configuration();

    // For fixed, operator-configured targets only — see
    // `outbound_tls::guarded_client` for anything a tenant can point. It still
    // follows no redirects: none of its targets need one, and reqwest's default
    // (10 hops, https→http allowed, custom headers and a 307's body carried
    // across hosts) turns any URL-layer check into a suggestion. A target that
    // turns out to need a redirect gets it handled explicitly at its call site.
    let http_client = reqwest::Client::builder()
        .user_agent(services::ssrf_guard::default_user_agent())
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("default reqwest client builds");
    let mailer = services::email::build_mailer(&config, http_client.clone());

    let event_bus = services::events::EventBus::new();

    let state = AppState {
        db,
        config,
        http_client,
        registry: Arc::new(registry),
        rate_limiter,
        rate_limit_cache,
        free_unlimited_cache,
        auth_code_store,
        pending_authorize_store,
        embedder,
        embeddings_available,
        platform_registry: std::sync::Arc::new(services::platform_registry::build_registry()),
        mailer,
        event_bus: event_bus.clone(),
        resolve_cache,
        session_cache,
        test_resources: None,
        background_db: Some(background_db.clone()),
    };

    // Bridge Postgres NOTIFY onto the local bus, and keep the log trimmed.
    // Both run on `background_db`; the listener holds one connection from it
    // for the process lifetime, which `db_background_max_connections` accounts
    // for.
    tokio::spawn(services::events::run_pg_listener(
        background_db.clone(),
        event_bus,
    ));
    tokio::spawn(services::events::run_prune_loop(background_db.clone()));

    // Spawn background tasks. These run on `background_db` (a dedicated small
    // pool) rather than `state.db` (the request-handler pool) so a burst of
    // expiry/webhook work can't starve request handling — the overslash-dev
    // pool-exhaustion incident.
    {
        let db = background_db.clone();
        let system = overslash_db::scopes::SystemScope::new_internal(db.clone());
        // Hoisted out of the task: it is constant for the process lifetime, and
        // reading it inside the `async move` would drag the whole `Config` in.
        let orphan_grace = state.config.orphan_execution_grace_secs();
        let async_cfg = state.config.async_execution.clone();
        let async_queue_ttl = state.config.execution_pending_ttl_secs as i64;
        let async_wall = state.config.async_orphan_grace_secs();
        let elicit_reap_after = state.config.mcp_elicitation_reap_after_secs();
        let elicit_retention = state.config.mcp_elicitation_retention_secs();
        let setup_draft_retention = state.config.setup_draft_retention_secs();
        let sessions_db = db.clone();
        tokio::spawn(async move {
            // Approval expiry loop: expire stale pending approvals every 60s
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                instrumented_step(
                    "approval_expiry",
                    services::approval_expiry::process_expiry(&system),
                    |n| {
                        tracing::info!("Expired {n} stale approvals");
                        for _ in 0..n {
                            overslash_metrics::approvals::record_event("expired", "system");
                        }
                    },
                )
                .await;
                instrumented_step("execution_expiry", system.expire_stale_executions(), |n| {
                    tracing::info!("Expired {n} pending executions")
                })
                .await;
                // Orphaned `executing` rows — API crashed mid-replay. Grace
                // window is the replay wall plus a minute of slack: if the wall
                // had been going to fire it already would have, so anything
                // still `executing` past it lost its process.
                instrumented_step(
                    "orphan_execution_reap",
                    system.expire_orphaned_executions(orphan_grace),
                    |n| tracing::info!("Reaped {n} orphaned executing executions"),
                )
                .await;
                // Async rows are excluded from the reap above (`request IS NULL`)
                // because a worker-run job may legitimately run for many
                // minutes while heartbeating. Liveness for those is the lease,
                // not `started_at`, so they get their own three sweeps.
                //
                // Requeue and exhaust are disjoint by construction (`<` vs
                // `>=` on attempts), so the order here does not matter.
                instrumented_step(
                    "async_lease_requeue",
                    system.requeue_expired_async_leases(async_cfg.max_attempts, async_queue_ttl),
                    |n| tracing::info!("Requeued {n} async executions with expired leases"),
                )
                .await;
                instrumented_step(
                    "async_attempts_exhausted",
                    system.fail_exhausted_async_executions(async_cfg.max_attempts),
                    |n| tracing::info!("Failed {n} async executions that ran out of attempts"),
                )
                .await;
                // Backstop for a worker alive enough to heartbeat but wedged on
                // an upstream that never answers — without this it would hold
                // its lease forever and neither sweep above would see the row.
                instrumented_step(
                    "async_wall_clock",
                    system.fail_async_executions_over_wall(async_wall),
                    |n| tracing::info!("Failed {n} async executions past the wall clock"),
                )
                .await;
                // Hybrid rows are excluded from both reclaim sweeps above, so
                // this is the only thing that reaches one whose replica died
                // mid-call. It fails rather than requeues: the upstream already
                // received the request, and an action call has no idempotency
                // key to make a second send safe.
                instrumented_step(
                    "hybrid_lease_lost",
                    system.fail_expired_hybrid_leases(),
                    |n| tracing::info!("Failed {n} hybrid executions whose replica died"),
                )
                .await;
                instrumented_step("subagent_archive", system.archive_idle_subagents(), |n| {
                    tracing::info!("Archived {n} idle sub-agent identities")
                })
                .await;
                instrumented_step("subagent_purge", system.purge_archived_subagents(), |n| {
                    tracing::info!("Purged {n} archived sub-agent identities")
                })
                .await;
                instrumented_step(
                    "user_session_purge",
                    overslash_db::repos::user_session::purge_stale(
                        &sessions_db,
                        services::user_sessions::RETENTION_SECS,
                    ),
                    |n| tracing::info!("Purged {n} ended dashboard sessions"),
                )
                .await;
                // Service instances whose setup nobody finished. Same kind of
                // sweep as the two above — delete a row whose owner never came
                // back — and the window is derived from the longest setup link
                // that could still fulfil it, so this can never reap an
                // instance out from under a live URL.
                //
                // Only `pending_setup`, never `draft`: the latter is a state a
                // user parks an instance in on purpose. Migration 119 has the
                // argument for why those are separate values.
                instrumented_step(
                    "service_setup_draft_purge",
                    system.purge_expired_setup_drafts(setup_draft_retention),
                    |n| tracing::info!("Purged {n} unverified service setup drafts"),
                )
                .await;
                instrumented_step(
                    "auto_bubble",
                    services::permission_chain::process_auto_bubble(&system),
                    |n| tracing::info!("Auto-bubbled {n} approvals"),
                )
                .await;
                // Reap expired gate-flow rows. Both `oauth_connection_flows`
                // and `mcp_upstream_flows` carry a 10-minute TTL but
                // accumulate indefinitely if the user never clicks the
                // gated URL — agents that retry an unauthenticated action
                // would otherwise grow this table without bound.
                instrumented_step(
                    "oauth_connection_flow_expiry",
                    async { overslash_db::repos::oauth_connection_flow::delete_expired(&db).await },
                    |n| tracing::info!("Expired {n} oauth_connection_flows"),
                )
                .await;
                instrumented_step(
                    "mcp_upstream_flow_expiry",
                    async { overslash_db::repos::mcp_upstream_flow::delete_expired(&db).await },
                    |n| tracing::info!("Expired {n} mcp_upstream_flows"),
                )
                .await;
                // Same reasoning, one row per `deliver: "url"` call. Expired
                // tokens are already unredeemable — `claim` matches on
                // `expires_at > now()` — so this only reclaims space.
                instrumented_step(
                    "download_token_expiry",
                    async { overslash_db::repos::download_token::prune_expired(&db).await },
                    |n| tracing::info!("Expired {n} download_tokens"),
                )
                .await;
                // The inbound half. Kept separate from the sweep above rather
                // than folded into it because the tables are separate for a
                // reason — an upload token is single-use, a download token is
                // not — and a shared prune would be the first place that
                // distinction quietly stopped mattering.
                instrumented_step(
                    "upload_token_expiry",
                    async { overslash_db::repos::upload_token::prune_expired(&db).await },
                    |n| tracing::info!("Expired {n} upload_tokens"),
                )
                .await;
                // Staged bytes and unredeemed reservations alike. A row a
                // pending approval pinned outlives its TTL until the pin lapses.
                instrumented_step(
                    "staged_upload_expiry",
                    async { overslash_db::repos::staged_upload::prune_expired(&db).await },
                    |n| tracing::info!("Expired {n} staged_uploads"),
                )
                .await;
                // Stored results for truncated compact renders (D61). Ordering
                // against the sweep above is irrelevant: the FK from
                // `download_tokens.call_result_id` cascades, so pruning a
                // result reaps the token pointing at it either way.
                instrumented_step(
                    "call_result_expiry",
                    async { overslash_db::repos::call_result::prune_expired(&db).await },
                    |n| tracing::info!("Expired {n} call_results"),
                )
                .await;
                // `pending_mcp_elicitations` in two phases, for the same
                // reason `subagent_archive` precedes `subagent_purge`: the two
                // halves retire a row for different reasons and want separate
                // counters. First cancel rows whose originator pod died —
                // until they reach a terminal status they keep suppressing
                // auto-call on their approval. Then delete terminal rows,
                // which is what actually bounds the table: `final_response`
                // holds an `ApprovalResponse` snapshot, `disclosed_fields`
                // included, and nothing reads it once the SSE stream is gone.
                instrumented_step(
                    "mcp_elicitation_reap",
                    async {
                        overslash_db::repos::mcp_elicitation::cancel_orphaned(
                            &db,
                            elicit_reap_after,
                        )
                        .await
                    },
                    |n| tracing::info!("Cancelled {n} orphaned MCP elicitations"),
                )
                .await;
                instrumented_step(
                    "mcp_elicitation_purge",
                    async {
                        overslash_db::repos::mcp_elicitation::purge_terminal(&db, elicit_retention)
                            .await
                    },
                    |n| tracing::info!("Purged {n} stale MCP elicitations"),
                )
                .await;
                // URL-mode answers: read only while the stream that opened
                // them is alive, which the same poll ceiling bounds.
                instrumented_step(
                    "mcp_url_elicitation_purge",
                    async {
                        overslash_db::repos::mcp_url_elicitation::purge(&db, elicit_retention).await
                    },
                    |n| tracing::info!("Purged {n} stale MCP URL elicitations"),
                )
                .await;
            }
        });

        // Webhook retry loop
        tokio::spawn(services::webhook_dispatcher::spawn_retry_loop(
            background_db.clone(),
        ));

        // Webhook DLQ digest (daily, 13:00 UTC). Idempotent across replicas
        // via `webhook_digest_runs` claim row — every replica that boots
        // wakes at the anchor and races to send each org's digest exactly
        // once. See services::webhook_digest.
        tokio::spawn(services::webhook_digest::spawn_digest_loop(
            background_db.clone(),
            state.mailer.clone(),
            state.config.public_url.clone(),
        ));

        // Google Workspace Directory group sync: the periodic sweep and the
        // "Sync now" queue. Replicas share work through row leases on
        // `org_google_directory_configs`. See services::google_directory_worker.
        {
            let mut worker_state = state.clone();
            worker_state.db = background_db.clone();
            tokio::spawn(services::google_directory_worker::spawn_loop(worker_state));
        }

        // Rate limit eviction loop. The config/billing caches always need
        // eviction — their resolve paths only check TTL on read, so stale
        // entries otherwise accumulate for the life of the process (slow
        // memory growth on long-lived instances). The counter store is
        // evicted too when running in-memory.
        {
            let rate_limit_cache = state.rate_limit_cache.clone();
            let free_unlimited_cache = state.free_unlimited_cache.clone();
            let resolve_cache_evict = in_memory_resolve_cache.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                    let start = std::time::Instant::now();
                    if let Some(store) = &in_memory_store {
                        store.evict_expired();
                    }
                    rate_limit_cache.evict_expired();
                    free_unlimited_cache.evict_expired();
                    // Same tick as the two above; only the in-memory backend
                    // needs it, as Valkey expires its own keys via `SET .. EX`.
                    if let Some(store) = &resolve_cache_evict {
                        store.evict_expired();
                    }
                    overslash_metrics::background::record_tick(
                        "rate_limit_evict",
                        "ok",
                        start.elapsed(),
                    );
                    overslash_metrics::background::set_last_success("rate_limit_evict");
                }
            });
        }

        // Async execution worker. Spawned only when the flag is on, so a
        // flag-off deployment installs neither the worker nor a signal
        // handler and behaves bit-identically to before this feature.
        //
        // The signal handler exists solely so the worker can hand its leases
        // back before Cloud Run's SIGKILL — it is deliberately not wired into
        // `axum::serve(...).with_graceful_shutdown(...)`; see
        // `services::shutdown` for why draining HTTP would be worse than
        // useless here.
        if state.config.async_execution.enabled {
            services::shutdown::install_signal_handler();
            tokio::spawn(services::async_executor::run(
                state.clone(),
                background_db.clone(),
            ));
        }

        // DB pool stats poller — emits gauge every 30s. Deliberately reports
        // the *request-handler* pool (`state.db`), the one whose saturation
        // drops user-facing requests; the background pool is small and bounded
        // by design.
        {
            let db = state.db.clone();
            tokio::spawn(async move {
                let interval = std::time::Duration::from_secs(30);
                loop {
                    tokio::time::sleep(interval).await;
                    let start = std::time::Instant::now();
                    let active = db.size();
                    let idle = db.num_idle() as u32;
                    let active_only = active.saturating_sub(idle);
                    overslash_metrics::db::record_pool(active_only, idle);
                    overslash_metrics::background::record_tick(
                        "db_pool_poller",
                        "ok",
                        start.elapsed(),
                    );
                    overslash_metrics::background::set_last_success("db_pool_poller");
                }
            });
        }

        // Embedding backfill — only runs when the preflight passed and the
        // embedder is real. Spawns detached; search stays usable while it
        // progresses because keyword+fuzzy covers gaps until vectors land.
        if state.embeddings_available {
            let db = background_db.clone();
            let registry = Arc::clone(&state.registry);
            let embedder = Arc::clone(&state.embedder);
            tokio::spawn(async move {
                services::embedding_backfill::run_once(db, registry, embedder).await;
            });
        }
    }

    let billing_api_routes = if state.config.cloud_billing {
        routes::billing::router()
    } else {
        Router::new()
    };

    // Stripe webhook lives outside rate limiting so bursts of Stripe retries
    // are never rejected, and the raw body is available for sig verification.
    let stripe_webhook_routes = if state.config.cloud_billing {
        routes::billing::webhook_router()
    } else {
        Router::new()
    };

    let rate_limited_routes = Router::new()
        .merge(routes::orgs::router())
        .merge(routes::instance::router())
        .merge(routes::identities::router())
        .merge(routes::api_keys::router())
        .merge(routes::secrets::router())
        .merge(routes::secret_requests::router())
        .merge(routes::permissions::router())
        .merge(routes::actions::router())
        .merge(routes::approvals::router())
        .merge(routes::executions::router())
        .merge(routes::audit::router())
        .merge(routes::webhooks::router())
        .merge(routes::search::router())
        .merge(routes::services::router())
        .merge(routes::templates::router())
        .merge(routes::connections::router())
        .merge(routes::byoc_credentials::router())
        .merge(routes::oauth_providers::router())
        .merge(routes::auth::router())
        .merge(routes::dev_e2e::router())
        .merge(routes::events::router())
        .merge(routes::preferences::router())
        .merge(routes::oauth_mcp_clients::router())
        .merge(routes::org_idp_configs::router())
        .merge(routes::org_invites::router())
        .merge(routes::account_invitations::router())
        .merge(routes::org_members::router())
        .merge(routes::org_oauth_credentials::router())
        .merge(routes::org_service_keys::router())
        .merge(routes::groups::router())
        .merge(routes::directory_groups::router())
        .merge(routes::google_directory::router())
        .merge(routes::rate_limits::router())
        .merge(billing_api_routes)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::rate_limit::rate_limit_middleware,
        ));

    // CORS is split in two:
    //
    //   * `cors_global` — covers the dashboard API surface (`/v1/*`,
    //     auth, billing, etc.). Allows only the dashboard origin(s).
    //     `DASHBOARD_ORIGIN` accepts:
    //       - "*localhost*" (default): any http localhost / 127.0.0.1
    //         origin on any port — needed because worktrees pick
    //         dynamic dashboard ports.
    //       - a comma-separated list of explicit origins. Entries
    //         beginning with `https://*.` (or `http://*.`) are treated
    //         as single-label wildcard subdomain patterns
    //         (e.g. `https://*.app.overslash.com`) so per-org dashboard
    //         subdomains all match without enumerating every slug.
    //
    //   * `cors_mcp` — covers `/mcp` and the OAuth metadata / DCR /
    //     token endpoints. Allows the dashboard origin(s) PLUS any
    //     entries in `MCP_EXTRA_ORIGINS`. This is where we let a
    //     locally-run MCP Inspector (e.g. `http://localhost:6274`)
    //     complete the OAuth handshake without giving it the ability
    //     to read `/v1/*` cross-origin (which would expose secrets and
    //     connections from a logged-in user's session).
    let dashboard_allow_origin =
        build_allow_origin(&state.config.dashboard_origin, "DASHBOARD_ORIGIN")?;
    let mcp_allow_origin = {
        let combined = if state.config.mcp_extra_origins.trim().is_empty() {
            state.config.dashboard_origin.clone()
        } else {
            format!(
                "{},{}",
                state.config.dashboard_origin.trim(),
                state.config.mcp_extra_origins.trim()
            )
        };
        build_allow_origin(&combined, "DASHBOARD_ORIGIN+MCP_EXTRA_ORIGINS")?
    };

    let cors_global = base_cors_layer().allow_origin(dashboard_allow_origin);
    let cors_mcp = base_cors_layer().allow_origin(mcp_allow_origin);

    // MCP transport + OAuth handshake. `cors_mcp` is wider (allows the
    // Inspector origin); the layer is attached to this subrouter only.
    let mcp_oauth_routes = mcp_oauth_routes(&state).layer(cors_mcp);

    // Everything else gets `cors_global`, scoped via a sibling subrouter
    // so the two CORS layers don't compose (an outer cors_global would
    // reject the Inspector origin during preflight before cors_mcp could
    // see it). `oauth::consent_router` lives here — even though it's
    // part of the OAuth flow, it serves dashboard-only `/v1/oauth/consent/*`
    // endpoints that leak pending-request metadata and must NOT be readable
    // from the Inspector origin.
    // `/v1/actions/validate` is a dry-run probe: cheap, side-effect-free,
    // and explicitly exempted from rate limiting so callers can pre-flight
    // bad params without burning quota. Same auth + CORS as the rest of
    // the dashboard API surface; only the rate-limit layer is dropped.
    let validate_routes = routes::actions::validate_router();

    let global_routes = Router::new()
        .merge(routes::health::router())
        .merge(routes::version::router())
        .merge(routes::skill_md::router())
        // Built-in service icons. Outside auth for the same reason as
        // /SKILL.md: an <img> carries no Authorization header, and
        // cross-origin it carries no cookie either.
        .merge(routes::icons::router())
        .merge(routes::oauth_upstream::router())
        .merge(routes::oauth::consent_router())
        // Public one-click unsubscribe — must stay outside auth + rate-limit
        // layers because email clients and recipients clicking from inboxes
        // have no session cookie. The token in the URL is the sole authority.
        .merge(routes::unsubscribe::router())
        // Deferred-download redemption. Outside auth for the same reason: the
        // fetcher (curl in a sandbox, a browser) is deliberately not the
        // caller and holds none of its credentials. Outside the rate-limit
        // layer because that layer keys on an API-key prefix these requests
        // don't have — the handler throttles per-IP itself.
        .merge(routes::downloads::router())
        // Upload redemption, and the same reasoning inverted: the process
        // pushing the bytes is not the caller either, and the token is the sole
        // authority for one push.
        .merge(routes::uploads::router())
        .merge(stripe_webhook_routes)
        .merge(validate_routes)
        .merge(rate_limited_routes)
        .layer(cors_global);

    let app = Router::new()
        .merge(mcp_oauth_routes)
        .merge(global_routes)
        // Inside the subdomain layer: a dead session cookie is gone from the
        // request before any extractor, limiter or handler reads it.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::session_gate::session_gate,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::subdomain::subdomain_middleware,
        ))
        .with_state(state)
        // /internal/metrics is mounted outside subdomain + rate-limit middleware
        // so the GMP / OTel sidecar can scrape it over loopback unconditionally.
        .merge(overslash_metrics::metrics_router(metrics_handle))
        .layer(CompressionLayer::new())
        // Outside compression and every router, so 404s, CORS preflights
        // and `/internal/metrics` carry the baseline too. Sets each header
        // only when the handler did not.
        .layer(axum::middleware::from_fn(
            middleware::security_headers::security_headers,
        ))
        .layer(axum::middleware::from_fn(
            overslash_metrics::http::middleware,
        ))
        .layer(
            TraceLayer::new_for_http().make_span_with(|request: &axum::http::Request<_>| {
                tracing::debug_span!(
                    "request",
                    method = %request.method(),
                    uri = %request.uri(),
                    version = ?request.version(),
                    org = tracing::field::Empty,
                )
            }),
        );

    Ok(app)
}

/// The MCP transport and the OAuth handshake around it, behind their own
/// throttle (`middleware::ingress_rate_limit`): per client IP on `/oauth/*`,
/// a stricter per-IP cap on Dynamic Client Registration, per MCP client on
/// `/mcp`. Outside the `/v1` rate-limit layer, which keys on credentials most
/// of these requests do not have yet. `pub` so the test harness mounts the
/// same throttled subrouter production does.
pub fn mcp_oauth_routes(state: &AppState) -> Router<AppState> {
    Router::new()
        .merge(routes::oauth_as::router())
        .merge(routes::oauth::router())
        .merge(routes::mcp::router())
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::ingress_rate_limit::ingress_rate_limit_middleware,
        ))
}

/// Parse a comma-separated CORS origin spec into a tower-http `AllowOrigin`.
///
/// Accepts:
///   - the `*localhost*` sentinel (any http localhost / 127.0.0.1 origin on
///     any port — used in local/worktree dev where the dashboard port is
///     dynamic);
///   - explicit origins (e.g. `https://app.example.com`);
///   - single-label wildcard subdomain patterns (e.g.
///     `https://*.app.example.com`) — match any single DNS label between
///     scheme and suffix, so per-org subdomains like
///     `https://acme.app.example.com` are allowed without enumerating slugs,
///     while `https://evil.attacker.app.example.com` is rejected.
///
/// All three forms can be mixed in one spec.
fn build_allow_origin(raw: &str, env_var: &str) -> anyhow::Result<AllowOrigin> {
    let mut allow_localhost = false;
    let mut explicit: Vec<HeaderValue> = Vec::new();
    let mut wild: Vec<(String, String)> = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if entry == "*localhost*" {
            allow_localhost = true;
        } else if let Some(rest) = entry.strip_prefix("https://*.") {
            wild.push(("https://".into(), format!(".{rest}")));
        } else if let Some(rest) = entry.strip_prefix("http://*.") {
            wild.push(("http://".into(), format!(".{rest}")));
        } else {
            explicit.push(
                entry
                    .parse::<HeaderValue>()
                    .map_err(|e| anyhow::anyhow!("invalid {env_var} entry {entry:?}: {e}"))?,
            );
        }
    }
    Ok(AllowOrigin::predicate(move |origin: &HeaderValue, _req| {
        if explicit.iter().any(|e| e == origin) {
            return true;
        }
        let Ok(o) = origin.to_str() else {
            return false;
        };
        if allow_localhost
            && (o.starts_with("http://localhost:")
                || o.starts_with("http://127.0.0.1:")
                || o == "http://localhost"
                || o == "http://127.0.0.1")
        {
            return true;
        }
        wild.iter().any(|(scheme, suffix)| {
            let Some(rest) = o.strip_prefix(scheme.as_str()) else {
                return false;
            };
            let Some(label_end) = rest.find(suffix.as_str()) else {
                return false;
            };
            let label = &rest[..label_end];
            let tail = &rest[label_end + suffix.len()..];
            !label.is_empty() && !label.contains('.') && tail.is_empty()
        })
    }))
}

/// Shared `CorsLayer` config for both the global and MCP/OAuth route groups.
/// Only the allowed-origin set differs between the two — everything else
/// (methods, headers, credentials, exposed response headers) is identical.
fn base_cors_layer() -> CorsLayer {
    CorsLayer::new()
        .allow_credentials(true)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::CONTENT_TYPE,
            header::AUTHORIZATION,
            HeaderName::from_static("mcp-session-id"),
            HeaderName::from_static("mcp-protocol-version"),
            HeaderName::from_static("last-event-id"),
        ])
        // Browser-based MCP clients (e.g. MCP Inspector) need to read these
        // back across origins: `Mcp-Session-Id` is part of Streamable HTTP,
        // and `WWW-Authenticate` carries the `resource_metadata=` discovery
        // hint emitted by `/mcp` 401s.
        .expose_headers([
            HeaderName::from_static("mcp-session-id"),
            header::WWW_AUTHENTICATE,
        ])
}

/// Run one background-loop step and emit the matching metrics. `task` becomes
/// the metric label and the silent-hang alert key, so it must stay stable.
/// `on_change` only runs when the step did real work (`Ok(n)` with `n > 0`)
/// — keeping the existing log behavior identical to the pre-instrumented loop.
async fn instrumented_step<E: std::fmt::Display>(
    task: &'static str,
    fut: impl std::future::Future<Output = Result<u64, E>>,
    on_change: impl FnOnce(u64),
) {
    let start = std::time::Instant::now();
    let result = fut.await;
    let status = match &result {
        Ok(0) => "noop",
        Ok(_) => "ok",
        Err(_) => "err",
    };
    overslash_metrics::background::record_tick(task, status, start.elapsed());
    if result.is_ok() {
        overslash_metrics::background::set_last_success(task);
    }
    match result {
        Ok(n) if n > 0 => on_change(n),
        Ok(_) => {}
        Err(e) => tracing::error!("{task} error: {e}"),
    }
}

/// Construct the embedding backend for this process lifetime.
///
/// Order of precedence:
///   1. `OVERSLASH_EMBEDDINGS=off` → always return [`DisabledEmbedder`].
///      Honored even when pgvector is present so operators can explicitly
///      opt out without rebuilding.
///   2. Otherwise: probe pgvector availability via `pg_extension`. If
///      missing, warn and return [`DisabledEmbedder`] — the search
///      endpoint still works, just without the cosine signal.
///   3. If pgvector is present and embeddings are enabled, initialize the
///      real [`FastembedEmbedder`] (or fall through to disabled if the
///      model init itself fails — e.g. HuggingFace download in an
///      airgapped env).
///
/// Returns `(embedder, embeddings_available)`. `embeddings_available` is
/// `true` only when both the backend is real *and* the vector store exists
/// to write to — the endpoint uses this flag to decide whether the cosine
/// query is worth issuing at all.
pub async fn init_embeddings(db: &PgPool) -> (Arc<dyn Embedder>, bool) {
    let env_flag = overslash_env::or_default("OVERSLASH_EMBEDDINGS", "on");
    if env_flag.eq_ignore_ascii_case("off") {
        if has_pgvector(db).await {
            tracing::info!(
                "pgvector available but embeddings disabled via OVERSLASH_EMBEDDINGS=off"
            );
        } else {
            tracing::info!("embeddings disabled via OVERSLASH_EMBEDDINGS=off");
        }
        return (Arc::new(DisabledEmbedder) as Arc<dyn Embedder>, false);
    }

    if !has_pgvector(db).await {
        tracing::warn!(
            "pgvector extension not present; semantic search disabled, \
             falling back to keyword + fuzzy"
        );
        return (Arc::new(DisabledEmbedder) as Arc<dyn Embedder>, false);
    }

    #[cfg(feature = "embeddings")]
    {
        // fastembed downloads the model through hf-hub's ureq client, which
        // uses the process-default rustls provider and falls back to ring
        // (classical key exchange only) when none is installed. The binary
        // installed it already; this covers in-process callers (tests).
        overslash_tls::install_default_provider();
        let cache_dir =
            overslash_env::optional("OVERSLASH_EMBED_CACHE_DIR").map(std::path::PathBuf::from);
        match overslash_core::embeddings::FastembedEmbedder::new(cache_dir) {
            Ok(e) => {
                tracing::info!("semantic search enabled (pgvector + fastembed/bge-small-en-v1.5)");
                (Arc::new(e) as Arc<dyn Embedder>, true)
            }
            Err(err) => {
                tracing::warn!("fastembed init failed; falling back to keyword + fuzzy: {err}");
                (Arc::new(DisabledEmbedder), false)
            }
        }
    }
    #[cfg(not(feature = "embeddings"))]
    {
        tracing::info!(
            "overslash-api built without `embeddings` feature; semantic search disabled"
        );
        (Arc::new(DisabledEmbedder), false)
    }
}

/// Probe whether the `vector` extension is installed in the connected
/// Postgres. Cheap single-row query; runs once at boot. Uses a runtime
/// sqlx call so it doesn't force the compile-time macro to know about the
/// vector extension — the rest of the embeddings machinery is similarly
/// macro-free (see `overslash_db::repos::service_action_embedding`).
#[allow(clippy::disallowed_methods)]
async fn has_pgvector(db: &PgPool) -> bool {
    match sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'vector')",
    )
    .fetch_one(db)
    .await
    {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!("pgvector preflight failed: {e}");
            false
        }
    }
}
