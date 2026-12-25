//! Shared test helpers for integration tests.
#![allow(dead_code, unused_imports)]
// Test setup requires dynamic SQL for updating provider endpoints, creating template DBs, etc.
#![allow(clippy::disallowed_methods)]

pub mod shared_router;
pub mod sse;
pub use shared_router::{ResourceGuard, start_api_shared};

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Once, OnceLock};

use reqwest::Client;
use serde_json::{Value, json};
use sqlx::{Connection, PgPool, Row};
use tokio::net::TcpListener;
use uuid::Uuid;

/// Shared template DB name. Created once per Postgres instance, never dropped.
/// Concurrent test processes (e.g. nextest) coordinate via a Postgres advisory
/// lock so exactly one creates+migrates it; the rest wait, then `CREATE
/// DATABASE … TEMPLATE` from it.
const TEMPLATE_DB_NAME: &str = "overslash_test_template";
/// Arbitrary key for the advisory lock used to serialize template creation.
const TEMPLATE_LOCK_KEY: i64 = 0x0_5_0_E_5_7_5_7;

/// Second-tier template: migration template + standard org/user/key/group
/// bootstrap already applied. Tests clone from this to skip the 11 HTTP
/// requests that `run_standard_bootstrap` performs.
const BOOTSTRAPPED_DB_NAME: &str = "overslash_test_bootstrapped";
const BOOTSTRAPPED_LOCK_KEY: i64 = 0x0_5_B_0_0_7;

/// Fixtures baked into the bootstrapped template.
#[derive(Clone, Debug)]
pub struct BootstrapFixtures {
    pub org_id: Uuid,
    pub org_key: String,
    pub admin_key: String,
    pub write_key: String,
    pub read_key: String,
    pub user_ids: [Uuid; 3],
}

static BOOTSTRAP_FIXTURES: OnceLock<BootstrapFixtures> = OnceLock::new();

/// Returns a fresh `PgPool` backed by a clone of the migrated template database.
/// nextest-safe: each test runs in its own process, all sharing one template.
pub async fn test_pool() -> PgPool {
    // Every test fake binds to 127.0.0.1, and the SSRF guard sits under the
    // action-execution transport, so unless loopback is declared reachable a
    // Mode A / B / C call to a fake is refused with a 400. This is the one
    // preamble every
    // integration test runs — there are seven `Config` constructors in this
    // integration test runs — there are seven `Config` constructors in this file
    // and an eighth would be added without thinking about SSRF — and it runs
    // before any of them, which matters because the base-override parser reads
    // the same variable. It opens loopback *only*, so a suite that runs with it
    // set still proves the real refusals in `tests/ssrf_guard.rs`.
    allow_loopback_ssrf();

    let base_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");

    ensure_template(&base_url).await;

    // Clone template for this test. CREATE DATABASE … TEMPLATE fails with
    // "source database is being accessed by other users" if a prior session
    // hasn't fully closed yet (the cleanup is async). Retry briefly — the
    // bootstrapped pool below uses the same pattern.
    let test_db = format!("test_{}", Uuid::new_v4().simple());
    let admin_pool = PgPool::connect(&base_url).await.unwrap();
    let mut retries = 0u32;
    loop {
        match sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE DATABASE \"{test_db}\" TEMPLATE \"{TEMPLATE_DB_NAME}\""
        )))
        .execute(&admin_pool)
        .await
        {
            Ok(_) => break,
            Err(e) if retries < 20 && format!("{e}").contains("being accessed") => {
                retries += 1;
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            Err(e) => panic!("clone template: {e}"),
        }
    }
    admin_pool.close().await;

    register_for_cleanup(base_url.clone(), test_db.clone());

    let test_url = replace_db_name(&base_url, &test_db);
    PgPool::connect(&test_url).await.unwrap()
}

/// Returns a pool cloned from the bootstrapped template + cached fixtures.
/// Each clone has an org, 3 users (admin/write/read-only), keys, and groups
/// already set up — no HTTP bootstrap needed.
pub async fn test_pool_bootstrapped() -> (PgPool, BootstrapFixtures) {
    allow_loopback_ssrf(); // see `test_pool`

    let base_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");

    ensure_template(&base_url).await;
    ensure_bootstrapped(&base_url).await;

    let test_db = format!("test_{}", Uuid::new_v4().simple());
    let admin_pool = PgPool::connect(&base_url).await.unwrap();
    // pg_terminate_backend is async — the template may briefly have lingering
    // sessions right after ensure_bootstrapped returns.  Retry a few times.
    let mut retries = 0u32;
    loop {
        match sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE DATABASE \"{test_db}\" TEMPLATE \"{BOOTSTRAPPED_DB_NAME}\""
        )))
        .execute(&admin_pool)
        .await
        {
            Ok(_) => break,
            Err(e) if retries < 20 && format!("{e}").contains("being accessed") => {
                retries += 1;
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            Err(e) => panic!("clone bootstrapped template: {e}"),
        }
    }
    admin_pool.close().await;

    register_for_cleanup(base_url.clone(), test_db.clone());

    let test_url = replace_db_name(&base_url, &test_db);
    let pool = PgPool::connect(&test_url).await.unwrap();

    let fixtures = if let Some(f) = BOOTSTRAP_FIXTURES.get() {
        f.clone()
    } else {
        let f = read_fixtures(&pool).await;
        let _ = BOOTSTRAP_FIXTURES.set(f.clone());
        f
    };

    (pool, fixtures)
}

async fn read_fixtures(pool: &PgPool) -> BootstrapFixtures {
    let rows = sqlx::query("SELECT key, value FROM _test_fixtures")
        .fetch_all(pool)
        .await
        .unwrap();
    let map: HashMap<String, String> = rows
        .iter()
        .map(|r| (r.get::<String, _>("key"), r.get::<String, _>("value")))
        .collect();
    BootstrapFixtures {
        org_id: map["org_id"].parse().unwrap(),
        org_key: map["org_key"].clone(),
        admin_key: map["admin_key"].clone(),
        write_key: map["write_key"].clone(),
        read_key: map["read_key"].clone(),
        user_ids: [
            map["user_id_0"].parse().unwrap(),
            map["user_id_1"].parse().unwrap(),
            map["user_id_2"].parse().unwrap(),
        ],
    }
}

/// Per-process registry of test DBs to drop at exit.
///
/// Nextest runs each test in a fresh process, so this list typically holds one
/// entry. We register an `atexit(3)` hook on first use that builds a small
/// tokio runtime and issues `DROP DATABASE … WITH (FORCE)` for each entry.
/// Without this, every test leaks ~9 MB into the Postgres data dir, which
/// blows up disk/tmpfs across a full coverage run.
static CLEANUP: OnceLock<Mutex<Vec<(String, String)>>> = OnceLock::new();

fn register_for_cleanup(base_url: String, db_name: String) {
    let m = CLEANUP.get_or_init(|| {
        // SAFETY: atexit is async-signal-safe to register and we only ever
        // install one handler per process.
        unsafe {
            libc::atexit(run_cleanup);
        }
        Mutex::new(Vec::new())
    });
    m.lock().unwrap().push((base_url, db_name));
}

extern "C" fn run_cleanup() {
    let Some(m) = CLEANUP.get() else {
        return;
    };
    // Recover from a poisoned lock: under `cargo test` (multi-thread), a
    // panic in one test could poison the mutex. We must not panic from this
    // extern "C" function — that would cross an FFI boundary and abort the
    // process — so unwrap_or_else into the inner data instead.
    let mut guard = m.lock().unwrap_or_else(|p| p.into_inner());
    let dbs = std::mem::take(&mut *guard);
    drop(guard);
    if dbs.is_empty() {
        return;
    }
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return;
    };
    rt.block_on(async {
        // Group by base_url so we open one admin connection per Postgres.
        let mut by_url: HashMap<String, Vec<String>> = HashMap::new();
        for (url, db) in dbs {
            by_url.entry(url).or_default().push(db);
        }
        for (url, names) in by_url {
            let Ok(pool) = PgPool::connect(&url).await else {
                continue;
            };
            for db in names {
                let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "DROP DATABASE IF EXISTS \"{db}\" WITH (FORCE)"
                )))
                .execute(&pool)
                .await;
            }
            pool.close().await;
        }
    });
}

async fn db_exists(pool: &PgPool, name: &str) -> bool {
    sqlx::query("SELECT 1 FROM pg_database WHERE datname = $1")
        .bind(name)
        .fetch_optional(pool)
        .await
        .unwrap()
        .is_some()
}

async fn db_exists_conn(conn: &mut sqlx::PgConnection, name: &str) -> bool {
    sqlx::query("SELECT 1 FROM pg_database WHERE datname = $1")
        .bind(name)
        .fetch_optional(&mut *conn)
        .await
        .unwrap()
        .is_some()
}

/// Create+migrate the shared template if it doesn't exist yet.
/// Uses a Postgres advisory lock to serialize concurrent processes.
async fn ensure_template(base_url: &str) {
    let admin_pool = PgPool::connect(base_url).await.unwrap();

    // Fast path: template already exists.
    if db_exists(&admin_pool, TEMPLATE_DB_NAME).await {
        admin_pool.close().await;
        return;
    }

    // Slow path: take a session-scoped advisory lock on a single connection
    // that we DETACH from the pool. Detaching is the panic-safety mechanism:
    // if CREATE DATABASE or MIGRATOR.run() panics, the owned PgConnection is
    // dropped, the underlying socket is closed, the Postgres session ends, and
    // session-level advisory locks held by that session are released
    // automatically. If we used a PoolConnection it would be returned to the
    // pool on unwind with the lock still held.
    //
    // CREATE DATABASE can't run inside a transaction block, so we use a
    // session lock instead of pg_advisory_xact_lock.
    let mut conn = admin_pool.acquire().await.unwrap().detach();
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(TEMPLATE_LOCK_KEY)
        .execute(&mut conn)
        .await
        .unwrap();

    if !db_exists_conn(&mut conn, TEMPLATE_DB_NAME).await {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE DATABASE \"{TEMPLATE_DB_NAME}\""
        )))
        .execute(&mut conn)
        .await
        .unwrap();
        let tpl_url = replace_db_name(base_url, TEMPLATE_DB_NAME);
        let tpl_pool = PgPool::connect(&tpl_url).await.unwrap();
        overslash_db::MIGRATOR.run(&tpl_pool).await.unwrap();
        tpl_pool.close().await;
    }

    sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(TEMPLATE_LOCK_KEY)
        .execute(&mut conn)
        .await
        .unwrap();
    let _ = conn.close().await;
    admin_pool.close().await;
}

/// Replace the database name in a Postgres URL.
/// Handles both `postgres://user:pass@host:port/dbname` and with query params.
fn replace_db_name(url: &str, new_db: &str) -> String {
    // Find the last '/' before any '?' query string
    let (base, query) = url.split_once('?').unwrap_or((url, ""));
    let last_slash = base.rfind('/').expect("invalid DATABASE_URL: no /");
    let mut result = format!("{}/{}", &base[..last_slash], new_db);
    if !query.is_empty() {
        result.push('?');
        result.push_str(query);
    }
    result
}

/// Create the bootstrapped template if it doesn't exist yet.
/// Clones from the migration template, starts a temp API server, runs the
/// standard org/user/key/group bootstrap, stores fixtures, then terminates
/// all connections so the DB can serve as a template.
async fn ensure_bootstrapped(base_url: &str) {
    let admin_pool = PgPool::connect(base_url).await.unwrap();

    // No fast path here — unlike the migration template, the bootstrapped
    // template has a window where the DB row exists but connections are still
    // being torn down.  The advisory lock guarantees callers don't try to
    // clone until the creating process is fully done.
    let mut conn = admin_pool.acquire().await.unwrap().detach();
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(BOOTSTRAPPED_LOCK_KEY)
        .execute(&mut conn)
        .await
        .unwrap();

    if !db_exists_conn(&mut conn, BOOTSTRAPPED_DB_NAME).await {
        // Clone from migration template
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE DATABASE \"{BOOTSTRAPPED_DB_NAME}\" TEMPLATE \"{TEMPLATE_DB_NAME}\""
        )))
        .execute(&mut conn)
        .await
        .unwrap();

        let bs_url = replace_db_name(base_url, BOOTSTRAPPED_DB_NAME);
        let bs_pool = PgPool::connect(&bs_url).await.unwrap();

        // Create fixtures table (test-only, not a migration)
        sqlx::query("CREATE TABLE _test_fixtures (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            .execute(&bs_pool)
            .await
            .unwrap();

        // Start temp server and run the standard bootstrap via HTTP
        let (addr, client) = start_api(bs_pool.clone()).await;
        let base = format!("http://{addr}");
        let fixtures = run_standard_bootstrap(&base, &client).await;

        // Persist fixtures into the template DB
        for (k, v) in [
            ("org_id", fixtures.org_id.to_string()),
            ("org_key", fixtures.org_key.clone()),
            ("admin_key", fixtures.admin_key.clone()),
            ("write_key", fixtures.write_key.clone()),
            ("read_key", fixtures.read_key.clone()),
            ("user_id_0", fixtures.user_ids[0].to_string()),
            ("user_id_1", fixtures.user_ids[1].to_string()),
            ("user_id_2", fixtures.user_ids[2].to_string()),
        ] {
            sqlx::query("INSERT INTO _test_fixtures (key, value) VALUES ($1, $2)")
                .bind(k)
                .bind(&v)
                .execute(&bs_pool)
                .await
                .unwrap();
        }

        // Close our pool, then terminate the server's lingering connections
        // so Postgres allows using this DB as a template.
        bs_pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
             WHERE datname = '{BOOTSTRAPPED_DB_NAME}' AND pid <> pg_backend_pid()"
        )))
        .execute(&mut conn)
        .await
        .unwrap();

        // pg_terminate_backend is asynchronous — wait until the backends
        // are actually gone before releasing the advisory lock.
        for _ in 0..50 {
            let row = sqlx::query("SELECT count(*) AS n FROM pg_stat_activity WHERE datname = $1")
                .bind(BOOTSTRAPPED_DB_NAME)
                .fetch_one(&mut conn)
                .await
                .unwrap();
            let n: i64 = row.get("n");
            if n == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(BOOTSTRAPPED_LOCK_KEY)
        .execute(&mut conn)
        .await
        .unwrap();
    let _ = conn.close().await;
    admin_pool.close().await;
}

/// Run the standard 3-user org bootstrap via HTTP.
/// Creates: org, org-level key, admin/write/read-only users with keys,
/// admin→Admins group, read-only→Viewers group with read access.
async fn run_standard_bootstrap(base: &str, client: &Client) -> BootstrapFixtures {
    // Create org
    let org: Value = client
        .post(format!("{base}/v1/orgs"))
        .json(&json!({"name": "Tpl Test Org", "slug": format!("tpl-{}", Uuid::new_v4())}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let org_id: Uuid = org["id"].as_str().unwrap().parse().unwrap();

    // Org-level key
    let org_key = org["api_key"].as_str().unwrap().to_string();

    // Find system groups
    let groups: Vec<Value> = client
        .get(format!("{base}/v1/groups"))
        .header("Authorization", format!("Bearer {org_key}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let admins_id = groups.iter().find(|g| g["name"] == "Admins").unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let everyone_id = groups.iter().find(|g| g["name"] == "Everyone").unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Create 3 users: admin, write, read-only
    let mut user_ids = [Uuid::nil(); 3];
    let mut keys = vec![];
    for (i, name) in ["admin-user", "write-user", "readonly-user"]
        .iter()
        .enumerate()
    {
        let user: Value = client
            .post(format!("{base}/v1/identities"))
            .header("Authorization", format!("Bearer {org_key}"))
            .json(&json!({"name": name, "kind": "user"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let uid: Uuid = user["id"].as_str().unwrap().parse().unwrap();
        user_ids[i] = uid;

        let key_resp: Value = client
            .post(format!("{base}/v1/api-keys"))
            .header("Authorization", format!("Bearer {org_key}"))
            .json(&json!({"org_id": org_id, "identity_id": uid, "name": format!("{name}-key")}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        keys.push(key_resp["key"].as_str().unwrap().to_string());
    }

    // Admin user -> Admins group
    client
        .post(format!("{base}/v1/groups/{admins_id}/members"))
        .header("Authorization", format!("Bearer {org_key}"))
        .json(&json!({"identity_id": user_ids[0]}))
        .send()
        .await
        .unwrap();

    // Fetch overslash service instance
    let overslash_svc: Value = client
        .get(format!("{base}/v1/services/overslash"))
        .header("Authorization", format!("Bearer {org_key}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let overslash_svc_id = overslash_svc["id"].as_str().unwrap().to_string();

    // Remove read-only user from Everyone
    client
        .delete(format!(
            "{base}/v1/groups/{everyone_id}/members/{}",
            user_ids[2]
        ))
        .header("Authorization", format!("Bearer {org_key}"))
        .send()
        .await
        .unwrap();

    // Create Viewers group with read access
    let viewers: Value = client
        .post(format!("{base}/v1/groups"))
        .header("Authorization", format!("Bearer {org_key}"))
        .json(&json!({"name": "Viewers"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let viewers_id = viewers["id"].as_str().unwrap();

    client
        .post(format!("{base}/v1/groups/{viewers_id}/grants"))
        .header("Authorization", format!("Bearer {org_key}"))
        .json(&json!({"service_instance_id": overslash_svc_id, "access_level": "read"}))
        .send()
        .await
        .unwrap();

    client
        .post(format!("{base}/v1/groups/{viewers_id}/members"))
        .header("Authorization", format!("Bearer {org_key}"))
        .json(&json!({"identity_id": user_ids[2]}))
        .send()
        .await
        .unwrap();

    BootstrapFixtures {
        org_id,
        org_key,
        admin_key: keys[0].clone(),
        write_key: keys[1].clone(),
        read_key: keys[2].clone(),
        user_ids,
    }
}

/// Variant of `start_api` that lets callers tweak the `Config` before the
/// server starts — multi-org tests use this to toggle `allow_org_creation`,
/// `single_org_mode`, `app_host_suffix`, etc.
pub async fn start_api_with<F>(pool: PgPool, customize: F) -> (SocketAddr, Client)
where
    F: FnOnce(&mut overslash_api::config::Config),
{
    start_api_internal(
        pool,
        Arc::new(overslash_core::email::NoopMailer),
        false,
        customize,
    )
    .await
}

/// Like [`start_api_with`] but with an injected `Mailer`. Used by tests that
/// need to capture outbound transactional email (billing receipt/dunning,
/// org-invite notification, future welcome-email integration tests) without
/// spinning up a real provider.
pub async fn start_api_with_mailer<F>(
    pool: PgPool,
    mailer: Arc<dyn overslash_core::email::Mailer>,
    customize: F,
) -> (SocketAddr, Client)
where
    F: FnOnce(&mut overslash_api::config::Config),
{
    start_api_internal(pool, mailer, false, customize).await
}

/// Start the Overslash API server in-process on a random port.
pub async fn start_api(pool: PgPool) -> (SocketAddr, Client) {
    start_api_internal(
        pool,
        Arc::new(overslash_core::email::NoopMailer),
        false,
        |_| {},
    )
    .await
}

/// [`start_api_with`] plus the Postgres `LISTEN` task that feeds the event
/// bus, which `create_app` normally spawns and the other harnesses skip.
///
/// Opt-in rather than default because the listener holds one pool connection
/// for the life of the process: paying that in all ~100 test servers would
/// exhaust Postgres' connection ceiling, and only the event-stream tests
/// need live fan-out at all (replay reads Postgres directly).
pub async fn start_api_with_event_stream<F>(pool: PgPool, customize: F) -> (SocketAddr, Client)
where
    F: FnOnce(&mut overslash_api::config::Config),
{
    start_api_internal(
        pool,
        Arc::new(overslash_core::email::NoopMailer),
        true,
        customize,
    )
    .await
}

async fn start_api_internal<F>(
    pool: PgPool,
    mailer: Arc<dyn overslash_core::email::Mailer>,
    spawn_event_listener: bool,
    customize: F,
) -> (SocketAddr, Client)
where
    F: FnOnce(&mut overslash_api::config::Config),
{
    // Surface server-side errors during tests — without this, `tracing::error!`
    // calls inside AppError are silently dropped and a 500 looks like a bare
    // "database error" string to the client.
    let _ = tracing_subscriber::fmt()
        .with_test_writer()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("error")),
        )
        .try_init();
    // Bind first so `public_url` matches the real bound address. This lets
    // server-internal loopback calls (e.g. the `/mcp` dispatcher proxying to
    // REST) reach this test's process instead of a non-existent 3000.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = overslash_api::config::Config {
        async_execution: Default::default(),
        google_directory: Default::default(),
        staged_uploads: Default::default(),
        call_stream_idle_timeout_ms: 30_000,
        call_timeout_max_ms: 110_000,
        call_timeout_ms: 30_000,
        host: "127.0.0.1".into(),
        port: 0,
        database_url: String::new(), // unused, we pass pool directly
        db_max_connections: 5,
        db_min_connections: 1,
        db_acquire_timeout_secs: 10,
        events_stream_max_connection_secs: 30,
        live_map_enabled: false,
        db_background_max_connections: 2,
        secrets_encryption_key: "ab".repeat(32),
        secrets_encryption_key_previous: None,
        secrets_encryption_key_active_id: 1,
        secrets_encryption_key_previous_id: 0,
        signing_key: "cd".repeat(32),
        approval_expiry_secs: 1800,
        execution_pending_ttl_secs: 900,
        execution_replay_timeout_secs: 30,
        sweep_grace_secs: 60,
        services_dir: "services".into(),
        google_auth_client_id: None,
        google_auth_client_secret: None,
        github_auth_client_id: None,
        github_auth_client_secret: None,
        public_url: format!("http://{addr}"),
        dev_auth_enabled: false,
        magic_link_enabled: true,
        admin_step_up_max_age_secs: 3600,
        admin_step_up_callback_time_providers: vec!["github".into()],
        max_response_body_bytes: 5_242_880,
        audit_response_body_max_bytes: 65_536,
        filter_timeout_ms: 2000,
        download_token_ttl_secs: 900,
        upload_token_ttl_secs: 900,
        upload_max_bytes: 100 * 1024 * 1024,
        call_result_max_bytes: 1024 * 1024,
        dashboard_url: "/".into(),
        dashboard_origin: "*localhost*".into(),
        mcp_extra_origins: String::new(),
        redis_url: None,
        redis_auth: Default::default(),
        redis_ca_cert: None,
        resolve_cache_ttl_secs: 300,
        resolve_cache_negative_ttl_secs: 30,
        resolve_cache_scope_ttl_max_secs: 300,
        resolve_cache_timeout_ms: 100,
        resolve_cache_max_entries: 10_000,
        resolve_cache_namespace: None,
        default_rate_limit: 10000,
        default_rate_window_secs: 60,
        // Off in the harness so a test that registers many clients from
        // 127.0.0.1 is not throttled; `tests/ingress_rate_limits.rs` turns them on.
        ingress_rate_limits: overslash_api::config::IngressRateLimits::disabled(),
        allow_org_creation: true,
        trial_default_duration_days: 30,
        single_org_mode: None,
        app_host_suffix: None,
        api_host_suffix: None,
        session_cookie_domain: None,
        cloud_billing: false,
        stripe_secret_key: None,
        stripe_webhook_secret: None,
        stripe_eur_price_id: None,
        stripe_usd_price_id: None,
        stripe_eur_lookup_key: "overslash_seat_eur".into(),
        stripe_usd_lookup_key: "overslash_seat_usd".into(),
        stripe_api_base: "https://api.stripe.com/v1".into(),
        service_base_overrides: std::collections::HashMap::new(),
        platform_credentials: Vec::new(),
        gcp_metadata_url: "http://metadata.google.internal".into(),
        oversla_sh_base_url: None,
        oversla_sh_api_key: None,
        email_provider: None,
        email_from: None,
        email_reply_to: None,
        email_api_key: None,
        preview_origin_allowlist: None,
        deployment_env: Default::default(),
        connection_return_url_allowed_hosts: Vec::new(),
        trusted_proxies: Default::default(),
        loopback: Default::default(),
    };
    customize(&mut config);

    // Build the app with the test pool directly
    let event_bus = overslash_api::services::events::EventBus::new();
    if spawn_event_listener {
        tokio::spawn(overslash_api::services::events::run_pg_listener(
            pool.clone(),
            event_bus.clone(),
        ));
    }
    let state = overslash_api::AppState {
        db: pool,
        config,
        http_client: reqwest::Client::new(),
        registry: Arc::new(overslash_core::registry::ServiceRegistry::with_builtins()),
        rate_limiter: std::sync::Arc::new(
            overslash_api::services::rate_limit::InMemoryRateLimitStore::new(),
        ),
        rate_limit_cache: std::sync::Arc::new(
            overslash_api::services::rate_limit::RateLimitConfigCache::new(
                std::time::Duration::from_secs(30),
            ),
        ),
        free_unlimited_cache: std::sync::Arc::new(
            overslash_api::services::billing_tier::FreeUnlimitedCache::new(
                std::time::Duration::from_secs(30),
            ),
        ),
        auth_code_store: overslash_api::services::oauth_as::AuthCodeStore::new(),
        pending_authorize_store: overslash_api::services::oauth_as::PendingAuthorizeStore::new(),
        embedder: std::sync::Arc::new(overslash_core::embeddings::DisabledEmbedder),
        embeddings_available: false,
        platform_registry: std::sync::Arc::new(
            overslash_api::services::platform_registry::build_registry(),
        ),
        mailer,
        event_bus: event_bus.clone(),
        resolve_cache: overslash_api::services::resolve_cache::in_memory(10_000),
        session_cache: overslash_api::services::user_sessions::cache::in_memory(),
        test_resources: None,
        background_db: None,
    };

    let app = axum::Router::new()
        .merge(overslash_api::routes::health::router())
        .merge(overslash_api::routes::version::router())
        .merge(overslash_api::routes::orgs::router())
        .merge(overslash_api::routes::instance::router())
        .merge(overslash_api::routes::identities::router())
        .merge(overslash_api::routes::api_keys::router())
        .merge(overslash_api::routes::secrets::router())
        .merge(overslash_api::routes::secret_requests::router())
        .merge(overslash_api::routes::permissions::router())
        .merge(overslash_api::routes::actions::router())
        .merge(overslash_api::routes::downloads::router())
        .merge(overslash_api::routes::uploads::router())
        .merge(overslash_api::routes::icons::router())
        .merge(overslash_api::routes::actions::validate_router())
        .merge(overslash_api::routes::approvals::router())
        .merge(overslash_api::routes::executions::router())
        .merge(overslash_api::routes::audit::router())
        .merge(overslash_api::routes::webhooks::router())
        .merge(overslash_api::routes::services::router())
        .merge(overslash_api::routes::search::router())
        .merge(overslash_api::routes::templates::router())
        .merge(overslash_api::routes::connections::router())
        .merge(overslash_api::routes::byoc_credentials::router())
        .merge(overslash_api::routes::oauth_providers::router())
        .merge(overslash_api::routes::auth::router())
        .merge(overslash_api::routes::dev_e2e::router())
        .merge(overslash_api::routes::events::router())
        .merge(overslash_api::routes::org_idp_configs::router())
        .merge(overslash_api::routes::org_invites::router())
        .merge(overslash_api::routes::account_invitations::router())
        .merge(overslash_api::routes::org_members::router())
        .merge(overslash_api::routes::org_oauth_credentials::router())
        .merge(overslash_api::routes::org_service_keys::router())
        .merge(overslash_api::routes::groups::router())
        .merge(overslash_api::routes::directory_groups::router())
        .merge(overslash_api::routes::google_directory::router())
        .merge(overslash_api::routes::rate_limits::router())
        .merge(overslash_api::routes::preferences::router())
        .merge(overslash_api::mcp_oauth_routes(&state))
        .merge(overslash_api::routes::oauth::consent_router())
        .merge(overslash_api::routes::oauth_mcp_clients::router())
        .merge(overslash_api::routes::unsubscribe::router());

    // Billing routes are gated on cloud_billing — test fixtures that flip the
    // flag get the routes; default-config tests don't see them.
    let app = if state.config.cloud_billing {
        app.merge(overslash_api::routes::billing::router())
            .merge(overslash_api::routes::billing::webhook_router())
    } else {
        app
    };

    let app = app
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            overslash_api::middleware::subdomain::subdomain_middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            overslash_api::middleware::session_gate::session_gate,
        ))
        .with_state(state)
        // Mirror production (lib.rs): install the global Prometheus recorder
        // (idempotent — safe across the many apps one test binary builds)
        // and expose `/internal/metrics` so tests can assert on emitted
        // series. The recorder is process-global, so assert series
        // *presence*, never exact counts.
        .merge(overslash_metrics::metrics_router(overslash_metrics::setup()))
        // Mirror production's outermost security-headers layer.
        .layer(axum::middleware::from_fn(
            overslash_api::middleware::security_headers::security_headers,
        ));

    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    (addr, Client::new())
}

/// Scrape the in-process `/internal/metrics` endpoint mounted by
/// `start_api` and return the raw Prometheus text body. Find your series
/// with line-level `contains` checks on each label — the exporter does not
/// guarantee label order.
pub async fn scrape_metrics(base: &str, client: &Client) -> String {
    let resp = client
        .get(format!("{base}/internal/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "metrics scrape failed");
    resp.text().await.unwrap()
}

/// True when `metrics_text` contains a series line for `name` carrying every
/// `key="value"` pair in `labels`, in any order. The recorder is shared by
/// every test in the binary, so this checks presence — never counts.
pub fn has_metric_series(metrics_text: &str, name: &str, labels: &[(&str, &str)]) -> bool {
    metrics_text.lines().any(|line| {
        line.starts_with(name)
            && labels
                .iter()
                .all(|(k, v)| line.contains(&format!("{k}=\"{v}\"")))
    })
}

/// Start API with dev auth enabled. Returns (base_url, client).
pub async fn start_api_with_dev_auth(pool: PgPool) -> (String, Client) {
    start_api_with_dev_auth_and_oauth_stores(
        pool,
        overslash_api::services::oauth_as::AuthCodeStore::new(),
        overslash_api::services::oauth_as::PendingAuthorizeStore::new(),
    )
    .await
}

/// [`start_api_with_dev_auth`] with caller-supplied OAuth AS stores. Two calls
/// handed stores on one Valkey behave like two replicas behind a load
/// balancer: shared Postgres, shared signing key, shared in-flight OAuth state.
pub async fn start_api_with_dev_auth_and_oauth_stores(
    pool: PgPool,
    auth_code_store: overslash_api::services::oauth_as::AuthCodeStore,
    pending_authorize_store: overslash_api::services::oauth_as::PendingAuthorizeStore,
) -> (String, Client) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let config = overslash_api::config::Config {
        async_execution: Default::default(),
        google_directory: Default::default(),
        staged_uploads: Default::default(),
        call_stream_idle_timeout_ms: 30_000,
        call_timeout_max_ms: 110_000,
        call_timeout_ms: 30_000,
        host: "127.0.0.1".into(),
        port: 0,
        database_url: String::new(),
        db_max_connections: 5,
        db_min_connections: 1,
        db_acquire_timeout_secs: 10,
        events_stream_max_connection_secs: 30,
        live_map_enabled: false,
        db_background_max_connections: 2,
        secrets_encryption_key: "ab".repeat(32),
        secrets_encryption_key_previous: None,
        secrets_encryption_key_active_id: 1,
        secrets_encryption_key_previous_id: 0,
        signing_key: "cd".repeat(32),
        approval_expiry_secs: 1800,
        execution_pending_ttl_secs: 900,
        execution_replay_timeout_secs: 30,
        sweep_grace_secs: 60,
        services_dir: "services".into(),
        google_auth_client_id: None,
        google_auth_client_secret: None,
        github_auth_client_id: None,
        github_auth_client_secret: None,
        public_url: format!("http://{addr}"),
        dev_auth_enabled: true,
        magic_link_enabled: true,
        admin_step_up_max_age_secs: 3600,
        admin_step_up_callback_time_providers: vec!["github".into()],
        max_response_body_bytes: 5_242_880,
        audit_response_body_max_bytes: 65_536,
        filter_timeout_ms: 2000,
        download_token_ttl_secs: 900,
        upload_token_ttl_secs: 900,
        upload_max_bytes: 100 * 1024 * 1024,
        call_result_max_bytes: 1024 * 1024,
        dashboard_url: "/".into(),
        dashboard_origin: "*localhost*".into(),
        mcp_extra_origins: String::new(),
        redis_url: None,
        redis_auth: Default::default(),
        redis_ca_cert: None,
        resolve_cache_ttl_secs: 300,
        resolve_cache_negative_ttl_secs: 30,
        resolve_cache_scope_ttl_max_secs: 300,
        resolve_cache_timeout_ms: 100,
        resolve_cache_max_entries: 10_000,
        resolve_cache_namespace: None,
        default_rate_limit: 10000,
        default_rate_window_secs: 60,
        ingress_rate_limits: overslash_api::config::IngressRateLimits::disabled(),
        allow_org_creation: true,
        trial_default_duration_days: 30,
        single_org_mode: None,
        app_host_suffix: None,
        api_host_suffix: None,
        session_cookie_domain: None,
        cloud_billing: false,
        stripe_secret_key: None,
        stripe_webhook_secret: None,
        stripe_eur_price_id: None,
        stripe_usd_price_id: None,
        stripe_eur_lookup_key: "overslash_seat_eur".into(),
        stripe_usd_lookup_key: "overslash_seat_usd".into(),
        stripe_api_base: "https://api.stripe.com/v1".into(),
        service_base_overrides: std::collections::HashMap::new(),
        platform_credentials: Vec::new(),
        gcp_metadata_url: "http://metadata.google.internal".into(),
        oversla_sh_base_url: None,
        oversla_sh_api_key: None,
        email_provider: None,
        email_from: None,
        email_reply_to: None,
        email_api_key: None,
        preview_origin_allowlist: None,
        deployment_env: Default::default(),
        connection_return_url_allowed_hosts: Vec::new(),
        trusted_proxies: Default::default(),
        loopback: Default::default(),
    };

    let state = overslash_api::AppState {
        db: pool,
        config,
        http_client: reqwest::Client::new(),
        registry: Arc::new(overslash_core::registry::ServiceRegistry::with_builtins()),
        rate_limiter: std::sync::Arc::new(
            overslash_api::services::rate_limit::InMemoryRateLimitStore::new(),
        ),
        rate_limit_cache: std::sync::Arc::new(
            overslash_api::services::rate_limit::RateLimitConfigCache::new(
                std::time::Duration::from_secs(30),
            ),
        ),
        free_unlimited_cache: std::sync::Arc::new(
            overslash_api::services::billing_tier::FreeUnlimitedCache::new(
                std::time::Duration::from_secs(30),
            ),
        ),
        auth_code_store,
        pending_authorize_store,
        embedder: std::sync::Arc::new(overslash_core::embeddings::DisabledEmbedder),
        embeddings_available: false,
        platform_registry: std::sync::Arc::new(
            overslash_api::services::platform_registry::build_registry(),
        ),
        mailer: std::sync::Arc::new(overslash_core::email::NoopMailer),
        event_bus: overslash_api::services::events::EventBus::new(),
        resolve_cache: overslash_api::services::resolve_cache::in_memory(10_000),
        session_cache: overslash_api::services::user_sessions::cache::in_memory(),
        test_resources: None,
        background_db: None,
    };

    let app = axum::Router::new()
        .merge(overslash_api::routes::health::router())
        .merge(overslash_api::routes::version::router())
        .merge(overslash_api::routes::orgs::router())
        .merge(overslash_api::routes::instance::router())
        .merge(overslash_api::routes::identities::router())
        .merge(overslash_api::routes::api_keys::router())
        .merge(overslash_api::routes::secrets::router())
        .merge(overslash_api::routes::secret_requests::router())
        .merge(overslash_api::routes::permissions::router())
        .merge(overslash_api::routes::actions::router())
        .merge(overslash_api::routes::downloads::router())
        .merge(overslash_api::routes::uploads::router())
        .merge(overslash_api::routes::actions::validate_router())
        .merge(overslash_api::routes::approvals::router())
        .merge(overslash_api::routes::executions::router())
        .merge(overslash_api::routes::audit::router())
        .merge(overslash_api::routes::webhooks::router())
        .merge(overslash_api::routes::services::router())
        .merge(overslash_api::routes::templates::router())
        .merge(overslash_api::routes::connections::router())
        .merge(overslash_api::routes::byoc_credentials::router())
        .merge(overslash_api::routes::oauth_providers::router())
        .merge(overslash_api::routes::auth::router())
        .merge(overslash_api::routes::dev_e2e::router())
        .merge(overslash_api::routes::events::router())
        .merge(overslash_api::routes::org_idp_configs::router())
        .merge(overslash_api::routes::org_invites::router())
        .merge(overslash_api::routes::account_invitations::router())
        .merge(overslash_api::routes::org_members::router())
        .merge(overslash_api::routes::org_oauth_credentials::router())
        .merge(overslash_api::routes::org_service_keys::router())
        .merge(overslash_api::routes::groups::router())
        .merge(overslash_api::routes::directory_groups::router())
        .merge(overslash_api::routes::google_directory::router())
        .merge(overslash_api::routes::rate_limits::router())
        .merge(overslash_api::routes::preferences::router())
        .merge(overslash_api::mcp_oauth_routes(&state))
        .merge(overslash_api::routes::oauth::consent_router())
        .merge(overslash_api::routes::oauth_upstream::router())
        .merge(overslash_api::routes::oauth_mcp_clients::router())
        .merge(overslash_api::routes::unsubscribe::router())
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            overslash_api::middleware::session_gate::session_gate,
        ))
        .with_state(state)
        .layer(axum::middleware::from_fn(
            overslash_api::middleware::security_headers::security_headers,
        ));

    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap()
    });

    (format!("http://{addr}"), Client::new())
}

/// Start API with configurable auth providers for OIDC/OAuth testing.
/// `public_url` is used as the base for callback redirect_uri construction.
pub async fn start_api_with_auth_providers(
    pool: PgPool,
    google_creds: Option<(String, String)>,
    github_creds: Option<(String, String)>,
    public_url: &str,
) -> (String, Client) {
    start_api_with_auth_providers_customized(pool, google_creds, github_creds, public_url, |_| {})
        .await
}

/// [`start_api_with_auth_providers`] with a hook to tweak the `Config` before
/// the server starts — e.g. `service_base_overrides` pointing an upstream
/// Google API at a fake.
pub async fn start_api_with_auth_providers_customized<F>(
    pool: PgPool,
    google_creds: Option<(String, String)>,
    github_creds: Option<(String, String)>,
    public_url: &str,
    customize: F,
) -> (String, Client)
where
    F: FnOnce(&mut overslash_api::config::Config),
{
    let mut config = overslash_api::config::Config {
        async_execution: Default::default(),
        google_directory: Default::default(),
        staged_uploads: Default::default(),
        call_stream_idle_timeout_ms: 30_000,
        call_timeout_max_ms: 110_000,
        call_timeout_ms: 30_000,
        host: "127.0.0.1".into(),
        port: 0,
        database_url: String::new(),
        db_max_connections: 5,
        db_min_connections: 1,
        db_acquire_timeout_secs: 10,
        events_stream_max_connection_secs: 30,
        live_map_enabled: false,
        db_background_max_connections: 2,
        secrets_encryption_key: "ab".repeat(32),
        secrets_encryption_key_previous: None,
        secrets_encryption_key_active_id: 1,
        secrets_encryption_key_previous_id: 0,
        signing_key: "cd".repeat(32),
        approval_expiry_secs: 1800,
        execution_pending_ttl_secs: 900,
        execution_replay_timeout_secs: 30,
        sweep_grace_secs: 60,
        services_dir: "services".into(),
        google_auth_client_id: google_creds.as_ref().map(|(id, _)| id.clone()),
        google_auth_client_secret: google_creds.map(|(_, s)| s),
        github_auth_client_id: github_creds.as_ref().map(|(id, _)| id.clone()),
        github_auth_client_secret: github_creds.map(|(_, s)| s),
        public_url: public_url.to_string(),
        dev_auth_enabled: true,
        magic_link_enabled: true,
        admin_step_up_max_age_secs: 3600,
        admin_step_up_callback_time_providers: vec!["github".into()],
        max_response_body_bytes: 5_242_880,
        audit_response_body_max_bytes: 65_536,
        filter_timeout_ms: 2000,
        download_token_ttl_secs: 900,
        upload_token_ttl_secs: 900,
        upload_max_bytes: 100 * 1024 * 1024,
        call_result_max_bytes: 1024 * 1024,
        dashboard_url: "/".into(),
        dashboard_origin: "*localhost*".into(),
        mcp_extra_origins: String::new(),
        redis_url: None,
        redis_auth: Default::default(),
        redis_ca_cert: None,
        resolve_cache_ttl_secs: 300,
        resolve_cache_negative_ttl_secs: 30,
        resolve_cache_scope_ttl_max_secs: 300,
        resolve_cache_timeout_ms: 100,
        resolve_cache_max_entries: 10_000,
        resolve_cache_namespace: None,
        default_rate_limit: 10000,
        default_rate_window_secs: 60,
        ingress_rate_limits: overslash_api::config::IngressRateLimits::disabled(),
        allow_org_creation: true,
        trial_default_duration_days: 30,
        single_org_mode: None,
        app_host_suffix: None,
        api_host_suffix: None,
        session_cookie_domain: None,
        cloud_billing: false,
        stripe_secret_key: None,
        stripe_webhook_secret: None,
        stripe_eur_price_id: None,
        stripe_usd_price_id: None,
        stripe_eur_lookup_key: "overslash_seat_eur".into(),
        stripe_usd_lookup_key: "overslash_seat_usd".into(),
        stripe_api_base: "https://api.stripe.com/v1".into(),
        service_base_overrides: std::collections::HashMap::new(),
        platform_credentials: Vec::new(),
        gcp_metadata_url: "http://metadata.google.internal".into(),
        oversla_sh_base_url: None,
        oversla_sh_api_key: None,
        email_provider: None,
        email_from: None,
        email_reply_to: None,
        email_api_key: None,
        preview_origin_allowlist: None,
        deployment_env: Default::default(),
        connection_return_url_allowed_hosts: Vec::new(),
        trusted_proxies: Default::default(),
        loopback: Default::default(),
    };
    customize(&mut config);

    let state = overslash_api::AppState {
        db: pool,
        config,
        http_client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        registry: Arc::new(overslash_core::registry::ServiceRegistry::with_builtins()),
        rate_limiter: std::sync::Arc::new(
            overslash_api::services::rate_limit::InMemoryRateLimitStore::new(),
        ),
        rate_limit_cache: std::sync::Arc::new(
            overslash_api::services::rate_limit::RateLimitConfigCache::new(
                std::time::Duration::from_secs(30),
            ),
        ),
        free_unlimited_cache: std::sync::Arc::new(
            overslash_api::services::billing_tier::FreeUnlimitedCache::new(
                std::time::Duration::from_secs(30),
            ),
        ),
        auth_code_store: overslash_api::services::oauth_as::AuthCodeStore::new(),
        pending_authorize_store: overslash_api::services::oauth_as::PendingAuthorizeStore::new(),
        embedder: std::sync::Arc::new(overslash_core::embeddings::DisabledEmbedder),
        embeddings_available: false,
        platform_registry: std::sync::Arc::new(
            overslash_api::services::platform_registry::build_registry(),
        ),
        mailer: std::sync::Arc::new(overslash_core::email::NoopMailer),
        event_bus: overslash_api::services::events::EventBus::new(),
        resolve_cache: overslash_api::services::resolve_cache::in_memory(10_000),
        session_cache: overslash_api::services::user_sessions::cache::in_memory(),
        test_resources: None,
        background_db: None,
    };

    let app = axum::Router::new()
        .merge(overslash_api::routes::health::router())
        .merge(overslash_api::routes::version::router())
        .merge(overslash_api::routes::orgs::router())
        .merge(overslash_api::routes::instance::router())
        .merge(overslash_api::routes::identities::router())
        .merge(overslash_api::routes::api_keys::router())
        .merge(overslash_api::routes::secrets::router())
        .merge(overslash_api::routes::secret_requests::router())
        .merge(overslash_api::routes::permissions::router())
        .merge(overslash_api::routes::actions::router())
        .merge(overslash_api::routes::downloads::router())
        .merge(overslash_api::routes::uploads::router())
        .merge(overslash_api::routes::actions::validate_router())
        .merge(overslash_api::routes::approvals::router())
        .merge(overslash_api::routes::executions::router())
        .merge(overslash_api::routes::audit::router())
        .merge(overslash_api::routes::webhooks::router())
        .merge(overslash_api::routes::services::router())
        .merge(overslash_api::routes::templates::router())
        .merge(overslash_api::routes::connections::router())
        .merge(overslash_api::routes::byoc_credentials::router())
        .merge(overslash_api::routes::oauth_providers::router())
        .merge(overslash_api::routes::auth::router())
        .merge(overslash_api::routes::org_idp_configs::router())
        .merge(overslash_api::routes::org_invites::router())
        .merge(overslash_api::routes::account_invitations::router())
        .merge(overslash_api::routes::org_members::router())
        .merge(overslash_api::routes::org_oauth_credentials::router())
        .merge(overslash_api::routes::groups::router())
        .merge(overslash_api::routes::directory_groups::router())
        .merge(overslash_api::routes::google_directory::router())
        .merge(overslash_api::mcp_oauth_routes(&state))
        .merge(overslash_api::routes::oauth::consent_router())
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            overslash_api::middleware::session_gate::session_gate,
        ))
        .with_state(state)
        .layer(axum::middleware::from_fn(
            overslash_api::middleware::security_headers::security_headers,
        ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap()
    });

    // Non-redirecting client so tests can inspect 303 responses
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    (format!("http://{addr}"), client)
}

/// The short URL [`start_shortener_stub`] answers every mint with.
pub const STUB_SHORT_URL: &str = "https://oversla.sh/xY3";

/// Boot a stub `oversla.sh` that answers every mint with [`STUB_SHORT_URL`],
/// and return its base URL.
///
/// The shared harness leaves `oversla_sh_base_url` unset, which makes every
/// `short_url` `None` — so a path that silently never reaches the shortener
/// looks exactly like a deployment that has not configured one. Pair this with
/// [`start_api_with_registry_customized`] to tell the two apart.
pub async fn start_shortener_stub() -> String {
    use axum::{Json, Router, routing::post};

    let app = Router::new().route(
        "/api/links",
        post(|| async { Json(serde_json::json!({"short_url": STUB_SHORT_URL})) }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

/// Start the mock target in-process on a random port.
/// Includes: echo, webhook receiver, and mock OAuth token endpoint.
/// Boot the combined OAuth/OIDC + GitHub user + echo + webhook fake on an
/// OS-assigned `127.0.0.1` port. The handle is leaked because tests treat
/// the fake as long-lived; dropping it would shut the server down.
pub async fn start_mock() -> SocketAddr {
    let handle = overslash_fakes::combined::start_in_process().await;
    let addr = handle.addr;
    // Leak so the listener stays alive for the whole test process — matches
    // the prior in-process implementation that never shut its spawn down.
    Box::leak(Box::new(handle));
    addr
}

/// Send `req` (an action call) and return its status and text, followed by
/// the requests [`start_mock`] received while it ran whose URI contains
/// `marker` (`""` for all of them).
///
/// The response alone can no longer show which credential was injected: the
/// gateway scrubs injected values out of what it returns (`credential_scrub`),
/// so a `contains(canary)` on it would pass a positive check never and a
/// negative one always. Appending the fake's own log keeps both meaningful.
///
/// The log is read from a snapshot index rather than cleared, so concurrent
/// callers never wipe each other's entries; callers that do run concurrently
/// must dial distinct paths and pass them as `marker`, or they would see each
/// other's requests.
pub async fn call_seen_upstream(
    mock: SocketAddr,
    marker: &str,
    req: reqwest::RequestBuilder,
) -> (u16, String) {
    let before = received_requests(mock).await.len();
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap();
    let seen: Vec<serde_json::Value> = received_requests(mock)
        .await
        .into_iter()
        .skip(before)
        .filter(|r| r["uri"].as_str().is_some_and(|u| u.contains(marker)))
        .collect();
    (
        status,
        format!(
            "{text}\n-- upstream received: {}",
            serde_json::Value::from(seen)
        ),
    )
}

async fn received_requests(mock: SocketAddr) -> Vec<serde_json::Value> {
    let log: serde_json::Value = Client::new()
        .get(format!("http://{mock}/__received_requests"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    log["requests"].as_array().cloned().unwrap_or_default()
}

/// The most recent request [`start_mock`]'s echo route received, as the fake
/// logged it: `{method, uri, headers, body}`.
///
/// Read this — not the echo in the call result — to assert *which* credential
/// was sent: the gateway scrubs injected credentials out of every buffered
/// response (`credential_scrub`), so the echo reads `Bearer [REDACTED]`.
pub async fn last_received(mock: SocketAddr) -> serde_json::Value {
    received_requests(mock)
        .await
        .pop()
        .expect("the fake received no requests")
}

/// The owner user ("test-user") that [`bootstrap_org_identity`] creates and
/// parents the returned agent under. OAuth connections resolve at the owner
/// identity (DECISIONS.md D22), so tests that exercise the auto-resolve path
/// must seed connections here, not on the calling agent.
pub async fn owner_user_id(pool: &PgPool, org_id: Uuid) -> Uuid {
    sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM identities WHERE org_id = $1 AND kind = 'user' AND name = 'test-user'",
    )
    .bind(org_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Bootstrap org + identity + identity-bound API key.
/// Returns (org_id, identity_id, agent_api_key, org_admin_api_key).
pub async fn bootstrap_org_identity(base: &str, client: &Client) -> (Uuid, Uuid, String, String) {
    bootstrap_org_identity_inner(base, client, true).await
}

/// [`bootstrap_org_identity`] with the org's `default_agent_self_setup` turned
/// off *before* the agent is created, so the returned agent holds **zero**
/// permission rules.
///
/// For the handful of tests whose subject is the permission gate itself — they
/// assert that an ungranted platform call files an approval, which is only
/// observable on an agent that was never seeded. Everything else should keep
/// using `bootstrap_org_identity` and run against the production default, so
/// the suite stays able to notice this feature over-granting.
pub async fn bootstrap_org_identity_no_seed(
    base: &str,
    client: &Client,
) -> (Uuid, Uuid, String, String) {
    bootstrap_org_identity_inner(base, client, false).await
}

async fn bootstrap_org_identity_inner(
    base: &str,
    client: &Client,
    seed_agent_permissions: bool,
) -> (Uuid, Uuid, String, String) {
    let org: Value = client
        .post(format!("{base}/v1/orgs"))
        .json(&json!({"name": "TestOrg", "slug": format!("test-{}", Uuid::new_v4())}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let org_id: Uuid = org["id"].as_str().unwrap().parse().unwrap();

    // Bootstrap: first API-key call on a fresh org auto-creates an admin
    // user identity and returns its key (no auth required).
    let org_api_key = org["api_key"].as_str().unwrap().to_string();

    // Create a "test-user" under the admin, then an agent under test-user.
    // This matches the original flow so tests can find identities by name.
    let user_ident: Value = client
        .post(format!("{base}/v1/identities"))
        .header("Authorization", format!("Bearer {org_api_key}"))
        .json(&json!({"name": "test-user", "kind": "user"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let user_id: Uuid = user_ident["id"].as_str().unwrap().parse().unwrap();

    // Must happen before the agent row exists: the seed runs at creation time
    // and is never retroactive, so flipping this afterwards would be a no-op.
    if !seed_agent_permissions {
        client
            .patch(format!("{base}/v1/orgs/{org_id}/execution-settings"))
            .header("Authorization", format!("Bearer {org_api_key}"))
            .json(&json!({"default_agent_self_setup": false}))
            .send()
            .await
            .unwrap();
    }

    let ident: Value = client
        .post(format!("{base}/v1/identities"))
        .header("Authorization", format!("Bearer {org_api_key}"))
        .json(&json!({"name": "test-agent", "kind": "agent", "parent_id": user_id}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ident_id: Uuid = ident["id"].as_str().unwrap().parse().unwrap();

    // Disable auto-call-on-approve so the suite's manual `/call` flow keeps
    // winning the execution claim race. The universal default (true) would
    // spawn a background auto-call after each `/resolve`, which would beat
    // the manual call most of the time and break tests that assert
    // `triggered_by == "agent"`. Tests covering the auto-call path live in
    // `auto_call_on_approve.rs` and re-enable it explicitly.
    client
        .patch(format!(
            "{base}/v1/identities/{ident_id}/auto-call-on-approve"
        ))
        .header("Authorization", format!("Bearer {org_api_key}"))
        .json(&json!({"enabled": false}))
        .send()
        .await
        .unwrap();

    // Identity-bound key for the agent
    let key_resp: Value = client
        .post(format!("{base}/v1/api-keys"))
        .header("Authorization", format!("Bearer {org_api_key}"))
        .json(&json!({"org_id": org_id, "identity_id": ident_id, "name": "agent-key"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let api_key = key_resp["key"].as_str().unwrap().to_string();

    (org_id, ident_id, api_key, org_api_key)
}

/// Faster counterpart to [`bootstrap_org_identity`] for tests that start from a
/// bootstrapped pool: skips the org + org-key HTTP calls (they're already baked
/// into the template) and just creates the test-user / test-agent / agent-key
/// triple. Returns the same trailing shape: `(user_id, agent_id, agent_key)`.
/// Pair with `test_pool_bootstrapped()` to migrate tests that previously did
/// `(_, _, agent_key, admin_key) = bootstrap_org_identity(...)`: substitute
/// `admin_key` with `fx.org_key` (semantically identical — org-bound key).
pub async fn bootstrap_agent_on_fixtures(
    base: &str,
    client: &Client,
    fx: &BootstrapFixtures,
) -> (Uuid, Uuid, String) {
    let user_ident: Value = client
        .post(format!("{base}/v1/identities"))
        .header("Authorization", format!("Bearer {}", fx.org_key))
        .json(&json!({"name": "test-user", "kind": "user"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let user_id: Uuid = user_ident["id"].as_str().unwrap().parse().unwrap();

    let ident: Value = client
        .post(format!("{base}/v1/identities"))
        .header("Authorization", format!("Bearer {}", fx.org_key))
        .json(&json!({"name": "test-agent", "kind": "agent", "parent_id": user_id}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ident_id: Uuid = ident["id"].as_str().unwrap().parse().unwrap();

    // Match `bootstrap_org_identity`: disable auto-call-on-approve so the
    // suite's manual /call flow keeps winning the execution claim race.
    client
        .patch(format!(
            "{base}/v1/identities/{ident_id}/auto-call-on-approve"
        ))
        .header("Authorization", format!("Bearer {}", fx.org_key))
        .json(&json!({"enabled": false}))
        .send()
        .await
        .unwrap();

    let key_resp: Value = client
        .post(format!("{base}/v1/api-keys"))
        .header("Authorization", format!("Bearer {}", fx.org_key))
        .json(&json!({"org_id": fx.org_id, "identity_id": ident_id, "name": "agent-key"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let api_key = key_resp["key"].as_str().unwrap().to_string();

    (user_id, ident_id, api_key)
}

pub fn auth(key: &str) -> (&'static str, String) {
    ("Authorization", format!("Bearer {key}"))
}

/// The test config's hex signing key, as bytes — what the API decodes at
/// startup. Kept beside [`session_cookie`] because the two are only useful
/// together.
pub fn signing_key_bytes() -> Vec<u8> {
    hex::decode("cd".repeat(32)).expect("test signing key is hex")
}

/// A `Cookie:` header carrying a valid `oss_session` for `(org, identity)`.
///
/// Forged rather than obtained through a login flow, because the endpoints
/// that read it treat the session purely as an identity attestation layered on
/// top of some other capability — a signed URL, an API key — and standing up a
/// real login to prove "somebody was signed in" would test the login instead.
///
/// Needed by the public provide/setup endpoints since a setup request is
/// always minted `require_user_session = true`: an anonymous fulfilment cannot
/// run the probe that fulfilment exists to trigger.
pub fn session_cookie(org_id: Uuid, identity_id: Uuid) -> String {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let claims = overslash_api::services::jwt::Claims {
        sub: identity_id,
        org: org_id,
        email: "fixture@test.local".into(),
        aud: overslash_api::services::jwt::AUD_SESSION.into(),
        iat: now,
        exp: now + 3600,
        user_id: Some(identity_id),
        mcp_client_id: None,
        jti: None,
    };
    let token = overslash_api::services::jwt::mint(&signing_key_bytes(), &claims)
        .expect("mint test session");
    format!("__Host-oss_session={token}")
}

/// Test helper: the org's Everyone group id. Every user identity in the org is
/// a member of it (see `bootstrap_org`), which makes it the obvious group to
/// satisfy the create-time grant requirement on an org-level service.
pub async fn everyone_group_id(base: &str, client: &Client, key: &str) -> Uuid {
    let groups: Vec<Value> = client
        .get(format!("{base}/v1/groups"))
        .header("Authorization", format!("Bearer {key}"))
        .send()
        .await
        .expect("list groups")
        .json()
        .await
        .expect("groups json");
    groups
        .iter()
        .find(|g| g["system_kind"].as_str() == Some("everyone"))
        .and_then(|g| g["id"].as_str())
        .expect("Everyone group must exist after bootstrap")
        .parse()
        .expect("group id is a uuid")
}

/// The `groups` payload for an org-level `POST /v1/services`: admin access via
/// Everyone. An org-level instance must name at least one group the caller
/// belongs to, so every org-level create in the suite carries this.
pub async fn everyone_grant(base: &str, client: &Client, key: &str) -> Value {
    let group_id = everyone_group_id(base, client, key).await;
    json!([{
        "group_id": group_id.to_string(),
        "access_level": "admin",
        "auto_approve_reads": true,
    }])
}

/// Test helper: ensure an org-level instance for `template_key` exists, then
/// grant Everyone admin access on it so any user-identity in the org clears
/// Layer 1 for that service. Idempotent — safe to call repeatedly. Returns
/// the service instance id.
pub async fn grant_service_to_everyone(
    base: &str,
    client: &Client,
    admin_key: &str,
    template_key: &str,
) -> Uuid {
    // Create or fetch an org-level service instance for this template. The
    // create endpoint uses the template_key as the default service name, which
    // is what we want.
    let create_resp = client
        .post(format!("{base}/v1/services"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({
            "template_key": template_key,
            "name": template_key,
            "user_level": false,
            // Org-level instances must name a group the caller belongs to.
            // The explicit grant below is then a 409 no-op on this path.
            "groups": everyone_grant(base, client, admin_key).await,
            "status": "active",
        }))
        .send()
        .await
        .expect("create service");

    let svc_id: Uuid = if create_resp.status() == 200 {
        let v: Value = create_resp.json().await.unwrap();
        v["id"].as_str().unwrap().parse().unwrap()
    } else {
        // 409: already exists — look it up via /v1/services
        let list: Vec<Value> = client
            .get(format!("{base}/v1/services"))
            .header("Authorization", format!("Bearer {admin_key}"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        list.iter()
            .find(|s| s["name"] == template_key)
            .expect("service should exist after conflict")["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()
    };

    // Find the Everyone group and grant admin on it.
    let groups: Vec<Value> = client
        .get(format!("{base}/v1/groups"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let everyone_id = groups
        .iter()
        .find(|g| g["system_kind"].as_str() == Some("everyone"))
        .and_then(|g| g["id"].as_str())
        .expect("Everyone group must exist after bootstrap");

    let grant_resp = client
        .post(format!("{base}/v1/groups/{everyone_id}/grants"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({
            "service_instance_id": svc_id.to_string(),
            "access_level": "admin",
            "auto_approve_reads": true,
        }))
        .send()
        .await
        .unwrap();
    // 409 = already granted (idempotent), 200 = newly granted.
    assert!(
        grant_resp.status() == 200 || grant_resp.status() == 409,
        "unexpected grant status: {}",
        grant_resp.status()
    );

    svc_id
}

/// Declare loopback reachable for the SSRF guard, so stubs bound to 127.0.0.1
/// can be called.
///
/// Uses `OVERSLASH_SSRF_ALLOWED_CIDRS` — the operator allow-list a self-hosted
/// deployment uses for its own private network — rather than a test-only
/// bypass. Two things follow from that. The suite exercises the code path a
/// real deployment runs, instead of a branch only tests can reach. And it opens
/// loopback and nothing else, so `tests/ssrf_guard.rs` can prove the guard
/// refuses link-local, RFC1918 and CGNAT *while the whole suite runs with this
/// set*.
///
/// [`test_pool`] and [`test_pool_bootstrapped`] call this, so no test needs an
/// explicit call. The existing explicit calls are harmless (it is idempotent)
/// and are kept where a test reads as documenting its own dependency on
/// loopback.
pub fn allow_loopback_ssrf() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // SAFETY: runs exactly once, before any thread that might read the
        // env concurrently (Once provides the happens-before).
        unsafe {
            std::env::set_var("OVERSLASH_SSRF_ALLOWED_CIDRS", "127.0.0.0/8,::1/128");
        }
    });
}

/// Submit the MCP OAuth consent JSON endpoint with mode=new to enroll a
/// fresh agent. Returns the `redirect_uri` (the MCP client's `redirect_uri`
/// with `?code=…`) that the dashboard would forward the browser to.
pub async fn finish_oauth_consent_new(
    base: &str,
    consent_redirect_location: &str,
    session_cookie: &str,
    agent_name: &str,
) -> String {
    // The authorize redirect now points at the dashboard
    // (`<dashboard>/oauth/consent?request_id=…`), but we only care about
    // the `request_id` parameter.
    let request_id = consent_redirect_location
        .split(&['?', '&'][..])
        .find_map(|p| p.strip_prefix("request_id="))
        .expect("consent redirect missing request_id");
    let request_id = urlencoding::decode(request_id).unwrap().into_owned();

    let client = reqwest::Client::new();
    let resp = client
        .post(format!(
            "{base}/v1/oauth/consent/{}/finish",
            urlencoding::encode(&request_id)
        ))
        .header("cookie", session_cookie)
        .header("content-type", "application/json")
        .body(
            serde_json::json!({
                "mode": "new",
                "agent_name": agent_name,
                "inherit_permissions": false,
                "group_names": [],
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "consent finish must return 200 with redirect_uri"
    );
    let body: serde_json::Value = resp.json().await.unwrap();
    body["redirect_uri"]
        .as_str()
        .expect("redirect_uri missing")
        .to_string()
}

/// Start API with real service registry loaded from `services/` directory.
/// Optionally override a service's host (useful for mock-based tests).
pub async fn start_api_with_registry(
    pool: PgPool,
    host_override: Option<(&str, String)>,
) -> (String, Client) {
    start_api_with_registry_customized(pool, host_override, |_| {}).await
}

/// Like [`start_api_with_registry`] but applies a `customize` closure to the
/// `Config` before the server boots — e.g. to set
/// `connection_return_url_allowed_hosts` for the reactive-flow return_url
/// tests, which need both the bundled registry (for templates like `x`) and a
/// non-empty allow-list (which `start_api_with`'s closure controls but its
/// empty-registry boot can't satisfy).
pub async fn start_api_with_registry_customized<F>(
    pool: PgPool,
    host_override: Option<(&str, String)>,
    customize: F,
) -> (String, Client)
where
    F: FnOnce(&mut overslash_api::config::Config),
{
    start_api_with_registry_vars(
        pool,
        host_override,
        overslash_core::template_vars::Vars::for_tests(),
        customize,
    )
    .await
}

/// Like [`start_api_with_registry_customized`] but boots the shipped registry
/// against an explicit set of template variables (D44) instead of the standard
/// test set — for the cases that assert on what `${VAR}` resolved to.
pub async fn start_api_with_registry_vars<F>(
    pool: PgPool,
    host_override: Option<(&str, String)>,
    vars: overslash_core::template_vars::Vars,
    customize: F,
) -> (String, Client)
where
    F: FnOnce(&mut overslash_api::config::Config),
{
    let enc_key_hex = "ab".repeat(32);
    let ws_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let mut registry =
        overslash_core::registry::ServiceRegistry::load_from_dir(&ws_root.join("services"), vars)
            .unwrap_or_default();

    if let Some((service_key, new_host)) = host_override
        && let Some(svc) = registry.get(service_key)
    {
        let mut svc = svc.clone();
        svc.hosts = vec![new_host];
        registry.insert(svc);
    }

    // Bind first so `public_url` matches the real bound address — the MCP
    // dispatcher's `forward()` helper uses `public_url` to loop back to
    // `/v1/...` REST routes inside the same process. A hardcoded
    // `localhost:3000` would silently route to a non-existent host.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = overslash_api::config::Config {
        async_execution: Default::default(),
        google_directory: Default::default(),
        staged_uploads: Default::default(),
        call_stream_idle_timeout_ms: 30_000,
        call_timeout_max_ms: 110_000,
        call_timeout_ms: 30_000,
        host: "127.0.0.1".into(),
        port: 0,
        database_url: String::new(),
        db_max_connections: 5,
        db_min_connections: 1,
        db_acquire_timeout_secs: 10,
        events_stream_max_connection_secs: 30,
        live_map_enabled: false,
        db_background_max_connections: 2,
        secrets_encryption_key: enc_key_hex,
        secrets_encryption_key_previous: None,
        secrets_encryption_key_active_id: 1,
        secrets_encryption_key_previous_id: 0,
        signing_key: "cd".repeat(32),
        approval_expiry_secs: 1800,
        execution_pending_ttl_secs: 900,
        execution_replay_timeout_secs: 30,
        sweep_grace_secs: 60,
        services_dir: "services".into(),
        google_auth_client_id: None,
        google_auth_client_secret: None,
        github_auth_client_id: None,
        github_auth_client_secret: None,
        public_url: format!("http://{addr}"),
        dev_auth_enabled: false,
        magic_link_enabled: true,
        admin_step_up_max_age_secs: 3600,
        admin_step_up_callback_time_providers: vec!["github".into()],
        max_response_body_bytes: 5_242_880,
        audit_response_body_max_bytes: 65_536,
        filter_timeout_ms: 2000,
        download_token_ttl_secs: 900,
        upload_token_ttl_secs: 900,
        upload_max_bytes: 100 * 1024 * 1024,
        call_result_max_bytes: 1024 * 1024,
        dashboard_url: "/".into(),
        dashboard_origin: "*localhost*".into(),
        mcp_extra_origins: String::new(),
        redis_url: None,
        redis_auth: Default::default(),
        redis_ca_cert: None,
        resolve_cache_ttl_secs: 300,
        resolve_cache_negative_ttl_secs: 30,
        resolve_cache_scope_ttl_max_secs: 300,
        resolve_cache_timeout_ms: 100,
        resolve_cache_max_entries: 10_000,
        resolve_cache_namespace: None,
        default_rate_limit: 10000,
        default_rate_window_secs: 60,
        ingress_rate_limits: overslash_api::config::IngressRateLimits::disabled(),
        allow_org_creation: true,
        trial_default_duration_days: 30,
        single_org_mode: None,
        app_host_suffix: None,
        api_host_suffix: None,
        session_cookie_domain: None,
        cloud_billing: false,
        stripe_secret_key: None,
        stripe_webhook_secret: None,
        stripe_eur_price_id: None,
        stripe_usd_price_id: None,
        stripe_eur_lookup_key: "overslash_seat_eur".into(),
        stripe_usd_lookup_key: "overslash_seat_usd".into(),
        stripe_api_base: "https://api.stripe.com/v1".into(),
        service_base_overrides: std::collections::HashMap::new(),
        platform_credentials: Vec::new(),
        gcp_metadata_url: "http://metadata.google.internal".into(),
        oversla_sh_base_url: None,
        oversla_sh_api_key: None,
        email_provider: None,
        email_from: None,
        email_reply_to: None,
        email_api_key: None,
        preview_origin_allowlist: None,
        deployment_env: Default::default(),
        connection_return_url_allowed_hosts: Vec::new(),
        trusted_proxies: Default::default(),
        loopback: Default::default(),
    };
    customize(&mut config);

    let state = overslash_api::AppState {
        db: pool,
        config,
        http_client: reqwest::Client::new(),
        registry: Arc::new(registry),
        rate_limiter: std::sync::Arc::new(
            overslash_api::services::rate_limit::InMemoryRateLimitStore::new(),
        ),
        rate_limit_cache: std::sync::Arc::new(
            overslash_api::services::rate_limit::RateLimitConfigCache::new(
                std::time::Duration::from_secs(30),
            ),
        ),
        free_unlimited_cache: std::sync::Arc::new(
            overslash_api::services::billing_tier::FreeUnlimitedCache::new(
                std::time::Duration::from_secs(30),
            ),
        ),
        auth_code_store: overslash_api::services::oauth_as::AuthCodeStore::new(),
        pending_authorize_store: overslash_api::services::oauth_as::PendingAuthorizeStore::new(),
        embedder: std::sync::Arc::new(overslash_core::embeddings::DisabledEmbedder),
        embeddings_available: false,
        platform_registry: std::sync::Arc::new(
            overslash_api::services::platform_registry::build_registry(),
        ),
        mailer: std::sync::Arc::new(overslash_core::email::NoopMailer),
        event_bus: overslash_api::services::events::EventBus::new(),
        resolve_cache: overslash_api::services::resolve_cache::in_memory(10_000),
        session_cache: overslash_api::services::user_sessions::cache::in_memory(),
        test_resources: None,
        background_db: None,
    };

    let app = axum::Router::new()
        .merge(overslash_api::routes::health::router())
        .merge(overslash_api::routes::version::router())
        .merge(overslash_api::routes::orgs::router())
        .merge(overslash_api::routes::instance::router())
        .merge(overslash_api::routes::identities::router())
        .merge(overslash_api::routes::api_keys::router())
        .merge(overslash_api::routes::secrets::router())
        .merge(overslash_api::routes::secret_requests::router())
        .merge(overslash_api::routes::permissions::router())
        .merge(overslash_api::routes::actions::router())
        .merge(overslash_api::routes::downloads::router())
        .merge(overslash_api::routes::uploads::router())
        .merge(overslash_api::routes::actions::validate_router())
        .merge(overslash_api::routes::approvals::router())
        .merge(overslash_api::routes::executions::router())
        .merge(overslash_api::routes::audit::router())
        .merge(overslash_api::routes::webhooks::router())
        .merge(overslash_api::routes::services::router())
        .merge(overslash_api::routes::templates::router())
        .merge(overslash_api::routes::connections::router())
        .merge(overslash_api::routes::byoc_credentials::router())
        .merge(overslash_api::routes::oauth_providers::router())
        .merge(overslash_api::routes::auth::router())
        .merge(overslash_api::routes::org_idp_configs::router())
        .merge(overslash_api::routes::org_invites::router())
        .merge(overslash_api::routes::account_invitations::router())
        .merge(overslash_api::routes::org_members::router())
        .merge(overslash_api::routes::org_oauth_credentials::router())
        .merge(overslash_api::routes::org_service_keys::router())
        .merge(overslash_api::routes::groups::router())
        .merge(overslash_api::routes::directory_groups::router())
        .merge(overslash_api::routes::google_directory::router())
        .merge(overslash_api::routes::rate_limits::router())
        .merge(overslash_api::routes::preferences::router())
        .merge(overslash_api::mcp_oauth_routes(&state))
        .merge(overslash_api::routes::oauth::consent_router())
        .merge(overslash_api::routes::oauth_mcp_clients::router())
        .merge(overslash_api::routes::search::router())
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            overslash_api::middleware::session_gate::session_gate,
        ))
        .with_state(state)
        .layer(axum::middleware::from_fn(
            overslash_api::middleware::security_headers::security_headers,
        ));

    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap()
    });

    (format!("http://{addr}"), Client::new())
}

/// Start API wired for semantic-search integration tests. Loads the real
/// `services/` registry (so gmail/google_calendar/resend/etc. are present),
/// injects the deterministic [`StubEmbedder`] so the cosine path runs
/// without downloading model weights, and flips `embeddings_available` to
/// true so the endpoint actually issues pgvector queries.
pub async fn start_api_for_search(pool: PgPool) -> (String, Client) {
    let ws_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let registry = overslash_core::registry::ServiceRegistry::load_from_dir(
        &ws_root.join("services"),
        overslash_core::template_vars::Vars::for_tests(),
    )
    .unwrap_or_default();

    let config = overslash_api::config::Config {
        async_execution: Default::default(),
        google_directory: Default::default(),
        staged_uploads: Default::default(),
        call_stream_idle_timeout_ms: 30_000,
        call_timeout_max_ms: 110_000,
        call_timeout_ms: 30_000,
        host: "127.0.0.1".into(),
        port: 0,
        database_url: String::new(),
        db_max_connections: 5,
        db_min_connections: 1,
        db_acquire_timeout_secs: 10,
        events_stream_max_connection_secs: 30,
        live_map_enabled: false,
        db_background_max_connections: 2,
        secrets_encryption_key: "ab".repeat(32),
        secrets_encryption_key_previous: None,
        secrets_encryption_key_active_id: 1,
        secrets_encryption_key_previous_id: 0,
        signing_key: "cd".repeat(32),
        approval_expiry_secs: 1800,
        execution_pending_ttl_secs: 900,
        execution_replay_timeout_secs: 30,
        sweep_grace_secs: 60,
        services_dir: "services".into(),
        google_auth_client_id: None,
        google_auth_client_secret: None,
        github_auth_client_id: None,
        github_auth_client_secret: None,
        public_url: "http://localhost:3000".into(),
        dev_auth_enabled: false,
        magic_link_enabled: true,
        admin_step_up_max_age_secs: 3600,
        admin_step_up_callback_time_providers: vec!["github".into()],
        max_response_body_bytes: 5_242_880,
        audit_response_body_max_bytes: 65_536,
        filter_timeout_ms: 2000,
        download_token_ttl_secs: 900,
        upload_token_ttl_secs: 900,
        upload_max_bytes: 100 * 1024 * 1024,
        call_result_max_bytes: 1024 * 1024,
        dashboard_url: "/".into(),
        dashboard_origin: "*localhost*".into(),
        mcp_extra_origins: String::new(),
        redis_url: None,
        redis_auth: Default::default(),
        redis_ca_cert: None,
        resolve_cache_ttl_secs: 300,
        resolve_cache_negative_ttl_secs: 30,
        resolve_cache_scope_ttl_max_secs: 300,
        resolve_cache_timeout_ms: 100,
        resolve_cache_max_entries: 10_000,
        resolve_cache_namespace: None,
        default_rate_limit: 10000,
        default_rate_window_secs: 60,
        ingress_rate_limits: overslash_api::config::IngressRateLimits::disabled(),
        allow_org_creation: true,
        trial_default_duration_days: 30,
        single_org_mode: None,
        app_host_suffix: None,
        api_host_suffix: None,
        session_cookie_domain: None,
        cloud_billing: false,
        stripe_secret_key: None,
        stripe_webhook_secret: None,
        stripe_eur_price_id: None,
        stripe_usd_price_id: None,
        stripe_eur_lookup_key: "overslash_seat_eur".into(),
        stripe_usd_lookup_key: "overslash_seat_usd".into(),
        stripe_api_base: "https://api.stripe.com/v1".into(),
        service_base_overrides: std::collections::HashMap::new(),
        platform_credentials: Vec::new(),
        gcp_metadata_url: "http://metadata.google.internal".into(),
        oversla_sh_base_url: None,
        oversla_sh_api_key: None,
        email_provider: None,
        email_from: None,
        email_reply_to: None,
        email_api_key: None,
        preview_origin_allowlist: None,
        deployment_env: Default::default(),
        connection_return_url_allowed_hosts: Vec::new(),
        trusted_proxies: Default::default(),
        loopback: Default::default(),
    };

    let state = overslash_api::AppState {
        db: pool,
        config,
        http_client: reqwest::Client::new(),
        registry: Arc::new(registry),
        rate_limiter: std::sync::Arc::new(
            overslash_api::services::rate_limit::InMemoryRateLimitStore::new(),
        ),
        rate_limit_cache: std::sync::Arc::new(
            overslash_api::services::rate_limit::RateLimitConfigCache::new(
                std::time::Duration::from_secs(30),
            ),
        ),
        free_unlimited_cache: std::sync::Arc::new(
            overslash_api::services::billing_tier::FreeUnlimitedCache::new(
                std::time::Duration::from_secs(30),
            ),
        ),
        auth_code_store: overslash_api::services::oauth_as::AuthCodeStore::new(),
        pending_authorize_store: overslash_api::services::oauth_as::PendingAuthorizeStore::new(),
        embedder: std::sync::Arc::new(overslash_core::embeddings::StubEmbedder),
        embeddings_available: true,
        platform_registry: std::sync::Arc::new(
            overslash_api::services::platform_registry::build_registry(),
        ),
        mailer: std::sync::Arc::new(overslash_core::email::NoopMailer),
        event_bus: overslash_api::services::events::EventBus::new(),
        resolve_cache: overslash_api::services::resolve_cache::in_memory(10_000),
        session_cache: overslash_api::services::user_sessions::cache::in_memory(),
        test_resources: None,
        background_db: None,
    };

    let app = axum::Router::new()
        .merge(overslash_api::routes::health::router())
        .merge(overslash_api::routes::version::router())
        .merge(overslash_api::routes::orgs::router())
        .merge(overslash_api::routes::instance::router())
        .merge(overslash_api::routes::identities::router())
        .merge(overslash_api::routes::api_keys::router())
        .merge(overslash_api::routes::groups::router())
        .merge(overslash_api::routes::directory_groups::router())
        .merge(overslash_api::routes::google_directory::router())
        .merge(overslash_api::routes::services::router())
        .merge(overslash_api::routes::templates::router())
        .merge(overslash_api::routes::connections::router())
        .merge(overslash_api::routes::oauth_providers::router())
        .merge(overslash_api::routes::search::router())
        .merge(overslash_api::routes::actions::router())
        .merge(overslash_api::routes::downloads::router())
        .merge(overslash_api::routes::uploads::router())
        .merge(overslash_api::routes::actions::validate_router())
        .merge(overslash_api::routes::auth::router())
        .merge(overslash_api::mcp_oauth_routes(&state))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            overslash_api::middleware::session_gate::session_gate,
        ))
        .with_state(state)
        .layer(axum::middleware::from_fn(
            overslash_api::middleware::security_headers::security_headers,
        ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap()
    });

    (format!("http://{addr}"), Client::new())
}

/// Start API with a custom max response body size (for testing size limits).
pub async fn start_api_with_body_limit(pool: PgPool, max_bytes: usize) -> (SocketAddr, Client) {
    // Bind first so `public_url` is the address the server actually answers on.
    // Deferred downloads mint absolute URLs off `public_url`; a placeholder here
    // produces a descriptor pointing at a port nothing is listening to.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let config = overslash_api::config::Config {
        async_execution: Default::default(),
        google_directory: Default::default(),
        staged_uploads: Default::default(),
        call_stream_idle_timeout_ms: 30_000,
        call_timeout_max_ms: 110_000,
        call_timeout_ms: 30_000,
        host: "127.0.0.1".into(),
        port: 0,
        database_url: String::new(),
        db_max_connections: 5,
        db_min_connections: 1,
        db_acquire_timeout_secs: 10,
        events_stream_max_connection_secs: 30,
        live_map_enabled: false,
        db_background_max_connections: 2,
        secrets_encryption_key: "ab".repeat(32),
        secrets_encryption_key_previous: None,
        secrets_encryption_key_active_id: 1,
        secrets_encryption_key_previous_id: 0,
        signing_key: "cd".repeat(32),
        approval_expiry_secs: 1800,
        execution_pending_ttl_secs: 900,
        execution_replay_timeout_secs: 30,
        sweep_grace_secs: 60,
        services_dir: "services".into(),
        google_auth_client_id: None,
        google_auth_client_secret: None,
        github_auth_client_id: None,
        github_auth_client_secret: None,
        public_url: format!("http://{addr}"),
        dev_auth_enabled: false,
        magic_link_enabled: true,
        admin_step_up_max_age_secs: 3600,
        admin_step_up_callback_time_providers: vec!["github".into()],
        max_response_body_bytes: max_bytes,
        audit_response_body_max_bytes: 65_536,
        filter_timeout_ms: 2000,
        download_token_ttl_secs: 900,
        upload_token_ttl_secs: 900,
        upload_max_bytes: 100 * 1024 * 1024,
        call_result_max_bytes: 1024 * 1024,
        dashboard_url: "/".into(),
        dashboard_origin: "*localhost*".into(),
        mcp_extra_origins: String::new(),
        redis_url: None,
        redis_auth: Default::default(),
        redis_ca_cert: None,
        resolve_cache_ttl_secs: 300,
        resolve_cache_negative_ttl_secs: 30,
        resolve_cache_scope_ttl_max_secs: 300,
        resolve_cache_timeout_ms: 100,
        resolve_cache_max_entries: 10_000,
        resolve_cache_namespace: None,
        default_rate_limit: 10000,
        default_rate_window_secs: 60,
        ingress_rate_limits: overslash_api::config::IngressRateLimits::disabled(),
        allow_org_creation: true,
        trial_default_duration_days: 30,
        single_org_mode: None,
        app_host_suffix: None,
        api_host_suffix: None,
        session_cookie_domain: None,
        cloud_billing: false,
        stripe_secret_key: None,
        stripe_webhook_secret: None,
        stripe_eur_price_id: None,
        stripe_usd_price_id: None,
        stripe_eur_lookup_key: "overslash_seat_eur".into(),
        stripe_usd_lookup_key: "overslash_seat_usd".into(),
        stripe_api_base: "https://api.stripe.com/v1".into(),
        service_base_overrides: std::collections::HashMap::new(),
        platform_credentials: Vec::new(),
        gcp_metadata_url: "http://metadata.google.internal".into(),
        oversla_sh_base_url: None,
        oversla_sh_api_key: None,
        email_provider: None,
        email_from: None,
        email_reply_to: None,
        email_api_key: None,
        preview_origin_allowlist: None,
        deployment_env: Default::default(),
        connection_return_url_allowed_hosts: Vec::new(),
        trusted_proxies: Default::default(),
        loopback: Default::default(),
    };

    let state = overslash_api::AppState {
        db: pool,
        config,
        http_client: reqwest::Client::new(),
        registry: Arc::new(overslash_core::registry::ServiceRegistry::with_builtins()),
        rate_limiter: std::sync::Arc::new(
            overslash_api::services::rate_limit::InMemoryRateLimitStore::new(),
        ),
        rate_limit_cache: std::sync::Arc::new(
            overslash_api::services::rate_limit::RateLimitConfigCache::new(
                std::time::Duration::from_secs(30),
            ),
        ),
        free_unlimited_cache: std::sync::Arc::new(
            overslash_api::services::billing_tier::FreeUnlimitedCache::new(
                std::time::Duration::from_secs(30),
            ),
        ),
        auth_code_store: overslash_api::services::oauth_as::AuthCodeStore::new(),
        pending_authorize_store: overslash_api::services::oauth_as::PendingAuthorizeStore::new(),
        embedder: std::sync::Arc::new(overslash_core::embeddings::DisabledEmbedder),
        embeddings_available: false,
        platform_registry: std::sync::Arc::new(
            overslash_api::services::platform_registry::build_registry(),
        ),
        mailer: std::sync::Arc::new(overslash_core::email::NoopMailer),
        event_bus: overslash_api::services::events::EventBus::new(),
        resolve_cache: overslash_api::services::resolve_cache::in_memory(10_000),
        session_cache: overslash_api::services::user_sessions::cache::in_memory(),
        test_resources: None,
        background_db: None,
    };

    let app = axum::Router::new()
        .merge(overslash_api::routes::health::router())
        .merge(overslash_api::routes::version::router())
        .merge(overslash_api::routes::orgs::router())
        .merge(overslash_api::routes::instance::router())
        .merge(overslash_api::routes::identities::router())
        .merge(overslash_api::routes::api_keys::router())
        .merge(overslash_api::routes::secrets::router())
        .merge(overslash_api::routes::secret_requests::router())
        .merge(overslash_api::routes::permissions::router())
        .merge(overslash_api::routes::actions::router())
        .merge(overslash_api::routes::downloads::router())
        .merge(overslash_api::routes::uploads::router())
        .merge(overslash_api::routes::actions::validate_router())
        .merge(overslash_api::routes::approvals::router())
        .merge(overslash_api::routes::executions::router())
        .merge(overslash_api::routes::audit::router())
        .merge(overslash_api::routes::webhooks::router())
        .merge(overslash_api::routes::services::router())
        .merge(overslash_api::routes::templates::router())
        .merge(overslash_api::routes::connections::router())
        .merge(overslash_api::routes::byoc_credentials::router())
        .merge(overslash_api::routes::oauth_providers::router())
        .merge(overslash_api::routes::auth::router())
        .merge(overslash_api::routes::org_idp_configs::router())
        .merge(overslash_api::routes::org_invites::router())
        .merge(overslash_api::routes::account_invitations::router())
        .merge(overslash_api::routes::org_members::router())
        .merge(overslash_api::routes::org_oauth_credentials::router())
        .merge(overslash_api::routes::org_service_keys::router())
        .merge(overslash_api::routes::groups::router())
        .merge(overslash_api::routes::directory_groups::router())
        .merge(overslash_api::routes::google_directory::router())
        .merge(overslash_api::routes::rate_limits::router())
        .merge(overslash_api::routes::preferences::router())
        .merge(overslash_api::mcp_oauth_routes(&state))
        .merge(overslash_api::routes::oauth::consent_router())
        .merge(overslash_api::routes::oauth_mcp_clients::router())
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            overslash_api::middleware::session_gate::session_gate,
        ))
        .with_state(state)
        .layer(axum::middleware::from_fn(
            overslash_api::middleware::security_headers::security_headers,
        ));

    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap()
    });

    (addr, Client::new())
}

// ─── openapi fixtures ──────────────────────────────────────────────────────

/// Render an OpenAPI Jinja template loaded via `include_str!` with the given
/// context values. Templates live under `tests/fixtures/openapi/`. We use
/// minijinja rather than hand-rolled string substitution so fixtures can grow
/// into conditionals/loops later without churn on the helper.
pub fn render_openapi(template: &str, ctx: &[(&str, &str)]) -> String {
    use minijinja::{Environment, Value};
    use std::collections::BTreeMap;
    let mut env = Environment::new();
    env.add_template("t", template).expect("template parses");
    let bag: BTreeMap<String, Value> = ctx
        .iter()
        .map(|(k, v)| ((*k).to_string(), Value::from(*v)))
        .collect();
    env.get_template("t")
        .unwrap()
        .render(Value::from(bag))
        .expect("template renders")
}

/// Render the shared minimal OpenAPI fixture for the given template key.
/// Display name defaults to the key — pass both separately via `render_openapi`
/// when you need a different display name.
pub fn minimal_openapi(key: &str) -> String {
    render_openapi(
        include_str!("../fixtures/openapi/minimal.yaml.tmpl"),
        &[("key", key), ("display_name", key)],
    )
}

/// Options for `seed_org_user_key`.
#[derive(Default, Clone, Copy)]
pub struct SeedOptions {
    /// Mark the new org as a personal (1-member) tenant.
    pub is_personal: bool,
    /// Flip `identities.is_org_admin` so the resulting API key passes
    /// `AdminAcl` extraction.
    pub is_admin: bool,
}

/// Insert org + user identity + user-bound API key directly via SQL,
/// bypassing the HTTP bootstrap path. Returns `(org_id, user_id, raw_api_key)`.
///
/// The raw key is the literal `osk_<32-char-suffix>` string the caller would
/// send in `Authorization: Bearer …`; the row stored in `api_keys` carries
/// the argon2 hash (matches the production flow). Used by tests that need
/// fine control over org/identity setup without going through the public
/// `POST /v1/orgs` route — useful for testing rate-limit middleware,
/// per-org plan flags, etc.
pub async fn seed_org_user_key(pool: &PgPool, opts: SeedOptions) -> (Uuid, Uuid, String) {
    use rand::RngExt;

    let org_id = Uuid::new_v4();
    sqlx::query("INSERT INTO orgs (id, name, slug, is_personal) VALUES ($1, $2, $3, $4)")
        .bind(org_id)
        .bind("test-org")
        .bind(format!("test-{}", Uuid::new_v4()))
        .bind(opts.is_personal)
        .execute(pool)
        .await
        .unwrap();

    let user_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO identities (id, org_id, name, kind, is_org_admin)
         VALUES ($1, $2, $3, 'user', $4)",
    )
    .bind(user_id)
    .bind(org_id)
    .bind("test-user")
    .bind(opts.is_admin)
    .execute(pool)
    .await
    .unwrap();

    let suffix: String = (0..32)
        .map(|_| {
            let chars = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
            chars[rand::rng().random_range(0..chars.len())] as char
        })
        .collect();
    let raw_key = format!("osk_{suffix}");
    let prefix = raw_key[..12].to_string();

    use argon2::{Argon2, PasswordHasher};
    let hash = Argon2::default()
        .hash_password(raw_key.as_bytes())
        .unwrap()
        .to_string();

    sqlx::query(
        "INSERT INTO api_keys (org_id, identity_id, name, key_hash, key_prefix, scopes)
         VALUES ($1, $2, $3, $4, $5, ARRAY[]::text[])",
    )
    .bind(org_id)
    .bind(user_id)
    .bind("test-key")
    .bind(&hash)
    .bind(&prefix)
    .execute(pool)
    .await
    .unwrap();

    (org_id, user_id, raw_key)
}

/// Seed an `oauth_connection_flows` row and return its id, suitable for
/// using as the OAuth `state` query parameter. Replaces the hand-crafted
/// state strings that pre-dated the single-id state design.
pub async fn seed_oauth_flow(
    pool: &PgPool,
    org_id: Uuid,
    identity_id: Uuid,
    provider_key: &str,
    byoc_credential_id: Option<Uuid>,
) -> String {
    seed_oauth_flow_with_scopes(
        pool,
        org_id,
        identity_id,
        provider_key,
        byoc_credential_id,
        &[],
    )
    .await
}

/// [`seed_oauth_flow`] with explicit requested scopes on the flow row — for
/// tests exercising the RFC 6749 §5.1 fallback (token response omits `scope`
/// → the requested set is recorded as granted).
pub async fn seed_oauth_flow_with_scopes(
    pool: &PgPool,
    org_id: Uuid,
    identity_id: Uuid,
    provider_key: &str,
    byoc_credential_id: Option<Uuid>,
    scopes: &[String],
) -> String {
    use overslash_db::repos::oauth_connection_flow::{self, CreateOauthConnectionFlow};
    use time::{Duration, OffsetDateTime};

    let flow_id = format!("flow_{}", &Uuid::new_v4().simple().to_string()[..16]);
    oauth_connection_flow::create(
        pool,
        &CreateOauthConnectionFlow {
            id: &flow_id,
            org_id,
            identity_id,
            actor_identity_id: identity_id,
            provider_key,
            byoc_credential_id,
            scopes,
            pkce_code_verifier: None,
            upstream_authorize_url: "https://example.test/authorize",
            expires_at: OffsetDateTime::now_utc() + Duration::minutes(10),
            created_ip: None,
            created_user_agent: None,
            return_url: None,
            upgrade_connection_id: None,
            service_instance_id: None,
            pin_service_instance_ids: &[],
        },
    )
    .await
    .unwrap();
    flow_id
}

/// Build a bare [`overslash_api::AppState`] around `pool`.
///
/// For tests that exercise a service or middleware directly rather than over
/// HTTP, where `start_api*` would be a whole router too many. Deliberately
/// minimal: no registry, embeddings disabled, `NoopMailer`, and
/// `test_resources: None` so `state.db(&Extensions::default())` resolves to
/// `pool` rather than a shared bootstrap pool.
pub async fn make_app_state(pool: PgPool) -> overslash_api::AppState {
    let config = overslash_api::config::Config {
        call_result_max_bytes: 1024 * 1024,
        async_execution: Default::default(),
        google_directory: Default::default(),
        staged_uploads: Default::default(),
        call_stream_idle_timeout_ms: 30_000,
        call_timeout_max_ms: 110_000,
        call_timeout_ms: 30_000,
        host: "127.0.0.1".into(),
        port: 0,
        database_url: String::new(),
        db_max_connections: 5,
        db_min_connections: 1,
        db_acquire_timeout_secs: 10,
        events_stream_max_connection_secs: 30,
        live_map_enabled: false,
        db_background_max_connections: 2,
        secrets_encryption_key: "ab".repeat(32),
        secrets_encryption_key_previous: None,
        secrets_encryption_key_active_id: 1,
        secrets_encryption_key_previous_id: 0,
        signing_key: "cd".repeat(32),
        approval_expiry_secs: 1800,
        execution_pending_ttl_secs: 900,
        execution_replay_timeout_secs: 30,
        sweep_grace_secs: 60,
        services_dir: "services".into(),
        google_auth_client_id: None,
        google_auth_client_secret: None,
        github_auth_client_id: None,
        github_auth_client_secret: None,
        public_url: "http://localhost:3000".into(),
        dev_auth_enabled: false,
        magic_link_enabled: true,
        admin_step_up_max_age_secs: 3600,
        admin_step_up_callback_time_providers: vec!["github".into()],
        max_response_body_bytes: 5_242_880,
        audit_response_body_max_bytes: 65_536,
        filter_timeout_ms: 2000,
        download_token_ttl_secs: 900,
        upload_token_ttl_secs: 900,
        upload_max_bytes: 100 * 1024 * 1024,
        dashboard_url: "/".into(),
        dashboard_origin: "*localhost*".into(),
        mcp_extra_origins: String::new(),
        redis_url: None,
        redis_auth: Default::default(),
        redis_ca_cert: None,
        resolve_cache_ttl_secs: 300,
        resolve_cache_negative_ttl_secs: 30,
        resolve_cache_scope_ttl_max_secs: 300,
        resolve_cache_timeout_ms: 100,
        resolve_cache_max_entries: 10_000,
        resolve_cache_namespace: None,
        default_rate_limit: 1000,
        default_rate_window_secs: 60,
        ingress_rate_limits: overslash_api::config::IngressRateLimits::disabled(),
        allow_org_creation: true,
        trial_default_duration_days: 30,
        single_org_mode: None,
        app_host_suffix: None,
        api_host_suffix: None,
        session_cookie_domain: None,
        cloud_billing: false,
        stripe_secret_key: None,
        stripe_webhook_secret: None,
        stripe_eur_price_id: None,
        stripe_usd_price_id: None,
        stripe_eur_lookup_key: "overslash_seat_eur".into(),
        stripe_usd_lookup_key: "overslash_seat_usd".into(),
        stripe_api_base: "https://api.stripe.com/v1".into(),
        service_base_overrides: std::collections::HashMap::new(),
        platform_credentials: Vec::new(),
        gcp_metadata_url: "http://metadata.google.internal".into(),
        oversla_sh_base_url: None,
        oversla_sh_api_key: None,
        email_provider: None,
        email_from: None,
        email_reply_to: None,
        email_api_key: None,
        preview_origin_allowlist: None,
        deployment_env: Default::default(),
        connection_return_url_allowed_hosts: Vec::new(),
        trusted_proxies: Default::default(),
        loopback: Default::default(),
    };
    // Hand out a 1ms TTL so each test can flip the DB column and immediately
    // observe the new state without waiting on cache expiry. Tests that want
    // to verify the cache itself call `invalidate()` explicitly.
    let free_unlimited_cache = Arc::new(
        overslash_api::services::billing_tier::FreeUnlimitedCache::new(
            std::time::Duration::from_millis(1),
        ),
    );
    overslash_api::AppState {
        db: pool,
        config,
        http_client: reqwest::Client::new(),
        registry: Arc::new(overslash_core::registry::ServiceRegistry::default()),
        rate_limiter: Arc::new(overslash_api::services::rate_limit::InMemoryRateLimitStore::new()),
        rate_limit_cache: Arc::new(
            overslash_api::services::rate_limit::RateLimitConfigCache::new(
                std::time::Duration::from_secs(30),
            ),
        ),
        free_unlimited_cache,
        auth_code_store: overslash_api::services::oauth_as::AuthCodeStore::new(),
        pending_authorize_store: overslash_api::services::oauth_as::PendingAuthorizeStore::new(),
        embedder: std::sync::Arc::new(overslash_core::embeddings::DisabledEmbedder),
        embeddings_available: false,
        platform_registry: std::sync::Arc::new(
            overslash_api::services::platform_registry::build_registry(),
        ),
        mailer: std::sync::Arc::new(overslash_core::email::NoopMailer),
        event_bus: overslash_api::services::events::EventBus::new(),
        resolve_cache: overslash_api::services::resolve_cache::in_memory(10_000),
        session_cache: overslash_api::services::user_sessions::cache::in_memory(),
        test_resources: None,
        background_db: None,
    }
}
