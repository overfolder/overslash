//! Worker-level semantics for async executions, driven directly.
//!
//! These call the repo/scope functions rather than waiting on the 2s loop —
//! the established pattern for the maintenance sweeps (insert, backdate with
//! raw SQL, invoke the function, assert). It keeps the tests deterministic and
//! fast, and it means a failure points at the claim/lease logic rather than at
//! scheduling.

use sqlx::PgPool;
use uuid::Uuid;

use overslash_db::repos::execution::{AsyncExecutionInput, AsyncOutcome};
use overslash_db::scopes::SystemScope;

use crate::common;

/// Insert an org + identity and return `(org_id, identity_id)`.
async fn seed_identity(pool: &PgPool) -> (Uuid, Uuid) {
    let (org_id, user_id, _key) = common::seed_org_user_key(
        pool,
        common::SeedOptions {
            is_personal: false,
            is_admin: true,
        },
    )
    .await;
    (org_id, user_id)
}

/// Queue an async execution and return its id.
async fn queue_async(pool: &PgPool, org_id: Uuid, identity_id: Uuid) -> Uuid {
    let scope = SystemScope::new_internal(pool.clone()).scope_for_org(org_id);
    let payload = serde_json::json!({
        "action": { "method": "GET", "url": "http://127.0.0.1:1/never", "headers": {} },
        "prefer_stream": false
    });
    let row = scope
        .create_async_execution(AsyncExecutionInput {
            org_id,
            identity_id,
            request: &payload,
            service_key: None,
            service_instance_id: None,
            tags: &[],
            render_verbose: None,
            template_key: Some("test"),
            description: Some("test async call"),
            client_ip: None,
            expires_at: time::OffsetDateTime::now_utc() + time::Duration::minutes(15),
        })
        .await
        .expect("queue async execution");
    row.id
}

async fn status_of(pool: &PgPool, id: Uuid) -> String {
    sqlx::query_scalar!("SELECT status FROM executions WHERE id = $1", id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn attempts_of(pool: &PgPool, id: Uuid) -> i32 {
    sqlx::query_scalar!("SELECT attempts FROM executions WHERE id = $1", id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Two workers racing the same queue must never both get the same row. This is
/// the property `FOR UPDATE SKIP LOCKED` exists for, and the one that would
/// silently produce duplicate upstream calls if it regressed.
#[tokio::test]
async fn concurrent_claims_are_disjoint() {
    let pool = common::test_pool().await;
    let (org_id, identity_id) = seed_identity(&pool).await;
    let system = SystemScope::new_internal(pool.clone());

    let mut queued = Vec::new();
    for _ in 0..6 {
        queued.push(queue_async(&pool, org_id, identity_id).await);
    }

    let (a, b) = tokio::join!(
        system.claim_async_executions("worker-a", 60, 6),
        system.claim_async_executions("worker-b", 60, 6),
    );
    let a: Vec<Uuid> = a.unwrap().into_iter().map(|c| c.id).collect();
    let b: Vec<Uuid> = b.unwrap().into_iter().map(|c| c.id).collect();

    for id in &a {
        assert!(!b.contains(id), "row {id} was claimed by both workers");
    }
    let mut all: Vec<Uuid> = a.iter().chain(b.iter()).copied().collect();
    all.sort();
    all.dedup();
    assert_eq!(all.len(), a.len() + b.len(), "claims overlapped");
    for id in queued {
        assert!(all.contains(&id), "row {id} was never claimed");
    }
}

/// A dead worker's row comes back, exactly once, and then gives up.
///
/// Also pins that `attempts` is charged by the *reclaim*, not by the claim —
/// which is what makes a clean hand-back at shutdown free.
#[tokio::test]
async fn expired_lease_requeues_then_exhausts() {
    let pool = common::test_pool().await;
    let (org_id, identity_id) = seed_identity(&pool).await;
    let system = SystemScope::new_internal(pool.clone());

    let id = queue_async(&pool, org_id, identity_id).await;
    let claimed = system
        .claim_async_executions("dead-worker", 60, 10)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(
        attempts_of(&pool, id).await,
        0,
        "claiming must not charge an attempt"
    );

    // The worker died: age the lease out.
    sqlx::query!(
        "UPDATE executions SET lease_expires_at = now() - interval '1 second' WHERE id = $1",
        id,
    )
    .execute(&pool)
    .await
    .unwrap();

    // max_attempts = 2 so the first expiry requeues rather than failing.
    let requeued = system.requeue_expired_async_leases(2, 900).await.unwrap();
    assert_eq!(requeued, 1);
    assert_eq!(status_of(&pool, id).await, "pending");
    assert_eq!(attempts_of(&pool, id).await, 1);

    // Second time around it has no attempts left.
    system
        .claim_async_executions("dead-worker-2", 60, 10)
        .await
        .unwrap();
    sqlx::query!(
        "UPDATE executions SET lease_expires_at = now() - interval '1 second' WHERE id = $1",
        id,
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        system.requeue_expired_async_leases(2, 900).await.unwrap(),
        0
    );
    assert_eq!(system.fail_exhausted_async_executions(2).await.unwrap(), 1);
    assert_eq!(status_of(&pool, id).await, "failed");
}

/// A row claimed near its queue deadline must not be requeued already-expired.
///
/// Without the `GREATEST(expires_at, …)` in the requeue, this row would come
/// back `pending` with a past `expires_at` and be swept to `expired` before any
/// worker could take it — a retry silently lost.
#[tokio::test]
async fn requeue_extends_the_queue_deadline() {
    let pool = common::test_pool().await;
    let (org_id, identity_id) = seed_identity(&pool).await;
    let system = SystemScope::new_internal(pool.clone());

    let id = queue_async(&pool, org_id, identity_id).await;
    system.claim_async_executions("w", 60, 10).await.unwrap();
    sqlx::query!(
        "UPDATE executions
            SET lease_expires_at = now() - interval '1 second',
                expires_at = now() - interval '1 second'
          WHERE id = $1",
        id,
    )
    .execute(&pool)
    .await
    .unwrap();

    assert_eq!(
        system.requeue_expired_async_leases(5, 900).await.unwrap(),
        1
    );
    assert_eq!(status_of(&pool, id).await, "pending");

    // The pending-expiry sweep must not now kill it.
    assert_eq!(system.expire_stale_executions().await.unwrap(), 0);
    assert_eq!(status_of(&pool, id).await, "pending");
}

/// Releasing at shutdown returns the row without charging an attempt — the
/// whole reason `attempts` counts lost leases rather than claims.
#[tokio::test]
async fn release_does_not_charge_an_attempt() {
    let pool = common::test_pool().await;
    let (org_id, identity_id) = seed_identity(&pool).await;
    let system = SystemScope::new_internal(pool.clone());

    let id = queue_async(&pool, org_id, identity_id).await;
    system.claim_async_executions("w", 60, 10).await.unwrap();
    assert!(system.release_async_execution(id, "w", 900).await.unwrap());

    assert_eq!(status_of(&pool, id).await, "pending");
    assert_eq!(attempts_of(&pool, id).await, 0);
}

/// Finalizing with a stale `worker_id` must not land: another worker may
/// already own the row, and a late result overwriting a fresh attempt is
/// exactly the corruption the lease exists to prevent.
#[tokio::test]
async fn finalize_with_a_lost_lease_is_refused() {
    let pool = common::test_pool().await;
    let (org_id, identity_id) = seed_identity(&pool).await;
    let system = SystemScope::new_internal(pool.clone());

    let id = queue_async(&pool, org_id, identity_id).await;
    system
        .claim_async_executions("real-owner", 60, 10)
        .await
        .unwrap();

    let result = serde_json::json!({"status_code": 200});
    let out = system
        .finalize_async_execution(org_id, id, "impostor", AsyncOutcome::Executed(&result))
        .await
        .unwrap();
    assert!(out.is_none(), "a stale worker must not be able to finalize");
    assert_eq!(status_of(&pool, id).await, "executing");
}

/// Cancel is immediate before start and cooperative after it.
#[tokio::test]
async fn cancel_is_immediate_before_start_and_cooperative_after() {
    let pool = common::test_pool().await;
    let (org_id, identity_id) = seed_identity(&pool).await;
    let system = SystemScope::new_internal(pool.clone());
    let scope = system.scope_for_org(org_id);

    // Pending: terminal straight away, so no pending row ever carries a live
    // cancel flag into a claim.
    let pending = queue_async(&pool, org_id, identity_id).await;
    let row = scope
        .request_execution_cancel(pending)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.status, "cancelled");

    // Executing: intent recorded, status untouched, heartbeat reports it.
    let running = queue_async(&pool, org_id, identity_id).await;
    system.claim_async_executions("w", 60, 10).await.unwrap();
    let row = scope
        .request_execution_cancel(running)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.status, "executing");
    assert!(row.cancel_requested);

    let stop = system
        .heartbeat_async_execution(running, "w", 60)
        .await
        .unwrap();
    assert_eq!(stop, Some(true), "the heartbeat is the cancel poll");
}

/// The regression that matters most: the async sweeps and the pre-existing
/// orphan reap must never touch each other's rows. The discriminator is
/// `request`, *not* `approval_id` — a gated call approved and queued (D66) is
/// approval-backed and worker-run at once. An approval-backed execution with no
/// stored payload runs on a request, so no async sweep may see it, and the
/// orphan reap must still see it. The symmetric case is pinned below.
#[tokio::test]
async fn async_sweeps_never_touch_inline_approval_replays() {
    let pool = common::test_pool().await;
    let (org_id, identity_id) = seed_identity(&pool).await;
    let system = SystemScope::new_internal(pool.clone());

    // An approval-backed execution, stuck `executing` well past any wall.
    let approval_id = Uuid::new_v4();
    sqlx::query!(
        "INSERT INTO approvals (id, org_id, identity_id, action_summary, permission_keys,
                                status, token, expires_at, current_resolver_identity_id)
         VALUES ($1, $2, $3, 'legacy', '{}', 'allowed', $4, now() + interval '1 hour', $3)",
        approval_id,
        org_id,
        identity_id,
        Uuid::new_v4().to_string(),
    )
    .execute(&pool)
    .await
    .unwrap();

    let exec_id = Uuid::new_v4();
    sqlx::query!(
        "INSERT INTO executions (id, approval_id, org_id, identity_id, status, started_at,
                                 lease_expires_at, expires_at)
         VALUES ($1, $2, $3, $4, 'executing', now() - interval '1 hour',
                 now() - interval '1 hour', now() + interval '1 hour')",
        exec_id,
        approval_id,
        org_id,
        identity_id,
    )
    .execute(&pool)
    .await
    .unwrap();

    // Every async sweep must ignore it, despite the deliberately expired lease.
    assert_eq!(
        system.requeue_expired_async_leases(5, 900).await.unwrap(),
        0
    );
    assert_eq!(system.fail_exhausted_async_executions(1).await.unwrap(), 0);
    assert_eq!(system.fail_async_executions_over_wall(60).await.unwrap(), 0);
    assert_eq!(status_of(&pool, exec_id).await, "executing");

    // And the claim must never pick it up: it is not a queued async row.
    let claimed = system.claim_async_executions("w", 60, 50).await.unwrap();
    assert!(claimed.iter().all(|c| c.id != exec_id));

    // The pre-existing orphan reap still owns it — semantics unchanged.
    assert_eq!(system.expire_orphaned_executions(60).await.unwrap(), 1);
    assert_eq!(status_of(&pool, exec_id).await, "failed");
}

/// The symmetric half: a gated call that was approved and queued *is* the async
/// sweeps' business, and is none of the orphan reap's.
///
/// This is the shape D66 introduced — `approval_id NOT NULL, request NOT NULL` —
/// and it is exactly the one an `approval_id IS NULL` predicate would have
/// missed. The sweeps key off `request`, so they see it.
#[tokio::test]
async fn async_sweeps_do_reach_a_queued_approval_replay() {
    let pool = common::test_pool().await;
    let (org_id, identity_id) = seed_identity(&pool).await;
    let system = SystemScope::new_internal(pool.clone());

    let approval_id = Uuid::new_v4();
    sqlx::query!(
        "INSERT INTO approvals (id, org_id, identity_id, action_summary, permission_keys,
                                status, token, expires_at, current_resolver_identity_id,
                                execution_mode)
         VALUES ($1, $2, $3, 'gated then queued', '{}', 'allowed', $4,
                 now() + interval '1 hour', $3, 'async')",
        approval_id,
        org_id,
        identity_id,
        Uuid::new_v4().to_string(),
    )
    .execute(&pool)
    .await
    .unwrap();

    // Claimed by a worker that then died: lease expired, payload present.
    let exec_id = Uuid::new_v4();
    sqlx::query!(
        "INSERT INTO executions (id, approval_id, org_id, identity_id, status, started_at,
                                 lease_expires_at, expires_at, worker_id, request)
         VALUES ($1, $2, $3, $4, 'executing', now() - interval '1 hour',
                 now() - interval '1 hour', now() + interval '1 hour', 'dead-worker',
                 '{\"action\": {\"method\": \"GET\", \"url\": \"http://127.0.0.1:1/x\", \"headers\": {}}}'::jsonb)",
        exec_id,
        approval_id,
        org_id,
        identity_id,
    )
    .execute(&pool)
    .await
    .unwrap();

    // The orphan reap is blind to it — lease liveness governs, not `started_at`.
    assert_eq!(system.expire_orphaned_executions(60).await.unwrap(), 0);
    assert_eq!(status_of(&pool, exec_id).await, "executing");

    // The reclaim sweep is not: it hands the row back and charges an attempt.
    assert_eq!(
        system.requeue_expired_async_leases(5, 900).await.unwrap(),
        1
    );
    assert_eq!(status_of(&pool, exec_id).await, "pending");
    assert_eq!(attempts_of(&pool, exec_id).await, 1);
}

/// The wall-clock backstop catches a worker that heartbeats forever on an
/// upstream that never answers — the case neither lease sweep can see.
#[tokio::test]
async fn wall_clock_backstop_fails_a_wedged_job() {
    let pool = common::test_pool().await;
    let (org_id, identity_id) = seed_identity(&pool).await;
    let system = SystemScope::new_internal(pool.clone());

    let id = queue_async(&pool, org_id, identity_id).await;
    system.claim_async_executions("w", 3600, 10).await.unwrap();
    // Lease is healthy; only `started_at` is old.
    sqlx::query!(
        "UPDATE executions SET started_at = now() - interval '2 hours' WHERE id = $1",
        id
    )
    .execute(&pool)
    .await
    .unwrap();

    assert_eq!(
        system.requeue_expired_async_leases(5, 900).await.unwrap(),
        0
    );
    assert_eq!(
        system.fail_async_executions_over_wall(3600).await.unwrap(),
        1
    );
    assert_eq!(status_of(&pool, id).await, "failed");
}

/// A job in flight when SIGTERM arrives must hand its lease back, not ride to
/// SIGKILL.
///
/// This is a regression test for a real bug: the worker stopped *claiming* on
/// shutdown but `execute` had no shutdown arm, so in-flight jobs kept running,
/// their leases expired ~60s later, and the reclaim sweep charged each one an
/// attempt — which at the default `max_attempts = 1` fails the job outright
/// rather than requeueing it. The module doc claimed the opposite.
///
/// `execute` takes the shutdown receiver as a parameter so this can drive the
/// path with a local channel instead of tripping the process-global that every
/// other test in the binary would then observe.
#[tokio::test]
async fn a_job_releases_its_lease_when_shutdown_is_already_signalled() {
    let pool = common::test_pool().await;
    let (org_id, identity_id) = seed_identity(&pool).await;
    let system = SystemScope::new_internal(pool.clone());

    let id = queue_async(&pool, org_id, identity_id).await;
    let claims = system
        .claim_async_executions(overslash_api::services::async_executor::worker_id(), 60, 10)
        .await
        .unwrap();
    assert_eq!(claims.len(), 1);
    assert_eq!(status_of(&pool, id).await, "executing");

    let (tx, rx) = tokio::sync::watch::channel(true); // already shutting down

    let state = common::make_app_state(pool.clone()).await;
    overslash_api::services::async_executor::job::execute(
        state,
        pool.clone(),
        claims.into_iter().next().unwrap(),
        rx,
        overslash_api::services::async_executor::job::JobMode::Queued,
    )
    .await
    .unwrap();
    drop(tx);

    // Back in the queue, and crucially *not* charged an attempt: a clean
    // hand-back is what keeps a redeploy from burning a job's only retry.
    assert_eq!(status_of(&pool, id).await, "pending");
    assert_eq!(attempts_of(&pool, id).await, 0);
}

/// A cancel accepted while a job runs must survive the worker shutting down
/// before its next heartbeat.
///
/// Regression test: the release put the row back to `pending` with
/// `cancel_requested` still set, and nothing reads that flag at claim time — so
/// another replica claimed the job and dialled the upstream again, for a call
/// the user had already cancelled.
#[tokio::test]
async fn a_cancelled_job_is_finalized_not_requeued_at_shutdown() {
    let pool = common::test_pool().await;
    let (org_id, identity_id) = seed_identity(&pool).await;
    let system = SystemScope::new_internal(pool.clone());

    let id = queue_async(&pool, org_id, identity_id).await;
    let claim = system
        .claim_async_executions(overslash_api::services::async_executor::worker_id(), 60, 10)
        .await
        .unwrap()
        .remove(0);

    let row = system
        .scope_for_org(org_id)
        .request_execution_cancel(id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        row.status, "executing",
        "a running job is only asked to stop"
    );

    // SIGTERM lands before the heartbeat that would have observed the cancel.
    let (_tx, rx) = tokio::sync::watch::channel(true);
    let state = common::make_app_state(pool.clone()).await;
    overslash_api::services::async_executor::job::execute(
        state,
        pool.clone(),
        claim,
        rx,
        overslash_api::services::async_executor::job::JobMode::Queued,
    )
    .await
    .unwrap();

    let reclaimed = system
        .claim_async_executions("another-replica", 60, 10)
        .await
        .unwrap();
    assert!(
        reclaimed.is_empty(),
        "a cancelled job must never be claimable again"
    );
    assert_eq!(status_of(&pool, id).await, "cancelled");

    // The worker owes the terminal event too: the cancel endpoint stays silent
    // for a running row. `emit` is fire-and-forget, so give it a moment.
    let mut announced = 0;
    for _ in 0..40 {
        announced = sqlx::query_scalar!(
            "SELECT payload FROM events WHERE org_id = $1 AND type = $2 ORDER BY id",
            org_id,
            "execution.cancelled",
        )
        .fetch_all(&pool)
        .await
        .unwrap()
        .len();
        if announced > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(announced, 1, "the cancellation must be announced once");
}

/// An approval-backed async execution notifies the approver, not just the
/// requester.
///
/// `audience::for_execution` documents that a resolver who gated a call has a
/// legitimate interest in how it turned out, but the worker passed `None`
/// unconditionally — so approvers never heard about the async calls they had
/// approved. The audience is frozen into the event row at emit time, which is
/// what makes this assertable.
#[tokio::test]
async fn an_approval_backed_execution_notifies_its_resolver() {
    let pool = common::test_pool().await;
    let (org_id, identity_id) = seed_identity(&pool).await;
    let system = SystemScope::new_internal(pool.clone());

    // A second identity stands in for the approver, so "resolver present in the
    // audience" cannot pass by accidentally matching the requester.
    let resolver_id = Uuid::new_v4();
    sqlx::query!(
        "INSERT INTO identities (id, org_id, name, kind) VALUES ($1, $2, 'approver', 'user')",
        resolver_id,
        org_id,
    )
    .execute(&pool)
    .await
    .unwrap();

    let approval_id = Uuid::new_v4();
    sqlx::query!(
        "INSERT INTO approvals (id, org_id, identity_id, action_summary, permission_keys,
                                status, token, expires_at, current_resolver_identity_id)
         VALUES ($1, $2, $3, 'gated then queued', '{}', 'allowed', $4,
                 now() + interval '1 hour', $5)",
        approval_id,
        org_id,
        identity_id,
        Uuid::new_v4().to_string(),
        resolver_id,
    )
    .execute(&pool)
    .await
    .unwrap();

    let exec_id = queue_async(&pool, org_id, identity_id).await;
    sqlx::query!(
        "UPDATE executions SET approval_id = $2 WHERE id = $1",
        exec_id,
        approval_id,
    )
    .execute(&pool)
    .await
    .unwrap();

    let claims = system
        .claim_async_executions(overslash_api::services::async_executor::worker_id(), 60, 10)
        .await
        .unwrap();
    let claim = claims.into_iter().find(|c| c.id == exec_id).unwrap();

    let state = common::make_app_state(pool.clone()).await;
    let (_tx, rx) = tokio::sync::watch::channel(false);
    overslash_api::services::async_executor::job::execute(
        state,
        pool.clone(),
        claim,
        rx,
        overslash_api::services::async_executor::job::JobMode::Queued,
    )
    .await
    .unwrap();

    // `emit` is fire-and-forget, so give the insert a moment to land.
    for _ in 0..40 {
        let n: i64 = sqlx::query_scalar!(
            "SELECT count(*) AS \"n!\" FROM events WHERE org_id = $1",
            org_id
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        if n > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    let audience: Vec<Uuid> = sqlx::query_scalar!(
        "SELECT audience FROM events WHERE org_id = $1 ORDER BY id DESC LIMIT 1",
        org_id
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    assert!(
        audience.contains(&identity_id),
        "the requester must always see their own execution: {audience:?}"
    );
    assert!(
        audience.contains(&resolver_id),
        "the approver who gated this call must be in the audience: {audience:?}"
    );
}

/// A worker that starts after the shutdown signal must not claim anything.
///
/// `changed()` fires only on a *transition* and `subscribe()` marks the current
/// value seen, so a signal that landed before the loop subscribed would never
/// be observed — the worker would keep claiming straight through the shutdown
/// it exists to stop for, and ride to SIGKILL with unreleased leases.
///
/// This is the symmetric case of the pre-check in `job::execute`: the same bug
/// one level up, and it survived the first fix because that fix was applied to
/// the instance rather than to the pattern.
#[tokio::test]
async fn a_worker_starting_during_shutdown_claims_nothing() {
    let pool = common::test_pool().await;
    let (org_id, identity_id) = seed_identity(&pool).await;

    let id = queue_async(&pool, org_id, identity_id).await;
    let state = common::make_app_state(pool.clone()).await;

    // Already shutting down before the loop ever subscribes.
    let (_tx, rx) = tokio::sync::watch::channel(true);

    // Must return promptly rather than spinning: the tick is 2s, so anything
    // that observed the signal correctly is back well inside this budget.
    let ran = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        overslash_api::services::async_executor::run_with_shutdown(state, pool.clone(), rx),
    )
    .await;
    assert!(ran.is_ok(), "worker ignored a shutdown that preceded it");

    // And the queued row is untouched — never claimed, so never at risk of
    // being abandoned mid-flight by the imminent SIGKILL.
    assert_eq!(status_of(&pool, id).await, "pending");
    assert_eq!(attempts_of(&pool, id).await, 0);
}

/// Filtering by `origin` must happen in SQL, before `LIMIT`.
///
/// Applied after the limit it silently shorts a page: ask for 3 async calls
/// and get 1, because the newest 3 rows by date happened to be approval-backed.
/// The page looks like an answer, so nothing downstream can tell it was cut.
#[tokio::test]
async fn origin_filtering_does_not_short_the_page() {
    let pool = common::test_pool().await;
    let (org_id, identity_id) = seed_identity(&pool).await;
    let scope = SystemScope::new_internal(pool.clone()).scope_for_org(org_id);

    // Interleave so the newest rows are approval-backed: any filter applied
    // after `LIMIT 3` sees mostly the wrong origin.
    for i in 0..4 {
        let async_id = queue_async(&pool, org_id, identity_id).await;
        sqlx::query!(
            "UPDATE executions SET created_at = now() - make_interval(secs => $2) WHERE id = $1",
            async_id,
            (100 - i * 10) as f64,
        )
        .execute(&pool)
        .await
        .unwrap();

        let approval_id = Uuid::new_v4();
        sqlx::query!(
            "INSERT INTO approvals (id, org_id, identity_id, action_summary, permission_keys,
                                    status, token, expires_at, current_resolver_identity_id)
             VALUES ($1, $2, $3, 'gated', '{}', 'allowed', $4, now() + interval '1 hour', $3)",
            approval_id,
            org_id,
            identity_id,
            Uuid::new_v4().to_string(),
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query!(
            "INSERT INTO executions (approval_id, org_id, identity_id, status, expires_at, created_at)
             VALUES ($1, $2, $3, 'executed', now() + interval '1 hour', now())",
            approval_id,
            org_id,
            identity_id,
        )
        .execute(&pool)
        .await
        .unwrap();
    }

    let async_rows = scope
        .list_executions_for_identity(identity_id, false, None, Some("async_call"), 3)
        .await
        .unwrap();
    assert_eq!(
        async_rows.len(),
        3,
        "a full page of async rows exists, so the limit must be filled"
    );
    assert!(
        async_rows.iter().all(|r| r.approval_id.is_none()),
        "async_call must not return approval-backed rows"
    );

    let approval_rows = scope
        .list_executions_for_identity(identity_id, false, None, Some("approval"), 3)
        .await
        .unwrap();
    assert_eq!(approval_rows.len(), 3);
    assert!(approval_rows.iter().all(|r| r.approval_id.is_some()));

    // Unfiltered still sees both kinds.
    let all = scope
        .list_executions_for_identity(identity_id, false, None, None, 8)
        .await
        .unwrap();
    assert_eq!(all.len(), 8);
}
