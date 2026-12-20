//! Integration tests for the Myself-group model that absorbed the former
//! "user-level service bypass". Covers the new owner-managed Myself grant
//! controls, the read-bypass that skips Layer 2 for owner reads on owned
//! services, the self-group guard that prevents cross-owner grants, and the
//! admin-share path that exposes a previously-personal service to other groups.
#![allow(clippy::disallowed_methods)]

use crate::common;

use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

/// Bootstrap an org with an admin user, a regular user, and an agent under
/// that user. Returns (base, pool, admin_key, user_id, user_key, agent_id, agent_key).
async fn setup_org_with_user_and_agent()
-> (String, sqlx::PgPool, String, Uuid, String, Uuid, String) {
    let pool = common::test_pool().await;
    let (addr, client) = common::start_api(pool.clone()).await;
    let base = format!("http://{addr}");

    // bootstrap_org_identity creates the org, an admin user, a "test-user", and
    // a "test-agent" under that user. We grab everything we need from there.
    let (org_id, agent_id, agent_key, admin_key) =
        common::bootstrap_org_identity(&base, &client).await;

    // Find the test-user (parent of the agent). We need its identity_id +
    // a user-bound API key for the cap/disable/delete/restore tests.
    let identities: Vec<Value> = client
        .get(format!("{base}/v1/identities"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let user_id: Uuid = identities
        .iter()
        .find(|i| i["kind"] == "user" && i["name"] == "test-user")
        .expect("test-user not found")["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    // Mint a user-bound key (for owner-managing-Myself flows).
    let user_key_resp: Value = client
        .post(format!("{base}/v1/api-keys"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({"org_id": org_id, "identity_id": user_id, "name": "user-key"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let user_key = user_key_resp["key"].as_str().unwrap().to_string();

    (
        base, pool, admin_key, user_id, user_key, agent_id, agent_key,
    )
}

/// Register a minimal HTTP template (org-tier, requires admin) and then
/// create a user-level instance owned by the user-bound key. The template
/// name doubles as the service name. Returns the service instance id.
async fn create_user_service(base: &str, admin_key: &str, user_key: &str, name: &str) -> Uuid {
    let client = reqwest::Client::new();
    client
        .post(format!("{base}/v1/templates"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({
            "openapi": common::minimal_openapi(name),
            "user_level": false,
        }))
        .send()
        .await
        .unwrap();

    let resp = client
        .post(format!("{base}/v1/services"))
        .header("Authorization", format!("Bearer {user_key}"))
        .json(&json!({
            "template_key": name,
            "name": name,
            "user_level": true,
            "status": "active",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        200,
        "create user service failed: {:?}",
        resp.text().await
    );
    let svc: Value = resp.json().await.unwrap();
    svc["id"].as_str().unwrap().parse().unwrap()
}

/// Find the Myself group for the given user via `?include_self=true`.
async fn find_self_group(base: &str, key: &str, owner: Uuid) -> Value {
    let client = reqwest::Client::new();
    let groups: Vec<Value> = client
        .get(format!("{base}/v1/groups?include_self=true"))
        .header("Authorization", format!("Bearer {key}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    groups
        .into_iter()
        .find(|g| {
            g["system_kind"].as_str() == Some("self")
                && g["owner_identity_id"].as_str() == Some(&owner.to_string())
        })
        .expect("Myself group not found for user")
}

async fn list_self_grants(base: &str, key: &str, group_id: &str) -> Vec<Value> {
    let client = reqwest::Client::new();
    client
        .get(format!("{base}/v1/groups/{group_id}/grants"))
        .header("Authorization", format!("Bearer {key}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

#[tokio::test]
async fn list_groups_default_includes_callers_own_self_only() {
    // Default `GET /v1/groups` must surface the caller's own Myself row so a
    // regular user can manage their own grants from /org/groups, while still
    // hiding *other* users' Myself rows so an admin's group list isn't flooded.
    // `?include_self=true` is the admin opt-in for cross-user audit.
    let (base, _pool, admin_key, user_id, user_key, _agent_id, _agent_key) =
        setup_org_with_user_and_agent().await;
    let client = reqwest::Client::new();

    // Resolve admin id via whoami so we can assert the admin sees their own
    // Myself but not the user's.
    let admin_who: Value = client
        .get(format!("{base}/v1/whoami"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_id = admin_who["identity_id"].as_str().unwrap().to_string();

    // Admin's default listing: includes admin's own Myself, excludes user's.
    let admin_default: Vec<Value> = client
        .get(format!("{base}/v1/groups"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_self_rows: Vec<&Value> = admin_default
        .iter()
        .filter(|g| g["system_kind"].as_str() == Some("self"))
        .collect();
    assert_eq!(
        admin_self_rows.len(),
        1,
        "admin default listing must contain exactly one self row (admin's own)"
    );
    assert_eq!(admin_self_rows[0]["owner_identity_id"], admin_id);

    // User's default listing: includes user's own Myself, excludes admin's.
    let user_default: Vec<Value> = client
        .get(format!("{base}/v1/groups"))
        .header("Authorization", format!("Bearer {user_key}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let user_self_rows: Vec<&Value> = user_default
        .iter()
        .filter(|g| g["system_kind"].as_str() == Some("self"))
        .collect();
    assert_eq!(
        user_self_rows.len(),
        1,
        "user default listing must contain exactly one self row (user's own)"
    );
    assert_eq!(user_self_rows[0]["owner_identity_id"], user_id.to_string());

    // Admin opt-in listing exposes both Myself rows for audit.
    let admin_with_self: Vec<Value> = client
        .get(format!("{base}/v1/groups?include_self=true"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let owners: Vec<&str> = admin_with_self
        .iter()
        .filter(|g| g["system_kind"].as_str() == Some("self"))
        .filter_map(|g| g["owner_identity_id"].as_str())
        .collect();
    assert!(
        owners.contains(&admin_id.as_str()),
        "admin's own Myself must appear with include_self=true"
    );
    assert!(
        owners.contains(&user_id.to_string().as_str()),
        "user's Myself must appear in admin's include_self=true listing"
    );
}

#[tokio::test]
async fn create_user_service_auto_grants_admin_to_self_group() {
    let (base, _pool, admin_key, user_id, user_key, _agent_id, _agent_key) =
        setup_org_with_user_and_agent().await;

    let svc_id = create_user_service(&base, &admin_key, &user_key, "alpha").await;

    let myself = find_self_group(&base, &user_key, user_id).await;
    let self_id = myself["id"].as_str().unwrap();
    let grants = list_self_grants(&base, &user_key, self_id).await;
    let grant = grants
        .iter()
        .find(|g| g["service_instance_id"].as_str() == Some(&svc_id.to_string()))
        .expect("grant on alpha must exist");
    assert_eq!(grant["access_level"], "admin");
    // The auto-grant's auto-approval sits at `read` on purpose. Raising it to
    // match the admin ceiling would hand every agent unattended writes and
    // deletes on everything its owner owns — an opt-in, never a default.
    assert_eq!(grant["auto_approve_level"], "read");
    assert_eq!(grant["auto_approve_reads"], true);
}

/// Owner of a Myself group can PATCH a grant on it without admin auth —
/// same authority gate the add/remove paths use, so changing
/// `auto_approve_level` from the dashboard works for regular users on their
/// own self-group, not just for org admins.
#[tokio::test]
async fn owner_can_patch_self_grant() {
    let (base, _pool, admin_key, user_id, user_key, _agent_id, _agent_key) =
        setup_org_with_user_and_agent().await;
    let client = reqwest::Client::new();

    let svc_id = create_user_service(&base, &admin_key, &user_key, "patchable").await;
    let myself = find_self_group(&base, &user_key, user_id).await;
    let self_id = myself["id"].as_str().unwrap();

    let grants = list_self_grants(&base, &user_key, self_id).await;
    let grant = grants
        .iter()
        .find(|g| g["service_instance_id"].as_str() == Some(&svc_id.to_string()))
        .expect("auto-grant exists");
    let grant_id = grant["id"].as_str().unwrap().to_string();
    // The auto-grant created by service creation is admin + read-level
    // auto-approval.
    assert_eq!(grant["auto_approve_level"], "read");

    let resp = client
        .patch(format!("{base}/v1/groups/{self_id}/grants/{grant_id}"))
        .header("Authorization", format!("Bearer {user_key}"))
        .json(&json!({"auto_approve_level": "none"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "{:?}", resp.text().await);
    let patched: Value = resp.json().await.unwrap();
    assert_eq!(patched["id"].as_str().unwrap(), grant_id);
    assert_eq!(patched["auto_approve_level"], "none");
    assert_eq!(patched["access_level"], "admin");
}

#[tokio::test]
async fn owner_can_delete_and_re_add_self_grant() {
    let (base, _pool, admin_key, user_id, user_key, _agent_id, _agent_key) =
        setup_org_with_user_and_agent().await;
    let client = reqwest::Client::new();

    let svc_id = create_user_service(&base, &admin_key, &user_key, "beta").await;
    let myself = find_self_group(&base, &user_key, user_id).await;
    let self_id = myself["id"].as_str().unwrap();

    let grants = list_self_grants(&base, &user_key, self_id).await;
    let grant_id = grants
        .iter()
        .find(|g| g["service_instance_id"].as_str() == Some(&svc_id.to_string()))
        .expect("grant exists")["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Owner deletes their own Myself grant — must succeed (no lockout guard).
    let resp = client
        .delete(format!("{base}/v1/groups/{self_id}/grants/{grant_id}"))
        .header("Authorization", format!("Bearer {user_key}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "{:?}", resp.text().await);

    let grants = list_self_grants(&base, &user_key, self_id).await;
    assert!(
        grants
            .iter()
            .all(|g| g["service_instance_id"].as_str() != Some(&svc_id.to_string())),
        "grant should be gone"
    );

    // Owner re-adds via the standard grants endpoint (still allowed because
    // the service's owner_identity_id matches the Myself group owner).
    let resp = client
        .post(format!("{base}/v1/groups/{self_id}/grants"))
        .header("Authorization", format!("Bearer {user_key}"))
        .json(&json!({
            "service_instance_id": svc_id.to_string(),
            "access_level": "admin",
            "auto_approve_reads": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "{:?}", resp.text().await);
}

#[tokio::test]
async fn admin_can_share_owner_service_with_other_group() {
    let (base, _pool, admin_key, _user_id, user_key, _agent_id, _agent_key) =
        setup_org_with_user_and_agent().await;
    let client = reqwest::Client::new();

    // The user (test-user) creates a private service.
    let svc_id = create_user_service(&base, &admin_key, &user_key, "shared-thing").await;

    // Admin creates an Engineering group and grants the user-owned service.
    let group: Value = client
        .post(format!("{base}/v1/groups"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({"name": "Engineering"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let eng_id = group["id"].as_str().unwrap();

    let resp = client
        .post(format!("{base}/v1/groups/{eng_id}/grants"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({
            "service_instance_id": svc_id.to_string(),
            "access_level": "read",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        200,
        "admin must be able to grant a user-owned service to a regular group: {:?}",
        resp.text().await
    );
}

#[tokio::test]
async fn admin_cannot_grant_alices_service_to_bobs_self_group() {
    let (base, _pool, admin_key, alice_id, alice_key, _agent_id, _agent_key) =
        setup_org_with_user_and_agent().await;
    let client = reqwest::Client::new();

    let svc_id = create_user_service(&base, &admin_key, &alice_key, "alice-private").await;

    // Mint a second user (bob) under the admin so we have a separate Myself.
    let bob: Value = client
        .post(format!("{base}/v1/identities"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({"name": "bob", "kind": "user"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bob_id: Uuid = bob["id"].as_str().unwrap().parse().unwrap();
    assert_ne!(bob_id, alice_id);

    let bob_self = find_self_group(&base, &admin_key, bob_id).await;
    let bob_self_id = bob_self["id"].as_str().unwrap();

    // Even an org admin must not be able to point bob's Myself at alice's service.
    let resp = client
        .post(format!("{base}/v1/groups/{bob_self_id}/grants"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({
            "service_instance_id": svc_id.to_string(),
            "access_level": "admin",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400, "{:?}", resp.text().await);
    let body: Value = resp.json().await.unwrap();
    assert!(
        body["error"].as_str().unwrap_or("").contains("Myself"),
        "expected Myself-guard error, got {body}"
    );
}

#[tokio::test]
async fn admin_cannot_add_other_user_to_alices_self_group() {
    // The cross-owner Myself guard added in `add_grant` is mirrored on the
    // membership endpoint: an admin must not be able to add bob to alice's
    // Myself group, because `get_ceiling_for_user` unions grants across all
    // groups bob belongs to and bob would silently inherit alice's Myself
    // grants (admin + auto_approve_reads on every service alice owns).
    let (base, _pool, admin_key, alice_id, _alice_key, _agent_id, _agent_key) =
        setup_org_with_user_and_agent().await;
    let client = reqwest::Client::new();

    let bob: Value = client
        .post(format!("{base}/v1/identities"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({"name": "bob-membership", "kind": "user"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bob_id: Uuid = bob["id"].as_str().unwrap().parse().unwrap();

    let alice_self = find_self_group(&base, &admin_key, alice_id).await;
    let alice_self_id = alice_self["id"].as_str().unwrap();

    let resp = client
        .post(format!("{base}/v1/groups/{alice_self_id}/members"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({"identity_id": bob_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400, "{:?}", resp.text().await);
    let body: Value = resp.json().await.unwrap();
    assert!(
        body["error"].as_str().unwrap_or("").contains("Myself"),
        "expected Myself-guard error, got {body}"
    );
}

#[tokio::test]
async fn admin_cannot_remove_owner_from_self_group() {
    // The owner is the only member of their Myself group by construction;
    // removing them would silently sever access to every service they own.
    // Confirms the `unassign_identity` Myself-owner guard.
    let (base, _pool, admin_key, alice_id, _alice_key, _agent_id, _agent_key) =
        setup_org_with_user_and_agent().await;
    let client = reqwest::Client::new();

    let alice_self = find_self_group(&base, &admin_key, alice_id).await;
    let alice_self_id = alice_self["id"].as_str().unwrap();

    let resp = client
        .delete(format!(
            "{base}/v1/groups/{alice_self_id}/members/{alice_id}"
        ))
        .header("Authorization", format!("Bearer {admin_key}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400, "{:?}", resp.text().await);
    let body: Value = resp.json().await.unwrap();
    assert!(
        body["error"].as_str().unwrap_or("").contains("Myself"),
        "expected Myself-owner guard error, got {body}"
    );
}

#[tokio::test]
async fn agent_read_on_owners_service_skips_layer_2() {
    let (base, pool, admin_key, _user_id, user_key, agent_id, agent_key) =
        setup_org_with_user_and_agent().await;
    let client = reqwest::Client::new();

    // Owner creates a personal service. Default Myself grant: admin + auto-approve-reads.
    create_user_service(&base, &admin_key, &user_key, "owners-svc").await;

    // Agent calls a read on that service. Read-bypass should skip Layer 2:
    // no permission rule written, no approval filed, the action runs.
    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header("Authorization", format!("Bearer {agent_key}"))
        .json(&json!({
            "service": "owners-svc",
            "action": "list_items",
            "params": {}
        }))
        .send()
        .await
        .unwrap();
    // Mock target may 404 the upstream call, but the gating decision is what
    // we care about here — anything other than 200 (called) or 502 (upstream
    // error after passing the gate) means the gate denied/queued.
    let status = resp.status();
    let body: Value = resp.json().await.unwrap();
    assert_ne!(
        body["status"].as_str(),
        Some("pending_approval"),
        "read on owner's service must NOT trigger approval (status={status}, body={body})"
    );

    // Verify no permission rule was created for the agent (the win this
    // refactor delivers: read-bypass leaves the agent's rule list clean).
    // Scoped to this service: a first-level agent is seeded with the four
    // `overslash:*_own` self-setup rules when it is created, so a bare count
    // on the identity no longer isolates what this call did.
    let count: i64 = sqlx::query(
        "SELECT COUNT(*) AS c FROM permission_rules
          WHERE identity_id = $1 AND action_pattern LIKE 'owners-svc:%'",
    )
    .bind(agent_id)
    .fetch_one(&pool)
    .await
    .unwrap()
    .get("c");
    assert_eq!(
        count, 0,
        "no permission_rules row should be created by a read-bypass call"
    );
}

/// Register a template with both a read and a write action, then create a
/// user-level instance from it. `minimal_openapi` only carries a read op, and
/// the auto-approve ladder is only interesting above that rung.
///
/// The instance binds a real vault secret. That is scaffolding, not the
/// subject: an instance whose required slot is unbound is now refused at
/// resolution with `needs_authentication` (D60) before the permission gate
/// runs, so leaving it unbound would make these tests assert on the credential
/// gate rather than on the auto-approve ladder they exist for.
async fn create_user_service_with_write(
    base: &str,
    admin_key: &str,
    user_key: &str,
    name: &str,
) -> Uuid {
    create_user_service_with_paths(base, admin_key, user_key, name, "").await
}

/// [`create_user_service_with_write`] plus `extra_paths`: further `paths:`
/// entries, already indented to sit under `paths:`.
async fn create_user_service_with_paths(
    base: &str,
    admin_key: &str,
    user_key: &str,
    name: &str,
    extra_paths: &str,
) -> Uuid {
    let client = reqwest::Client::new();
    // The auth scheme is load-bearing: `needs_gate` is estimated from
    // "does this call inject a credential", so a template with no auth and no
    // secrets never reaches Layer 2 at all and the ladder would be untestable.
    let openapi = format!(
        r#"openapi: 3.1.0
info:
  title: {name}
  key: {name}
servers:
  - url: https://{name}.example.com
components:
  securitySchemes:
    token:
      type: apiKey
      in: header
      name: Authorization
      x-overslash-template:
        lang: jq
        expr: '"Bearer " + .token'
      default_secret_name: svc_token
paths:
  /items:
    get:
      operationId: list_items
      summary: List items
      risk: read
    post:
      operationId: create_item
      summary: Create item
      risk: write
{extra_paths}"#
    );
    let resp = client
        .post(format!("{base}/v1/templates"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({"openapi": openapi, "user_level": false}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        200,
        "template register failed: {:?}",
        resp.text().await
    );

    // Seed the secret the scheme names, so the only way this instance can fail
    // is the dead upstream host — which is what these tests already tolerate.
    let resp = client
        .put(format!("{base}/v1/secrets/svc_token"))
        .header("Authorization", format!("Bearer {user_key}"))
        .json(&json!({ "value": "svc-token-value" }))
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "seeding svc_token failed: {:?}",
        resp.text().await
    );

    let resp = client
        .post(format!("{base}/v1/services"))
        .header("Authorization", format!("Bearer {user_key}"))
        .json(&json!({
            "template_key": name,
            "name": name,
            "user_level": true,
            "status": "active",
            "secret_name": "svc_token",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        200,
        "create user service failed: {:?}",
        resp.text().await
    );
    let svc: Value = resp.json().await.unwrap();
    svc["id"].as_str().unwrap().parse().unwrap()
}

/// The auto-approve ladder gates which risks skip Layer 2.
///
/// The Myself grant's default (`admin` access, `read` auto-approval) leaves a
/// write in the approval queue — that's the pre-existing behaviour, and the
/// reason raising the level had to be opt-in. Moving auto-approval up to
/// `write` frees the same call with no approval and no permission rule.
#[tokio::test]
async fn auto_approve_level_gates_the_write_bypass() {
    let (base, pool, admin_key, user_id, user_key, agent_id, agent_key) =
        setup_org_with_user_and_agent().await;
    let client = reqwest::Client::new();

    let svc_id = create_user_service_with_write(&base, &admin_key, &user_key, "laddered").await;
    let myself = find_self_group(&base, &user_key, user_id).await;
    let self_id = myself["id"].as_str().unwrap();
    let grants = list_self_grants(&base, &user_key, self_id).await;
    let grant = grants
        .iter()
        .find(|g| g["service_instance_id"].as_str() == Some(&svc_id.to_string()))
        .expect("auto-grant exists");
    assert_eq!(grant["access_level"], "admin");
    assert_eq!(grant["auto_approve_level"], "read");
    let grant_id = grant["id"].as_str().unwrap().to_string();

    let call_write = || {
        client
            .post(format!("{base}/v1/actions/call"))
            .header("Authorization", format!("Bearer {agent_key}"))
            .json(&json!({
                "service": "laddered",
                "action": "create_item",
                "params": {}
            }))
            .send()
    };

    // Read-level auto-approval: the write still needs a human.
    let body: Value = call_write().await.unwrap().json().await.unwrap();
    assert_eq!(
        body["status"].as_str(),
        Some("pending_approval"),
        "a write under read-level auto-approval must file an approval (body={body})"
    );

    // Raise auto-approval to `write` — still under the admin ceiling.
    let resp = client
        .patch(format!("{base}/v1/groups/{self_id}/grants/{grant_id}"))
        .header("Authorization", format!("Bearer {user_key}"))
        .json(&json!({"auto_approve_level": "write"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "{:?}", resp.text().await);

    // Same call now bypasses Layer 2. The upstream is a dead host, so the
    // request may fail at execution — the gating decision is what matters.
    let resp = call_write().await.unwrap();
    let status = resp.status();
    let body: Value = resp.json().await.unwrap();
    assert_ne!(
        body["status"].as_str(),
        Some("pending_approval"),
        "write-level auto-approval must skip the approval queue (status={status}, body={body})"
    );

    // And the bypass leaves the agent's rule list clean, same as reads.
    // Scoped for the same reason as the read case above.
    let count: i64 = sqlx::query(
        "SELECT COUNT(*) AS c FROM permission_rules
          WHERE identity_id = $1 AND action_pattern LIKE 'laddered:%'",
    )
    .bind(agent_id)
    .fetch_one(&pool)
    .await
    .unwrap()
    .get("c");
    assert_eq!(
        count, 0,
        "an auto-approved call should never write a permission_rules row"
    );
}

/// A deny rule still wins over a write-level auto-approval. D42 documented
/// "a deny overrides every allow mechanism" while relying on writes never
/// taking the bypass at all; now that they can, the deny sweep is the only
/// thing holding that contract up.
#[tokio::test]
async fn deny_rule_beats_write_level_auto_approve() {
    let (base, _pool, admin_key, user_id, user_key, agent_id, agent_key) =
        setup_org_with_user_and_agent().await;
    let client = reqwest::Client::new();

    let svc_id = create_user_service_with_write(&base, &admin_key, &user_key, "denied-svc").await;
    let myself = find_self_group(&base, &user_key, user_id).await;
    let self_id = myself["id"].as_str().unwrap();
    let grants = list_self_grants(&base, &user_key, self_id).await;
    let grant_id = grants
        .iter()
        .find(|g| g["service_instance_id"].as_str() == Some(&svc_id.to_string()))
        .expect("auto-grant exists")["id"]
        .as_str()
        .unwrap()
        .to_string();

    client
        .patch(format!("{base}/v1/groups/{self_id}/grants/{grant_id}"))
        .header("Authorization", format!("Bearer {user_key}"))
        .json(&json!({"auto_approve_level": "write"}))
        .send()
        .await
        .unwrap();

    // Deny the write on the agent itself.
    let resp = client
        .post(format!("{base}/v1/permissions"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({
            "identity_id": agent_id,
            "action_pattern": "denied-svc:create_item:*",
            "effect": "deny",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        200,
        "creating the deny rule failed: {:?}",
        resp.text().await
    );

    let resp = client
        .post(format!("{base}/v1/actions/call"))
        .header("Authorization", format!("Bearer {agent_key}"))
        .json(&json!({
            "service": "denied-svc",
            "action": "create_item",
            "params": {}
        }))
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let body = resp.text().await.unwrap();
    assert_eq!(
        status, 403,
        "a deny rule must override the auto-approve bypass (body={body})"
    );
}

// ── Sensitive actions ────────────────────────────────────────────────

/// `GET /messages/{id}`, marked `x-overslash-sensitive` (via its alias).
const SENSITIVE_PATHS: &str = "  /messages/{id}:
    get:
      operationId: get_message
      summary: Read a message
      risk: read
      sensitive: true
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
";

async fn call_as(base: &str, key: &str, service: &str, action: &str, params: Value) -> Value {
    reqwest::Client::new()
        .post(format!("{base}/v1/actions/call"))
        .header("Authorization", format!("Bearer {key}"))
        .json(&json!({ "service": service, "action": action, "params": params }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

/// A sensitive read is not freed by read-level auto-approval — the Myself
/// default — while a plain read on the same service still is. The pending
/// envelope, the dry-run and the approval's tags all say why.
#[tokio::test]
async fn sensitive_read_needs_a_human_under_read_level_auto_approve() {
    let (base, _pool, admin_key, _user_id, user_key, _agent_id, agent_key) =
        setup_org_with_user_and_agent().await;
    let client = reqwest::Client::new();
    create_user_service_with_paths(&base, &admin_key, &user_key, "inbox", SENSITIVE_PATHS).await;

    // The plain read still takes the bypass.
    let body = call_as(&base, &agent_key, "inbox", "list_items", json!({})).await;
    assert_ne!(
        body["status"].as_str(),
        Some("pending_approval"),
        "a non-sensitive read keeps the bypass (body={body})"
    );

    // The dry-run names the reason before anything is filed.
    let validated: Value = client
        .post(format!("{base}/v1/actions/validate"))
        .header("Authorization", format!("Bearer {agent_key}"))
        .json(&json!({"service": "inbox", "action": "get_message", "params": {"id": "m1"}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        validated["permission"]["status"], "would_require_approval",
        "{validated}"
    );
    assert_eq!(
        validated["permission"]["reason"], "sensitive",
        "{validated}"
    );

    let body = call_as(
        &base,
        &agent_key,
        "inbox",
        "get_message",
        json!({"id": "m1"}),
    )
    .await;
    assert_eq!(
        body["status"].as_str(),
        Some("pending_approval"),
        "a sensitive read under read-level auto-approval must file an approval (body={body})"
    );
    assert_eq!(body["reason"], "sensitive", "{body}");

    let approval: Value = client
        .get(format!(
            "{base}/v1/approvals/{}",
            body["approval_id"].as_str().unwrap()
        ))
        .header("Authorization", format!("Bearer {user_key}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tags: Vec<&str> = approval["tags"]
        .as_array()
        .expect("approval carries tags")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(tags.contains(&"sensitive:true"), "tags={tags:?}");

    // A write is gated for the ordinary reason, so no `reason` is claimed.
    let body = call_as(&base, &agent_key, "inbox", "create_item", json!({})).await;
    assert_eq!(body["status"].as_str(), Some("pending_approval"), "{body}");
    assert!(body.get("reason").is_none(), "{body}");
}

/// The verb shape names no action, so it is mapped back onto the template's
/// actions: a raw `GET` on a sensitive action's path is held exactly like the
/// named action, however it is spelled, and other paths keep the bypass.
#[tokio::test]
async fn a_verb_on_a_sensitive_actions_path_is_held_like_the_action() {
    let (base, _pool, admin_key, _user_id, user_key, _agent_id, agent_key) =
        setup_org_with_user_and_agent().await;
    let client = reqwest::Client::new();
    create_user_service_with_paths(&base, &admin_key, &user_key, "mailbox", SENSITIVE_PATHS).await;

    let validate = |path: &'static str| {
        client
            .post(format!("{base}/v1/actions/validate"))
            .header("Authorization", format!("Bearer {agent_key}"))
            .json(&json!({"service": "mailbox", "method": "GET", "path": path}))
            .send()
    };
    for path in [
        "/messages/m1",
        "//Messages/m1/?format=full",
        "/%6Dessages/m1",
    ] {
        let body: Value = validate(path).await.unwrap().json().await.unwrap();
        assert_eq!(
            body["permission"]["status"], "would_require_approval",
            "{path}: {body}"
        );
        assert_eq!(body["permission"]["reason"], "sensitive", "{path}: {body}");
    }
    let body: Value = validate("/items").await.unwrap().json().await.unwrap();
    assert_ne!(
        body["permission"]["status"], "would_require_approval",
        "a non-sensitive path keeps the bypass: {body}"
    );
}

/// `auto_approve_sensitive` frees sensitive calls within the level, needs a
/// level to mean anything, and is switched off with the level.
#[tokio::test]
async fn auto_approve_sensitive_frees_sensitive_reads_and_follows_the_level() {
    let (base, _pool, admin_key, user_id, user_key, _agent_id, agent_key) =
        setup_org_with_user_and_agent().await;
    let client = reqwest::Client::new();
    let svc_id =
        create_user_service_with_paths(&base, &admin_key, &user_key, "chats", SENSITIVE_PATHS)
            .await;
    let myself = find_self_group(&base, &user_key, user_id).await;
    let self_id = myself["id"].as_str().unwrap();
    let grant = list_self_grants(&base, &user_key, self_id)
        .await
        .into_iter()
        .find(|g| g["service_instance_id"].as_str() == Some(&svc_id.to_string()))
        .expect("auto-grant exists");
    assert_eq!(grant["auto_approve_sensitive"], false, "off by default");
    let grant_url = format!(
        "{base}/v1/groups/{self_id}/grants/{}",
        grant["id"].as_str().unwrap()
    );
    let patch = |body: Value| {
        client
            .patch(&grant_url)
            .header("Authorization", format!("Bearer {user_key}"))
            .json(&body)
            .send()
    };

    let resp = patch(json!({"auto_approve_sensitive": true}))
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let patched: Value = resp.json().await.unwrap();
    assert_eq!(patched["auto_approve_sensitive"], true);
    assert_eq!(patched["auto_approve_level"], "read", "level untouched");

    let body = call_as(
        &base,
        &agent_key,
        "chats",
        "get_message",
        json!({"id": "m1"}),
    )
    .await;
    assert_ne!(
        body["status"].as_str(),
        Some("pending_approval"),
        "an opted-in grant frees the sensitive read (body={body})"
    );

    // Asking for sensitive auto-approval with none at all is incoherent.
    let resp = patch(json!({"auto_approve_level": "none", "auto_approve_sensitive": true}))
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    // Switching auto-approval off switches its sensitive half off with it.
    let resp = patch(json!({"auto_approve_level": "none"})).await.unwrap();
    assert_eq!(resp.status(), 200);
    let patched: Value = resp.json().await.unwrap();
    assert_eq!(patched["auto_approve_level"], "none");
    assert_eq!(patched["auto_approve_sensitive"], false);
}
