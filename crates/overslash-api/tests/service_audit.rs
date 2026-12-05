//! Audit coverage for the service-instance lifecycle: create, update and
//! delete each leave one `service_instance` row in the org audit log,
//! whichever surface drove them.

use crate::common;

use reqwest::Client;
use serde_json::{Value, json};

async fn audit_rows(base: &str, client: &Client, admin_key: &str, action: &str) -> Vec<Value> {
    let resp = client
        .get(format!("{base}/v1/audit?action={action}"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "audit query for {action}");
    resp.json().await.unwrap()
}

fn row_for<'a>(rows: &'a [Value], service_id: &str) -> &'a Value {
    let matching: Vec<&Value> = rows
        .iter()
        .filter(|r| r["resource_id"].as_str() == Some(service_id))
        .collect();
    assert_eq!(
        matching.len(),
        1,
        "expected exactly one row for service {service_id}, got {rows:?}"
    );
    matching[0]
}

async fn seed_template(base: &str, client: &Client, admin_key: &str, key: &str) {
    let resp = client
        .post(format!("{base}/v1/templates"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({
            "openapi": common::minimal_openapi(key),
            "user_level": false,
        }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "template create failed");
}

async fn test_user_id(base: &str, client: &Client, admin_key: &str) -> String {
    let identities: Vec<Value> = client
        .get(format!("{base}/v1/identities"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    identities
        .iter()
        .find(|i| i["kind"] == "user" && i["name"] == "test-user")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn service_create_update_delete_are_audited() {
    let pool = common::test_pool().await;
    let (addr, client) = common::start_api(pool).await;
    let base = format!("http://{addr}");
    let (_org_id, agent_id, agent_key, admin_key) =
        common::bootstrap_org_identity(&base, &client).await;
    seed_template(&base, &client, &admin_key, "audited-svc").await;
    let user_id = test_user_id(&base, &client, &admin_key).await;

    // Create — as the agent, the way an embedding platform does.
    let created: Value = client
        .post(format!("{base}/v1/services"))
        .header("Authorization", format!("Bearer {agent_key}"))
        .json(&json!({ "template_key": "audited-svc", "status": "draft" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let svc_id = created["id"].as_str().expect("service id").to_string();

    let rows = audit_rows(&base, &client, &admin_key, "service.created").await;
    let row = row_for(&rows, &svc_id);
    assert_eq!(row["resource_type"], "service_instance");
    assert_eq!(
        row["identity_id"],
        agent_id.to_string(),
        "actor is the caller"
    );
    assert_eq!(row["detail"]["name"], "audited-svc");
    assert_eq!(row["detail"]["template_key"], "audited-svc");
    assert_eq!(row["detail"]["status"], "draft");
    // Agents create at owner-user level, so the owner is the agent's user.
    assert_eq!(row["detail"]["owner_identity_id"], user_id);

    // Update and delete as the owning user: an agent may create at its
    // user's level but not manage what its user owns.
    let user_key: Value = client
        .post(format!("{base}/v1/api-keys"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({ "identity_id": user_id, "name": "owner-key" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let user_key = user_key["key"].as_str().expect("user key").to_string();

    // Update — a rename.
    let resp = client
        .put(format!("{base}/v1/services/{svc_id}/manage"))
        .header("Authorization", format!("Bearer {user_key}"))
        .json(&json!({ "name": "audited-svc-renamed" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let rows = audit_rows(&base, &client, &admin_key, "service.updated").await;
    let row = row_for(&rows, &svc_id);
    assert_eq!(row["resource_type"], "service_instance");
    assert_eq!(row["identity_id"], user_id);
    assert_eq!(row["detail"]["name"], "audited-svc-renamed");
    assert_eq!(row["detail"]["previous_name"], "audited-svc");
    assert_eq!(row["detail"]["changed_fields"], json!(["name"]));

    // Delete.
    let resp = client
        .delete(format!("{base}/v1/services/{svc_id}"))
        .header("Authorization", format!("Bearer {user_key}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let rows = audit_rows(&base, &client, &admin_key, "service.deleted").await;
    let row = row_for(&rows, &svc_id);
    assert_eq!(row["resource_type"], "service_instance");
    assert_eq!(row["identity_id"], user_id);
    assert_eq!(row["detail"]["name"], "audited-svc-renamed");
    assert_eq!(row["detail"]["template_key"], "audited-svc");
    assert_eq!(row["detail"]["connection_deleted"], false);
}

/// The detail records which credential slots are bound — never what they
/// are bound to, and never a value.
#[tokio::test]
async fn service_created_audit_carries_no_credential_values() {
    let pool = common::test_pool().await;
    let (addr, client) = common::start_api(pool).await;
    let base = format!("http://{addr}");
    let (_org_id, _agent_id, agent_key, admin_key) =
        common::bootstrap_org_identity(&base, &client).await;
    seed_template(&base, &client, &admin_key, "plain-svc").await;

    let created: Value = client
        .post(format!("{base}/v1/services"))
        .header("Authorization", format!("Bearer {agent_key}"))
        .json(&json!({ "template_key": "plain-svc", "name": "plain-one" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let svc_id = created["id"].as_str().expect("service id").to_string();

    let rows = audit_rows(&base, &client, &admin_key, "service.created").await;
    let detail = &row_for(&rows, &svc_id)["detail"];
    for forbidden in [
        "secret_name",
        "credentials",
        "config",
        "url",
        "secret",
        "value",
    ] {
        assert!(
            detail.get(forbidden).is_none(),
            "service.created detail must not carry `{forbidden}`: {detail}"
        );
    }
    assert!(detail["bound_credential_slots"].is_array());
}

/// A create made under `X-Overslash-As` is attributed to the impersonated
/// identity and records the impersonator, like every route-scoped audit row.
#[tokio::test]
async fn impersonated_service_create_records_the_impersonator() {
    let pool = common::test_pool().await;
    let (addr, client) = common::start_api(pool).await;
    let base = format!("http://{addr}");

    let org: Value = client
        .post(format!("{base}/v1/orgs"))
        .json(
            &json!({"name": "ImpAuditOrg", "slug": format!("imp-audit-{}", uuid::Uuid::new_v4())}),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let org_id = org["id"].as_str().unwrap().to_string();
    let admin_key = org["api_key"].as_str().unwrap().to_string();
    let service_account_id = org["identity_id"].as_str().unwrap().to_string();

    let target: Value = client
        .post(format!("{base}/v1/identities"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({"name": "target-user", "kind": "user"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let target_id = target["id"].as_str().unwrap().to_string();

    let imp_key: Value = client
        .post(format!("{base}/v1/api-keys"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({
            "org_id": org_id,
            "identity_id": service_account_id,
            "name": "imp-key",
            "scopes": ["impersonate"],
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let imp_key = imp_key["key"]
        .as_str()
        .expect("impersonation key")
        .to_string();

    seed_template(&base, &client, &admin_key, "imp-svc").await;
    let resp = client
        .post(format!("{base}/v1/services"))
        .header("Authorization", format!("Bearer {imp_key}"))
        .header("X-Overslash-As", &target_id)
        .json(&json!({ "template_key": "imp-svc" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "impersonated create");
    let created: Value = resp.json().await.unwrap();
    let svc_id = created["id"].as_str().expect("service id").to_string();

    let rows = audit_rows(&base, &client, &admin_key, "service.created").await;
    let row = row_for(&rows, &svc_id);
    assert_eq!(
        row["identity_id"], target_id,
        "actor is the impersonated identity"
    );
    assert_eq!(
        row["impersonated_by_identity_id"], service_account_id,
        "the impersonator is recorded"
    );
}
