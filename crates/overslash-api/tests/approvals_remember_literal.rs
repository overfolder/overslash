//! "Allow & Remember" over a value the agent chose: a glob character in it is
//! remembered as that character, never as a wildcard.
//!
//! A recipient of `*` mints `mailer:send:recipient=*`. Stored verbatim, that
//! key is a rule allowing every recipient — the approver saw one odd value and
//! granted them all. The core property tests pin the escaping; this proves the
//! whole path: the suggested tier, `/resolve`'s fallback and raw-key arms, the
//! rule `/call` writes, and the gate reading it on the next call.

use crate::common::{self, bootstrap_org_identity, start_api_with_registry_customized, start_mock};
use serde_json::{Value, json};

const TEMPLATE_YAML_FMT: &str = r#"openapi: "3.1.0"
info:
  title: "Remember Literal Fixture"
  key: "mailer"
servers:
  - url: "http://HOST_PLACEHOLDER"
components:
  securitySchemes:
    token:
      type: apiKey
      in: header
      name: X-Token
      default_secret_name: mailer_token
security:
  - token: []
paths:
  /echo:
    post:
      operationId: send
      summary: "Send"
      risk: write
      scope_param:
        - "to:recipient"
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                to: {type: string}
"#;

struct Fx {
    base: String,
    client: reqwest::Client,
    agent_id: uuid::Uuid,
    agent_key: String,
    admin_key: String,
}

async fn setup() -> Fx {
    common::allow_loopback_ssrf();
    let pool = common::test_pool().await;
    let mock_addr = start_mock().await;
    let override_base = format!("http://{mock_addr}");
    let (base, client) = start_api_with_registry_customized(pool.clone(), None, move |cfg| {
        cfg.service_base_overrides
            .insert("127.0.0.1".to_string(), override_base);
    })
    .await;
    let (org_id, agent_id, agent_key, admin_key) = bootstrap_org_identity(&base, &client).await;

    // Rules are written when the replay succeeds; defer execution so the
    // explicit `/call` below owns it instead of racing an auto-call.
    let r = client
        .patch(format!("{base}/v1/orgs/{org_id}/execution-settings"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({"default_deferred_execution": true}))
        .send()
        .await
        .unwrap();
    assert!(
        r.status().is_success(),
        "execution-settings: {}",
        r.status()
    );

    let yaml = TEMPLATE_YAML_FMT.replace("HOST_PLACEHOLDER", &mock_addr.to_string());
    let create: Value = client
        .post(format!("{base}/v1/templates"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({"openapi": yaml, "user_level": false}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(create["key"].as_str(), Some("mailer"), "{create:?}");

    let stored = client
        .put(format!("{base}/v1/secrets/mailer_token"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({ "value": "t0ken" }))
        .send()
        .await
        .unwrap();
    assert!(stored.status().is_success(), "secret store failed");

    let everyone_id = common::everyone_group_id(&base, &client, &admin_key).await;
    let svc: Value = client
        .post(format!("{base}/v1/services"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .json(&json!({
            "template_key": "mailer",
            "name": "mailer",
            "user_level": false,
            "credentials": { "token": "mailer_token" },
            "groups": [{ "group_id": everyone_id.to_string(), "access_level": "write" }],
            "status": "active",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        svc["id"].as_str().is_some(),
        "service create failed: {svc:?}"
    );

    Fx {
        base,
        client,
        agent_id,
        agent_key,
        admin_key,
    }
}

impl Fx {
    async fn send_to(&self, to: &str) -> Value {
        self.client
            .post(format!("{}/v1/actions/call", self.base))
            .header("Authorization", format!("Bearer {}", self.agent_key))
            .json(&json!({ "service": "mailer", "action": "send", "params": { "to": to } }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    async fn approval(&self, id: &str) -> Value {
        self.client
            .get(format!("{}/v1/approvals/{id}", self.base))
            .header("Authorization", format!("Bearer {}", self.admin_key))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    /// Resolve "Allow & Remember" with `remember_keys` (omitted when `None`),
    /// then replay so the rules are written.
    async fn remember(&self, id: &str, keys: Option<Value>) {
        let mut body = json!({ "resolution": "allow_remember", "ttl": "forever" });
        if let Some(keys) = keys {
            body["remember_keys"] = keys;
        }
        let r = self
            .client
            .post(format!("{}/v1/approvals/{id}/resolve", self.base))
            .header("Authorization", format!("Bearer {}", self.admin_key))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
        let r = self
            .client
            .post(format!("{}/v1/approvals/{id}/call", self.base))
            .header("Authorization", format!("Bearer {}", self.agent_key))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    }

    /// The `mailer:` rules written, with their descriptions.
    async fn rules(&self) -> Vec<(String, String)> {
        let rows: Value = self
            .client
            .get(format!(
                "{}/v1/permissions?identity_id={}",
                self.base, self.agent_id
            ))
            .header("Authorization", format!("Bearer {}", self.admin_key))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        rows.as_array()
            .or_else(|| rows["rules"].as_array())
            .unwrap()
            .iter()
            .filter(|r| r["action_pattern"].as_str().unwrap().starts_with("mailer:"))
            .map(|r| {
                (
                    r["action_pattern"].as_str().unwrap().to_string(),
                    r["description"].as_str().unwrap_or_default().to_string(),
                )
            })
            .collect()
    }
}

/// A gated call parks; return its approval id.
fn pending(body: &Value) -> String {
    assert_eq!(
        body["status"].as_str(),
        Some("pending_approval"),
        "{body:?}"
    );
    body["approval_id"].as_str().unwrap().to_string()
}

/// The narrowest suggested tier is what the dashboard's default pick and the
/// row's one-click "Allow & Remember" send.
#[tokio::test]
async fn remembering_the_narrowest_tier_for_a_star_allows_only_a_star() {
    let fx = setup().await;
    let id = pending(&fx.send_to("*").await);

    let approval = fx.approval(&id).await;
    assert_eq!(
        approval["permission_keys"],
        json!(["mailer:send:recipient=*"])
    );
    let narrowest = approval["suggested_tiers"][0].clone();
    assert_eq!(narrowest["keys"], json!([r"mailer:send:recipient=\*"]));
    assert_eq!(narrowest["description"], "Send on recipient *");

    fx.remember(&id, Some(narrowest["keys"].clone())).await;
    assert_eq!(
        fx.rules().await,
        vec![(
            r"mailer:send:recipient=\*".to_string(),
            "Send on recipient *".to_string()
        )]
    );

    // Another recipient is not covered: it gates again.
    pending(&fx.send_to("jane@example.com").await);
    // The remembered one is: it goes straight through.
    let again = fx.send_to("*").await;
    assert_ne!(
        again["status"].as_str(),
        Some("pending_approval"),
        "{again:?}"
    );
}

/// No `remember_keys` remembers the approval's own keys — escaped the same way.
#[tokio::test]
async fn the_fallback_remembers_a_star_as_a_star() {
    let fx = setup().await;
    let id = pending(&fx.send_to("*").await);
    fx.remember(&id, None).await;
    assert_eq!(fx.rules().await[0].0, r"mailer:send:recipient=\*");
    pending(&fx.send_to("jane@example.com").await);
}

/// An older client sending the raw requested key back gets the same literal
/// rule, not a wildcard.
#[tokio::test]
async fn a_raw_requested_key_is_remembered_literally() {
    let fx = setup().await;
    let id = pending(&fx.send_to("*").await);
    fx.remember(&id, Some(json!(["mailer:send:recipient=*"])))
        .await;
    assert_eq!(fx.rules().await[0].0, r"mailer:send:recipient=\*");
    pending(&fx.send_to("jane@example.com").await);
}

/// A `[` used to store a pattern that matched nothing — not even the call it
/// was remembered from — so it asked again every time.
#[tokio::test]
async fn a_remembered_bracket_covers_its_own_call() {
    let fx = setup().await;
    let id = pending(&fx.send_to("[").await);
    fx.remember(&id, None).await;
    let again = fx.send_to("[").await;
    assert_ne!(
        again["status"].as_str(),
        Some("pending_approval"),
        "{again:?}"
    );
}

/// A glob an approver types by hand keeps meaning a glob.
#[tokio::test]
async fn a_hand_typed_glob_is_stored_as_typed() {
    let fx = setup().await;
    let id = pending(&fx.send_to("a@acme.com").await);
    fx.remember(&id, Some(json!(["mailer:send:recipient=*@acme.com"])))
        .await;
    assert_eq!(fx.rules().await[0].0, "mailer:send:recipient=*@acme.com");
    let other = fx.send_to("b@acme.com").await;
    assert_ne!(
        other["status"].as_str(),
        Some("pending_approval"),
        "{other:?}"
    );
}
