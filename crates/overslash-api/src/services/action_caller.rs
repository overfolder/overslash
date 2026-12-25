//! Shared call pipeline used by both direct `POST /v1/actions/call`
//! callers and the approval-replay path at `POST /v1/approvals/{id}/call`.
//!
//! Given a resolved `ActionRequest`, this:
//!   1. Decrypts each referenced secret and injects it.
//!   2. Performs the upstream HTTP call — streaming or buffered.
//!   3. Applies the optional `jq` filter (buffered path only).
//!   4. Writes an `action.executed` / `action.streamed` audit entry.
//!
//! Replay callers pass `AuditSource::Replay { approval_id, execution_id }` and
//! `prefer_stream: false` (replay always buffers — there's no original caller
//! connection to stream to).

use std::collections::{BTreeMap, HashMap};

use axum::response::Response;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use overslash_core::{
    crypto,
    secret_injection::inject_secrets,
    types::{
        ActionRequest, ActionResult, AuthHeader, FilteredBody, McpAuth, ParsedBinding,
        SecretNamespace, SecretPath,
    },
};
use overslash_db::repos::audit::AuditEntry;
use overslash_db::scopes::OrgScope;

use crate::{
    AppState,
    error::AppError,
    services::{
        audit_capture::{self, AuditResponseBodyMode},
        call_timeout::CallTimeout,
        credential_scrub::CredentialScrubber,
        credential_template, http_caller,
        response_filter::{self, ResponseFilter},
    },
};

/// Wrapper written into `approvals.replay_payload` at approval-creation
/// time. Carries the resolved `ActionRequest` plus the two side-channel
/// fields the original `CallRequest` passed in (`filter`, `prefer_stream`)
/// so a replay at `/v1/approvals/{id}/call` faithfully reproduces the shape
/// of the response the agent would have received.
///
/// `action` is credential-free: the live OAuth token never enters
/// `ActionRequest.headers` (see `overslash_core::types::AuthHeader`).
/// When the original call resolved OAuth, `service_key`/`instance_id`
/// record where the credential came from so the replay path can re-resolve
/// a fresh token instead of persisting one — which also keeps replays
/// working after the original token would have expired.
///
/// Reading old rows: `from_stored_detail` falls back to a bare `ActionRequest`
/// value so pre-migration approvals stay replayable (filter=None,
/// prefer_stream=false). Pre-fix rows have no `service_key` and still carry
/// their baked-in header — they replay as-is.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredCallRequest {
    pub action: ActionRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<ResponseFilter>,
    #[serde(default)]
    pub prefer_stream: bool,
    /// Service whose auth must be re-resolved at replay time. `Some` exactly
    /// when the original resolve produced a live OAuth header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_key: Option<String>,
    /// Instance binding the original resolve used, when there was one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<Uuid>,
    /// The timeout resolved when the call was first made, in milliseconds.
    ///
    /// Stored already-resolved because replay cannot re-run the cascade: it
    /// has the request but not the action key the template rungs were read
    /// from. Replay re-applies the *caps* to this number
    /// ([`call_timeout::reclamp_stored`]) so an org that tightened its ceiling
    /// after granting the approval still binds.
    ///
    /// `None` on pre-D56 rows, which replay at the deployment default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// What the action declared about paging, plus the arguments the original
    /// call went out with. Stored for the same reason `timeout_ms` is: replay
    /// has the resolved request but not the action key or the argument map the
    /// marker is computed from. See [`StoredPagination`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pagination: Option<crate::services::pagination::StoredPagination>,
    /// The action's `x-overslash-success` predicate, stored for the reason
    /// `pagination` is: replay has a URL, not an action to look it up on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub success: Option<String>,
    /// The caller asked for `deliver: "url"`. `Some` makes the replay mint a
    /// capability URL for `action` instead of dialling it, exactly as the
    /// inline call would have. See [`StoredHttpDelivery`].
    ///
    /// `None` on rows written before the field existed, which replay buffered
    /// as they always did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deliver: Option<StoredHttpDelivery>,
}

/// `deliver: "url"` kept with a gated HTTP call.
///
/// The URL itself is never stored: it is minted when the call is replayed, so
/// its lifetime starts when a person has said yes rather than when the agent
/// asked. What is stored is what the token row describes the fetch with —
/// fields `StoredCallRequest` only records for OAuth calls, and OAuth calls
/// cannot be delivered by URL at all.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredHttpDelivery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<Uuid>,
}

impl StoredCallRequest {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        action: ActionRequest,
        filter: Option<ResponseFilter>,
        prefer_stream: bool,
        service_key: Option<String>,
        instance_id: Option<Uuid>,
        timeout_ms: Option<u64>,
        pagination: Option<crate::services::pagination::StoredPagination>,
        success: Option<String>,
    ) -> Self {
        Self {
            action,
            filter,
            prefer_stream,
            service_key,
            instance_id,
            timeout_ms,
            pagination,
            success,
            deliver: None,
        }
    }

    /// Parse `approvals.action_detail`. First tries the wrapper shape; if that
    /// fails (pre-migration rows), falls back to a bare `ActionRequest`.
    pub fn from_stored_detail(value: &serde_json::Value) -> Result<Self, serde_json::Error> {
        if let Ok(wrapped) = serde_json::from_value::<StoredCallRequest>(value.clone()) {
            return Ok(wrapped);
        }
        let action: ActionRequest = serde_json::from_value(value.clone())?;
        Ok(Self {
            action,
            filter: None,
            prefer_stream: false,
            service_key: None,
            instance_id: None,
            // Pre-D56 row: no budget was recorded, so replay falls back to the
            // deployment default rather than to "unbounded".
            timeout_ms: None,
            // Likewise: a row from before the declaration existed replays with
            // no `next`, exactly as it did when it was written.
            pagination: None,
            success: None,
            deliver: None,
        })
    }
}

/// Replay payload for an MCP-runtime approval. Stored on
/// `approvals.replay_payload` and read back by the MCP branch of the replay
/// handler at `POST /v1/approvals/{id}/call`. Top-level `tool` key is what
/// distinguishes this shape from `StoredCallRequest` at parse time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredMcpCall {
    pub url: String,
    pub auth: McpAuth,
    pub tool: String,
    pub arguments: serde_json::Value,
    /// As on [`StoredCallRequest`]: an MCP tool may declare pagination too,
    /// and a replayed tool call is as entitled to a `next` as an inline one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pagination: Option<crate::services::pagination::StoredPagination>,
    /// The action's upload declaration, when it has one.
    ///
    /// Carried on the payload for the same reason `pagination` is: replay
    /// resolves nothing. It holds a URL and a tool name, not an action key, so
    /// it cannot look the declaration back up — and an upload action that
    /// arrived here without its spec would be dispatched as a tool call the
    /// upstream has never heard of. A `risk: write` upload reaches this path
    /// *first* for any gated agent, so the omission would not be an edge case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload: Option<overslash_core::types::UploadSpec>,
    /// Which instance stores what an upload pushes. Needed to scope the media
    /// ledger row, which replay cannot otherwise derive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_instance_id: Option<uuid::Uuid>,
    /// Carried for the ledger and audit rows. `serde(default)` throughout so
    /// rows written before these fields existed still parse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_key: Option<String>,
    /// The caller asked for `deliver: "url"`, and this is the action's
    /// `x-overslash-download` block naming the object in the tool's result.
    ///
    /// Carried for the reason `upload` is: replay has a tool name, not an
    /// action to look the declaration back up on. The replay runs the tool,
    /// then mints from its result — at replay time, so the URL's lifetime is
    /// not spent waiting for the approval. `None` on rows written before the
    /// field existed, which replay the raw result as they always did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Boxed only to keep `ReplayPayload`'s variants close in size.
    pub deliver: Option<Box<overslash_core::types::DownloadSpec>>,
}

/// Replay payload for a platform-runtime approval. Stored on
/// `approvals.replay_payload` and read back by the Platform branch of the
/// replay handler at `POST /v1/approvals/{id}/call`. The top-level
/// `"runtime": "platform"` marker is what distinguishes this shape from
/// `StoredCallRequest` and `StoredMcpCall` at parse time. The fields mirror
/// the `action_detail` projection (`runtime`/`service`/`action`/`params`) so
/// legacy rows whose `replay_payload` is NULL but whose `action_detail`
/// carries the same shape can also be replayed via the existing fallback.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPlatformCall {
    pub runtime: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    pub action: String,
    #[serde(default)]
    pub params: serde_json::Map<String, serde_json::Value>,
}

/// Replay payload for any runtime, disambiguated by JSON shape rather than a
/// serde tag — older HTTP rows on disk have no `runtime` field, so a tagged
/// enum would break them. Detection order: platform (explicit
/// `runtime: "platform"`), then MCP (`tool` key), then HTTP (everything
/// else / pre-feature shape).
///
/// Not boxed: one payload lives per replay, briefly, and boxing the MCP
/// variant only makes the HTTP one the outlier instead.
#[allow(clippy::large_enum_variant)]
pub enum ReplayPayload {
    Http(StoredCallRequest),
    Mcp(StoredMcpCall),
    Platform(StoredPlatformCall),
}

impl ReplayPayload {
    pub fn from_stored(value: &serde_json::Value) -> Result<Self, serde_json::Error> {
        if value.get("runtime").and_then(|v| v.as_str()) == Some("platform") {
            return Ok(Self::Platform(serde_json::from_value(value.clone())?));
        }
        if value.get("tool").is_some() {
            return Ok(Self::Mcp(serde_json::from_value(value.clone())?));
        }
        Ok(Self::Http(StoredCallRequest::from_stored_detail(value)?))
    }

    /// The timeout resolved when the original call was made, if the payload
    /// carries one.
    ///
    /// Only the HTTP shape does. MCP and platform replays dial through their
    /// own executors — `mcp_caller` has its own budget, and platform actions
    /// run in-process — so neither stores one, and both fall through to the
    /// deployment default.
    pub fn stored_timeout_ms(&self) -> Option<u64> {
        match self {
            Self::Http(stored) => stored.timeout_ms,
            Self::Mcp(_) | Self::Platform(_) => None,
        }
    }
}

pub enum AuditSource {
    Direct,
    Replay {
        approval_id: Uuid,
        execution_id: Uuid,
    },
    /// Run off the request path by the async worker. There may be no approval
    /// — a call can be async without ever having been gated — so only the
    /// execution id is stamped.
    Async {
        execution_id: Uuid,
    },
}

impl AuditSource {
    /// Stamp the cross-reference keys that let an `action.executed` row be
    /// traced back to whatever is tracking the call.
    ///
    /// Centralised because the buffered path, the error path, the streamed
    /// path, and `stored_call` all need identical key names, and a fourth
    /// hand-rolled copy is how they would drift.
    pub fn stamp_refs(&self, detail: &mut serde_json::Value) {
        let Some(obj) = detail.as_object_mut() else {
            return;
        };
        match *self {
            AuditSource::Direct => {}
            AuditSource::Replay {
                approval_id,
                execution_id,
            } => {
                obj.insert(
                    "replayed_from_approval".to_string(),
                    serde_json::json!(approval_id),
                );
                obj.insert("execution_id".to_string(), serde_json::json!(execution_id));
            }
            AuditSource::Async { execution_id } => {
                obj.insert("execution_id".to_string(), serde_json::json!(execution_id));
            }
        }
    }
}

pub struct CallContext<'a> {
    pub state: &'a AppState,
    pub scope: &'a OrgScope,
    pub identity_id: Uuid,
    pub ip: Option<&'a str>,
    pub description: Option<&'a str>,
    pub service_key: Option<&'a str>,
    pub action_key: Option<&'a str>,
    pub filter: Option<ResponseFilter>,
    pub prefer_stream: bool,
    pub audit_source: AuditSource,
    /// Org-level response-body capture mode for the audit row, resolved by
    /// the caller (one PK lookup) so this pipeline stays query-free.
    pub audit_body_mode: AuditResponseBodyMode,
    /// The D56-resolved upstream timeout for this call. Resolved by the caller
    /// for the same reason as `audit_body_mode`: it needs the org row, and
    /// this pipeline stays query-free.
    pub timeout: CallTimeout,
    /// The stored `x-overslash-success` predicate, judged on the buffered body.
    pub success: Option<&'a str>,
}

pub enum CallOutcome {
    /// Buffered response — the only shape `/call` on an approval can produce.
    Buffered {
        result: ActionResult,
        description: Option<String>,
    },
    /// Streaming response bypasses buffering; only the direct caller path
    /// produces this.
    Streamed(Response),
}

/// Decrypt the vault secrets an `ActionRequest` references and build each
/// credential's finished value, keyed by [`SecretRef::name`] for
/// `inject_secrets`.
///
/// Decrypts exactly what the request names — a `SecretRef`'s bindings hold
/// only the slots its template reads, never a template's full slot set — and
/// composes multi-secret credentials here, the one place plaintext exists.
/// The composed value is deliberately confined to this function's return: it
/// must not reach `ActionRequest`, which is persisted for approval replay.
///
/// Bindings are secret paths (`SecretPath`), qualified when the request was
/// built — by the instance read rule or, for inline secrets, by
/// `canonicalize_explicit_refs`. Only a payload persisted before secrets were
/// namespaced still holds a bare name; it resolves in `requester`'s own vault
/// and nowhere else.
pub async fn resolve_credential_values(
    state: &AppState,
    scope: &OrgScope,
    service_key: Option<&str>,
    action_req: &ActionRequest,
    requester: Uuid,
) -> Result<HashMap<String, String>, AppError> {
    resolve_credentials(state, scope, service_key, action_req, requester)
        .await
        .map(|r| r.values)
}

/// What [`resolve_credentials`] built: the finished values, and which
/// platform credentials (D39) filled a slot — the request is on that
/// platform gateway, with its key, so it also takes the gateway's Cloud Run
/// IAM token when it has one (`serverless_auth`).
pub struct ResolvedCredentials<'a> {
    pub values: HashMap<String, String>,
    pub platform: Vec<&'a crate::config::PlatformCredential>,
}

impl ResolvedCredentials<'_> {
    /// On a platform gateway's host, strip any caller- or template-set
    /// `X-Serverless-Authorization` from `headers`, then add the IAM token of
    /// each platform gateway this request carries the key of. Every HTTP send
    /// site calls this after injecting secrets and merging the OAuth header,
    /// with the injected URL *before* any test-only base override — the one
    /// the platform credential was pinned against.
    pub async fn apply_serverless_auth(
        &self,
        config: &crate::config::Config,
        url: &str,
        headers: &mut HashMap<String, String>,
    ) -> Result<(), AppError> {
        crate::services::serverless_auth::apply(config, &self.platform, url, headers).await
    }
}

/// [`resolve_credential_values`], also reporting the platform credentials
/// used. The send paths need both; display-only callers need the values.
pub async fn resolve_credentials<'a>(
    state: &'a AppState,
    scope: &OrgScope,
    service_key: Option<&str>,
    action_req: &ActionRequest,
    requester: Uuid,
) -> Result<ResolvedCredentials<'a>, AppError> {
    let enc_key = state.config.keyring()?;
    let mut out = HashMap::new();
    let mut platform_used: Vec<&crate::config::PlatformCredential> = Vec::new();
    // Resolved on first bare name only — the common path never needs it.
    let mut requester_ns: Option<SecretNamespace> = None;

    for secret_ref in &action_req.secrets {
        // An approval created before credential templates shipped carries the
        // old `encode` field, and nothing applies it any more. Replaying it
        // would send the credential *unencoded* under its original prefix —
        // `Basic user:pass` instead of `Basic base64(user:pass)` — which
        // upstream rejects as a bad password rather than as our bug. Fail
        // loudly and let the caller re-issue the request instead.
        if secret_ref.encode.is_some() {
            return Err(AppError::BadRequest(format!(
                "credential '{}' on this request predates credential templates \
                 and can no longer be built; re-issue the call",
                secret_ref.name
            )));
        }

        // Slot key → plaintext. With no bindings there is one unnamed slot
        // whose vault secret is `name` itself — the raw-HTTP (Mode A) shape,
        // where the caller names a secret inline and no template composes it.
        let mut slot_values: BTreeMap<String, String> = BTreeMap::new();
        let bindings: Vec<(&str, &str)> = if secret_ref.bindings.is_empty() {
            vec![(secret_ref.name.as_str(), secret_ref.name.as_str())]
        } else {
            secret_ref
                .bindings
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect()
        };

        // Template-compiled refs always carry explicit bindings and dial the
        // template's pinned host; a ref with none is the raw-HTTP shape, whose
        // name the caller chose and whose host is arbitrary.
        let template_compiled = !secret_ref.bindings.is_empty();
        for (slot, binding) in bindings {
            // Where to look, in order.
            let candidates: Vec<SecretPath> = match SecretPath::parse(binding) {
                ParsedBinding::Qualified(p) => vec![p],
                // A bare name only comes from a payload persisted before
                // vaults existed. It resolves in the requester's own vault —
                // and, for a template-compiled ref, then in the org vault,
                // where the migration moved org-source defaults and OAuth app
                // credentials. Never the org vault for raw HTTP: an old
                // pending approval must not become a way to send an org
                // secret to a host of the caller's choosing.
                ParsedBinding::Bare(name) => {
                    let ns = match requester_ns {
                        Some(ns) => ns,
                        None => {
                            let user = crate::services::group_ceiling::resolve_ceiling_user_id(
                                scope, requester,
                            )
                            .await?;
                            *requester_ns.insert(SecretNamespace::User(user))
                        }
                    };
                    let mut c = vec![ns.path(name.clone())];
                    if template_compiled {
                        c.push(SecretNamespace::Org.path(name));
                    }
                    c
                }
                ParsedBinding::Handle { .. } => {
                    return Err(AppError::BadRequest(format!(
                        "credential '{}' names secret `{binding}` by handle; re-issue the call",
                        secret_ref.name
                    )));
                }
            };
            let last = candidates.last().expect("at least one candidate");
            let secret_name = last.name.as_str();
            // A ref the resolver admitted to the platform rung (`platform_gate`)
            // is on the platform's own gateway, which has exactly one key: the
            // platform's. A vault copy of the name cannot be right there, and
            // must not travel to a host its owner did not choose — so the
            // platform key comes first, re-checked against the host here, on
            // every send.
            if last.ns == SecretNamespace::Org
                && secret_ref.platform.is_some()
                && let Some(platform) = state
                    .config
                    .platform_credential_pinned(secret_name, &action_req.url)
            {
                slot_values.insert(slot.to_string(), platform.value.clone());
                if !platform_used
                    .iter()
                    .any(|c| c.secret_name == platform.secret_name)
                {
                    platform_used.push(platform);
                }
                continue;
            }
            let mut found = None;
            for path in &candidates {
                if let Some(v) = scope.get_current_secret_value(path).await? {
                    found = Some(v);
                    break;
                }
            }
            let Some(version) = found else {
                // Nothing in the vault, and the platform rung (above) was not
                // admitted for this ref or not pinned to this host.
                return Err(AppError::CredentialMissing {
                    service: service_key.map(str::to_string),
                    secret_name: secret_name.to_string(),
                    hint_url: Some(state.config.dashboard_url_for(&format!(
                        "/secrets?name={}",
                        urlencoding::encode(secret_name)
                    ))),
                });
            };
            let decrypted = crypto::decrypt(&enc_key, &version.encrypted_value)?;
            let value = String::from_utf8(decrypted)
                .map_err(|_| AppError::Internal("secret is not valid utf-8".into()))?;
            slot_values.insert(slot.to_string(), value);
        }

        let value = match &secret_ref.template {
            Some(template) => {
                credential_template::render(
                    template,
                    &secret_ref.name,
                    &slot_values,
                    &secret_ref.config,
                )
                .await?
            }
            // No template: one slot, injected verbatim.
            None => slot_values.into_values().next().ok_or_else(|| {
                AppError::Internal(format!(
                    "credential '{}' names no secret to inject",
                    secret_ref.name
                ))
            })?,
        };
        out.insert(secret_ref.name.clone(), value);
    }

    Ok(ResolvedCredentials {
        values: out,
        platform: platform_used,
    })
}

/// Execute a resolved, credential-free `ActionRequest`. The live OAuth
/// credential (when the service resolved one) is passed separately as
/// `auth_header` and merged into the outgoing header map at send time —
/// it must never be baked into `action_req.headers`, which is what gets
/// persisted on approvals and replay payloads.
pub async fn call_action_request(
    ctx: CallContext<'_>,
    action_req: &ActionRequest,
    auth_header: Option<&AuthHeader>,
) -> Result<CallOutcome, AppError> {
    // ── Resolve secrets ──────────────────────────────────────────────
    let creds = resolve_credentials(
        ctx.state,
        ctx.scope,
        ctx.service_key,
        action_req,
        ctx.identity_id,
    )
    .await?;

    let (resolved_url, mut resolved_headers) = inject_secrets(action_req, &creds.values)
        .map_err(|e| AppError::BadRequest(e.to_string()))?;
    // Send-time merge of the live OAuth credential — the only point where
    // the token and the outgoing request meet.
    if let Some(ah) = auth_header {
        resolved_headers.insert(ah.name.clone(), ah.value.clone());
    }
    creds
        .apply_serverless_auth(&ctx.state.config, &resolved_url, &mut resolved_headers)
        .await?;
    let resolved_url = ctx.state.config.apply_base_overrides(&resolved_url);
    // Staged uploads meet the body at send time, as the credential does above:
    // the stored request names them, and only this line holds their bytes.
    let wire = crate::services::staged_upload::wire_body(
        ctx.state,
        ctx.scope.db(),
        ctx.scope.org_id(),
        action_req,
    )
    .await?;

    // ── Streaming path ───────────────────────────────────────────────
    if ctx.prefer_stream {
        // Header phase only. A timeout here has written nothing to the client,
        // so it can still become a clean 504 with a real audit row — which is
        // exactly what a total deadline over the body would forfeit.
        let upstream = match http_caller::call_streaming(
            &action_req.method,
            &resolved_url,
            &resolved_headers,
            &http_caller::credential_headers(action_req, auth_header),
            wire.or(action_req.body.as_deref()),
            ctx.timeout.duration(),
        )
        .await
        {
            Ok(upstream) => upstream,
            Err(e) => {
                log_transport_error_audit(&ctx, action_req, &e).await;
                return Err(map_call_error(e, ctx.timeout));
            }
        };

        let upstream_status = upstream.status();
        let upstream_headers = upstream.headers().clone();
        let content_length = upstream
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());

        write_stream_audit(&ctx, action_req, upstream_status.as_u16(), content_length).await;

        // Past this point the response is already committed, so the transfer
        // is bounded by inactivity rather than by total elapsed time.
        let stream = http_caller::idle_guarded_stream(
            upstream,
            std::time::Duration::from_millis(ctx.state.config.call_stream_idle_timeout_ms),
        );
        let body = axum::body::Body::from_stream(stream);

        let mut response = Response::builder().status(upstream_status.as_u16());
        for (name, value) in upstream_headers.iter() {
            let name_str = name.as_str();
            match name_str {
                "content-type"
                | "content-length"
                | "content-disposition"
                | "etag"
                | "last-modified"
                | "cache-control" => {
                    response = response.header(name, value);
                }
                _ => {}
            }
        }
        return Ok(CallOutcome::Streamed(response.body(body).unwrap()));
    }

    // ── Buffered path (default) ──────────────────────────────────────
    let mut result = match http_caller::call(
        &action_req.method,
        &resolved_url,
        &resolved_headers,
        &http_caller::credential_headers(action_req, auth_header),
        wire.or(action_req.body.as_deref()),
        ctx.state.config.max_response_body_bytes,
        ctx.timeout.duration(),
    )
    .await
    {
        // An upstream that echoes the credential must not hand it to the
        // caller or the audit capture below — see `credential_scrub`.
        Ok(result) => CredentialScrubber::injected(&creds.values, auth_header).scrub_result(result),
        Err(e) => {
            // Transport failures / oversized bodies used to bail with no
            // audit trail at all. Record the attempt with a secret-safe
            // error summary before propagating.
            log_transport_error_audit(&ctx, action_req, &e).await;
            return Err(map_call_error(e, ctx.timeout));
        }
    };

    let filter_ms = std::time::Duration::from_millis(ctx.state.config.filter_timeout_ms);
    super::success_predicate::judge(&mut result, ctx.success, filter_ms).await;
    let filter_audit = if let Some(filter) = ctx.filter.clone() {
        let lang = filter.lang().to_string();
        let expr = filter.expr().to_string();
        let timeout = std::time::Duration::from_millis(ctx.state.config.filter_timeout_ms);
        let filtered = response_filter::apply(filter, result.body.clone(), timeout).await;
        let audit = filter_audit_entry(&lang, &expr, &filtered);
        result.filtered_body = Some(filtered);
        Some(audit)
    } else {
        None
    };

    let mut audit_detail = serde_json::json!({
        "method": action_req.method,
        "url": action_req.url,
        "status_code": result.status_code,
        // Normalized upstream-failure flag, same field MCP audit details
        // carry — keeps replay rows consistent with inline executions.
        "is_error": result.is_upstream_error(),
        "duration_ms": result.duration_ms,
        "service": ctx.service_key,
        "action": ctx.action_key,
    });
    // Metric for this path is recorded by `stored_call`, which knows the
    // bounded template key; the audit row is written here.
    super::response_size::ResponseSize::complete(&result, ctx.state.config.max_response_body_bytes)
        .stamp(&mut audit_detail);
    // Org-gated response capture (off / errors_only / all), truncated at
    // AUDIT_RESPONSE_BODY_MAX_BYTES.
    if audit_capture::should_capture(ctx.audit_body_mode, result.is_upstream_error()) {
        audit_detail
            .as_object_mut()
            .expect("audit_detail is a json object")
            .insert(
                "response".to_string(),
                audit_capture::capture_body(
                    &result.body,
                    result.headers.get("content-type").map(String::as_str),
                    ctx.state.config.audit_response_body_max_bytes,
                ),
            );
    }
    if let Some(filter_audit) = filter_audit {
        audit_detail
            .as_object_mut()
            .expect("audit_detail is a json object")
            .insert("filter".to_string(), filter_audit);
    }
    ctx.audit_source.stamp_refs(&mut audit_detail);

    let _ = OrgScope::new(ctx.scope.org_id(), ctx.state.db.clone())
        .log_audit(AuditEntry {
            org_id: ctx.scope.org_id(),
            identity_id: Some(ctx.identity_id),
            action: "action.executed",
            resource_type: ctx.service_key,
            resource_id: None,
            detail: audit_detail,
            description: ctx.description,
            ip_address: ctx.ip,
        })
        .await;

    Ok(CallOutcome::Buffered {
        result,
        description: ctx.description.map(|s| s.to_string()),
    })
}

/// Map a transport-level `CallError` to the client-facing `AppError`.
/// Kept identical to the pre-audit-row error contract.
///
/// `offer_prefer_stream` is always `false` here, and inert either way. This
/// pipeline's only consumer is the approval replay at
/// `routes::approvals::replay_http`, whose error arm stores
/// `app_err.to_string()` — the `#[error("response too large")]` Display, not
/// the JSON body — so `IntoResponse` never runs and no hint of any wording is
/// rendered on this path. `false` is the honest value rather than a live one:
/// replay forces `prefer_stream: false` (the reviewer's connection is not the
/// original caller's), and a stored `deliver: "url"` never reaches this
/// function — `stored_call::run_http` mints for it instead of dialling. If this
/// path ever grows a hint, it needs its own wording.
fn map_call_error(e: http_caller::CallError, timeout: CallTimeout) -> AppError {
    let offer_prefer_stream = false;
    match e {
        http_caller::CallError::ResponseTooLarge {
            content_length,
            content_type,
            limit_bytes,
            ..
        } => AppError::ResponseTooLarge {
            content_length,
            content_type,
            limit_bytes,
            offer_prefer_stream,
            // No URL is offered for an oversized replay. A gated call that
            // asked for `deliver: "url"` is minted in `stored_call::run_http`
            // and never dials, so only a caller that did not ask for one gets
            // here. Like `offer_prefer_stream`, nothing reads this: replay
            // renders through `Display`, never `IntoResponse`.
            download_url: None,
            expires_at: None,
            // Same reason: nothing here renders the hint, so there is nothing
            // for a parameter name to improve.
            page_size_param: None,
        },
        // `timeout_ms` comes from the transport (what was actually applied),
        // the rest from the resolver (who set it, and what the caller would
        // have to clear to ask for more).
        http_caller::CallError::Timeout { timeout_ms } => AppError::UpstreamTimeout {
            timeout_ms,
            timeout_source: timeout.source(),
            max_ms: timeout.max_ms(),
        },
        // The guard refused the target before a socket was opened. The
        // caller asked for an address we will not dial, so this is their
        // error (400), not the upstream's (502).
        // An upstream that keeps redirecting is misbehaving on its side, and
        // the hop limit is ours — neither is the caller's input.
        http_caller::CallError::TooManyRedirects { max } => {
            AppError::BadGateway(format!("upstream redirected more than {max} times"))
        }
        // The guard could not reach a verdict. Ours, not the caller's.
        http_caller::CallError::GuardFailed(reason) => AppError::Internal(reason),
        http_caller::CallError::Blocked(reason) => AppError::BadRequest(reason),
        http_caller::CallError::Request(e) => AppError::Request(e),
    }
}

/// Write the `action.executed` audit row for a call whose upstream never
/// produced a response (DNS/connect/timeout, or a body over the buffering
/// limit). No `status_code` — nothing arrived. `error_detail` comes from
/// `audit_capture::scrub_transport_error`, so it never carries the
/// resolved URL or injected secrets; `action_req.url` is the same
/// secret-free template URL the success rows store.
async fn log_transport_error_audit(
    ctx: &CallContext<'_>,
    action_req: &ActionRequest,
    err: &http_caller::CallError,
) {
    let mut audit_detail = audit_capture::transport_error_detail(
        serde_json::json!({
            "method": action_req.method,
            "url": action_req.url,
            "is_error": true,
            "service": ctx.service_key,
            "action": ctx.action_key,
        }),
        err,
    );
    ctx.audit_source.stamp_refs(&mut audit_detail);

    let _ = OrgScope::new(ctx.scope.org_id(), ctx.state.db.clone())
        .log_audit(AuditEntry {
            org_id: ctx.scope.org_id(),
            identity_id: Some(ctx.identity_id),
            action: "action.executed",
            resource_type: ctx.service_key,
            resource_id: None,
            detail: audit_detail,
            description: ctx.description,
            ip_address: ctx.ip,
        })
        .await;
}

async fn write_stream_audit(
    ctx: &CallContext<'_>,
    action_req: &ActionRequest,
    status_code: u16,
    content_length: Option<u64>,
) {
    let mut audit_detail = serde_json::json!({
        "method": action_req.method,
        "url": action_req.url,
        "status_code": status_code,
        // Normalized upstream-failure flag — see the buffered path above.
        "is_error": status_code >= 400,
        "content_length": content_length,
        "service": ctx.service_key,
        "action": ctx.action_key,
    });
    super::response_size::ResponseSize::streamed(content_length).stamp(&mut audit_detail);
    // The streamed body is never buffered, so it can't be captured. A small
    // marker keeps "streamed, body unavailable" distinguishable from
    // "capture off" on rows where capture would have applied.
    if audit_capture::should_capture(ctx.audit_body_mode, status_code >= 400) {
        audit_detail
            .as_object_mut()
            .expect("audit_detail is a json object")
            .insert(
                "response".to_string(),
                serde_json::json!({ "skipped": "streamed" }),
            );
    }
    ctx.audit_source.stamp_refs(&mut audit_detail);

    let _ = OrgScope::new(ctx.scope.org_id(), ctx.state.db.clone())
        .log_audit(AuditEntry {
            org_id: ctx.scope.org_id(),
            identity_id: Some(ctx.identity_id),
            action: "action.streamed",
            resource_type: ctx.service_key,
            resource_id: None,
            detail: audit_detail,
            description: ctx.description,
            ip_address: ctx.ip,
        })
        .await;
}

fn filter_audit_entry(lang: &str, expr: &str, outcome: &FilteredBody) -> serde_json::Value {
    use sha2::{Digest, Sha256};
    const EXPR_LOG_MAX: usize = 256;

    let expr_truncated: String = expr.chars().take(EXPR_LOG_MAX).collect();
    let expr_sha256 = hex::encode(Sha256::digest(expr.as_bytes()));

    let (result, original_bytes, filtered_bytes) = match outcome {
        FilteredBody::Ok {
            original_bytes,
            filtered_bytes,
            ..
        } => ("ok", *original_bytes, Some(*filtered_bytes)),
        FilteredBody::Error {
            kind,
            original_bytes,
            ..
        } => {
            let r = match kind {
                overslash_core::types::FilterErrorKind::BodyNotJson => "body_not_json",
                overslash_core::types::FilterErrorKind::RuntimeError => "runtime_error",
                overslash_core::types::FilterErrorKind::Timeout => "timeout",
                overslash_core::types::FilterErrorKind::OutputOverflow => "output_overflow",
            };
            (r, *original_bytes, None)
        }
    };

    let mut entry = serde_json::json!({
        "lang": lang,
        "expr_truncated": expr_truncated,
        "expr_sha256": expr_sha256,
        "result": result,
        "original_bytes": original_bytes,
    });
    if let Some(fb) = filtered_bytes {
        entry
            .as_object_mut()
            .expect("entry is a json object")
            .insert("filtered_bytes".to_string(), serde_json::json!(fb));
    }
    entry
}
