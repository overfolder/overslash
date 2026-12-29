//! Deferred downloads: hand the caller a capability URL instead of bytes.
//!
//! # Why this exists
//!
//! Overslash had exactly one way to return a file: `prefer_stream: true` on
//! `POST /v1/actions/call`. That is a REST-DTO field, and the MCP dispatch fork
//! in `routes/actions/call.rs` returns long before the streaming fork is
//! reached — so an agent talking over MCP could not request it, and the
//! buffered path it *did* reach ran the body through `String::from_utf8_lossy`
//! and then cropped strings at 200 chars in compact mode. Binary was not merely
//! awkward over MCP; it was unreachable.
//!
//! It should stay unreachable. An agent that wants a 40 MB video does not want
//! it in a context window — it wants it on disk. So the result carries a URL
//! (a couple hundred bytes, safe to put in front of a model) and the bytes move
//! out of band, fetched by whatever tool actually writes files.
//!
//! # What a token is and is not
//!
//! It is *not* a second authorization system. The action call that mints a
//! token is fully permission-checked, gated, and audited before the token
//! exists. Deferring only moves *byte delivery*, never the decision. The token
//! is the bearer proof that the decision already happened — the presigned-URL
//! model, and for the same reason: the process that fetches (curl in a sandbox,
//! a browser) holds none of the caller's credentials and cannot be given them.
//!
//! Two consequences shape the code below:
//!
//! * **Credentials are re-resolved at fetch time, never stored.** The row keeps
//!   an [`ActionRequest`], which is credential-*free* by construction — it names
//!   secrets ([`SecretRef`]) rather than carrying them, and `AuthHeader`
//!   deliberately doesn't implement `Serialize` so a live token cannot be
//!   persisted even by accident. Re-resolving means a rotated secret is picked
//!   up and a deleted one fails closed.
//! * **The identity is re-checked at fetch time**, so revoking access
//!   invalidates outstanding tokens without having to hunt them down.

use std::collections::HashMap;

use axum::response::Response;
use overslash_core::secret_injection::inject_secrets;
use overslash_core::types::{ActionRequest, InjectAs, SecretRef};
use overslash_db::repos::download_token::{self, NewDownloadToken};
use overslash_db::scopes::OrgScope;
use rand::RngExt as _;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{AppState, error::AppError, services::http_caller};

/// Upstream response headers forwarded verbatim to the fetching client.
///
/// The same six the inline `prefer_stream` path allows. Everything else is
/// dropped: an upstream `Set-Cookie` or `WWW-Authenticate` has no business
/// reaching a caller that never spoke to that host, and forwarding
/// `Transfer-Encoding` would contradict the framing axum applies itself.
pub const FORWARDED_HEADERS: [&str; 6] = [
    "content-type",
    "content-length",
    "content-disposition",
    "etag",
    "last-modified",
    "cache-control",
];

/// What the caller gets back in place of the bytes.
#[derive(Debug, serde::Serialize)]
pub struct Descriptor {
    /// Absolute, fetchable URL. Carries the raw token in its path.
    pub download_url: String,
    /// RFC 3339. After this the URL 404s.
    pub expires_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
}

/// Everything a mint needs. A struct rather than a nine-argument function:
/// three of those arguments are adjacent `Option<&str>`s that would swap
/// silently.
pub struct Mint<'a> {
    pub org_id: Uuid,
    pub identity_id: Uuid,
    pub service_instance_id: Option<Uuid>,
    pub service_key: Option<&'a str>,
    pub action_key: Option<&'a str>,
    /// The request to replay at fetch time. Must be credential-free — name
    /// secrets via `secrets`, never bake a resolved value into `headers`.
    /// Callers whose `headers` come from user input must run
    /// [`reject_inline_credentials`] first; the other construction paths
    /// satisfy this structurally.
    ///
    /// `None` iff `call_result_id` is set: those bytes are already stored, so
    /// there is nothing to replay. Migration 111 enforces the exclusivity as a
    /// CHECK rather than leaving it to this struct, because the redemption path
    /// branches on it and a row satisfying neither would be unreachable state.
    pub request: Option<ActionRequest>,
    /// Serve these stored bytes instead of dialing upstream. See
    /// [`crate::services::call_result`].
    pub call_result_id: Option<Uuid>,
    pub mime: Option<String>,
    pub size_bytes: Option<i64>,
    pub filename: Option<String>,
    /// Cap the token's expiry at this instant, on top of the configured TTL.
    /// Set when the token points at something with its own lifetime (a stored
    /// result), so the `expires_at` handed to the caller is not optimistic.
    ///
    /// Passed through to SQL rather than differenced against `now()` here:
    /// this value came from the database clock, so doing the arithmetic on the
    /// API side compares two clocks and, under skew, mints a token that is
    /// already expired while reporting a healthy `expires_at`.
    pub expires_at_ceiling: Option<time::OffsetDateTime>,
}

/// Mint a capability token and return the descriptor to hand the caller.
pub async fn mint(
    state: &AppState,
    ext: &axum::http::Extensions,
    m: Mint<'_>,
) -> Result<Descriptor, AppError> {
    let (raw_token, token_hash) = new_token();

    let request = m
        .request
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(|e| AppError::Internal(format!("download request not serializable: {e}")))?;

    // A token must name exactly one source of bytes. Checked here as well as in
    // the DB CHECK so a construction mistake fails at the call site with a
    // readable message rather than as a constraint violation.
    if request.is_some() == m.call_result_id.is_some() {
        return Err(AppError::Internal(
            "download token needs exactly one of `request` or `call_result_id`".into(),
        ));
    }

    let row = download_token::create(
        state.db(ext),
        NewDownloadToken {
            token_hash: &token_hash,
            org_id: m.org_id,
            identity_id: m.identity_id,
            service_instance_id: m.service_instance_id,
            service_key: m.service_key,
            action_key: m.action_key,
            request,
            call_result_id: m.call_result_id,
            // Reserved for credential shapes an `ActionRequest` can't name on
            // its own (a live OAuth connection). Bearer/none — every shape
            // supported today — travel as `SecretRef`s inside `request`.
            credential_ref: serde_json::json!({}),
            mime: m.mime.as_deref(),
            size_bytes: m.size_bytes,
            filename: m.filename.as_deref(),
            ttl_secs: state.config.download_token_ttl_secs,
            expires_at_ceiling: m.expires_at_ceiling,
        },
    )
    .await?;

    let base = state.config.public_url.trim_end_matches('/');
    Ok(Descriptor {
        download_url: format!("{base}/v1/downloads/{raw_token}"),
        expires_at: row
            .expires_at
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default(),
        mime: row.mime,
        size_bytes: row.size_bytes,
        filename: row.filename,
    })
}

/// Hash a raw token for lookup. Kept here so the mint and redeem sides can
/// never disagree about the construction.
pub fn hash_token(raw: &str) -> Vec<u8> {
    Sha256::digest(raw.as_bytes()).to_vec()
}

/// Mint a fresh capability token: the raw value to put in a URL, and the hash
/// to put in a row.
///
/// 32 random bytes, URL-safe base64, only the SHA-256 stored — the same
/// construction as magic-link tokens. Shared by both byte directions so
/// "the raw token exists only in the URL" is one fact rather than a convention
/// two call sites happen to observe.
pub fn new_token() -> (String, Vec<u8>) {
    let mut buf = [0u8; 32];
    rand::rng().fill(&mut buf);
    let raw = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, buf);
    let hash = hash_token(&raw);
    (raw, hash)
}

/// Header names that carry a credential rather than describing the request.
///
/// Not exhaustive, and can't be — an upstream is free to read a secret out of
/// any header it likes. It covers the standard ones plus the `*-api-key` /
/// `*-token` family that account for essentially every API in the wild.
const CREDENTIAL_HEADERS: [&str; 7] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
];

/// Reject a request that carries a credential in a caller-supplied header.
///
/// Every other path here keeps its promise structurally: an `ActionRequest` is
/// credential-free because it *names* secrets rather than carrying them, and
/// `AuthHeader` has no `Serialize` so a live OAuth token cannot be persisted
/// even by accident. Raw HTTP (Mode A) is the one shape that can break it —
/// `resolve_request` copies the caller's `headers` map through verbatim, so a
/// caller writing `"headers": {"Authorization": "Bearer …"}` would land a
/// plaintext credential in the token row, at rest, outside the vault, for the
/// token's lifetime.
///
/// Rejecting rather than stripping: stripping would mint a token whose replay
/// silently 401s later, which is a worse failure than a 400 now. `secrets` is
/// the mechanism for this and it already works on the deferred path.
pub fn reject_inline_credentials(request: &ActionRequest) -> Result<(), AppError> {
    for name in request.headers.keys() {
        let lower = name.trim().to_ascii_lowercase();
        if CREDENTIAL_HEADERS.contains(&lower.as_str()) {
            return Err(AppError::BadRequest(format!(
                "deliver: \"url\" cannot carry the credential header `{name}` inline — it would \
                 be persisted with the download token. Name the secret via `secrets` instead, \
                 and it is resolved from the vault at fetch time."
            )));
        }
    }
    Ok(())
}

/// Build the `ActionRequest` for fetching a URL behind a vault-backed bearer.
///
/// This is what makes an MCP-runtime download reuse the HTTP credential
/// machinery unchanged: the media route wants `Authorization: Bearer <secret>`,
/// and that is precisely the raw-HTTP (Mode A) `SecretRef` shape — an unbound
/// ref whose `name` *is* the vault secret name, with the prefix carried
/// literally. No new resolution path, no second place for credential handling
/// to drift.
///
/// `method` is a parameter rather than a constant because the byte routes come
/// in both directions: a download is a GET, an upload a POST or PUT at the same
/// origin behind the same bearer. `body` stays `None` either way — an upload's
/// bytes are not in the row, they arrive when the capability is redeemed.
pub fn bearer_request(method: &str, url: String, auth: Option<McpBearerRef<'_>>) -> ActionRequest {
    let header_ref =
        |name: &str, header: &str, prefix: Option<&str>, platform: Option<&str>| SecretRef {
            name: name.to_string(),
            inject_as: InjectAs::Header,
            header_name: Some(header.into()),
            query_param: None,
            prefix: prefix.map(str::to_string),
            template: None,
            bindings: Default::default(),
            config: Default::default(),
            platform: platform.map(str::to_string),
            // Legacy field, accepted and ignored; never set on new refs.
            encode: None,
        };
    let mut secrets = Vec::new();
    if let Some(auth) = auth {
        secrets.push(header_ref(
            auth.secret_name,
            "Authorization",
            Some("Bearer "),
            None,
        ));
        // The gateway key re-resolves at redemption like the bearer: its
        // qualified path from the vault, else — an org path only — the
        // platform credential, host-checked again against this URL.
        if let Some((path, header, platform)) = auth.gateway {
            secrets.push(header_ref(path, header, None, platform));
        }
    }
    ActionRequest {
        method: method.into(),
        url,
        headers: HashMap::new(),
        body: None,
        secrets,
        staged_uploads: Vec::new(),
    }
}

/// The credentials a deferred MCP transfer (`download_media`'s fetch,
/// `upload_media`'s push) re-presents: the bearer's secret path, and the
/// gateway key's path and header when the server takes one.
#[derive(Clone, Copy)]
pub struct McpBearerRef<'a> {
    pub secret_name: &'a str,
    /// Path, header, and the shipped template the platform rung was
    /// admitted for (`platform_gate`) — carried so the transfer, resolved
    /// again at redemption, fills the same key the call did.
    pub gateway: Option<(&'a str, &'a str, Option<&'a str>)>,
}

impl<'a> McpBearerRef<'a> {
    /// From a *resolved* MCP auth, for a transfer that inherits it.
    /// `Ok(None)` for no auth. OAuth is refused by the callers before this.
    pub fn from_auth(auth: &'a overslash_core::types::McpAuth) -> Result<Option<Self>, AppError> {
        use overslash_core::types::McpAuth;
        let McpAuth::Bearer {
            secret_name: Some(secret_name),
            gateway,
            ..
        } = auth
        else {
            return Ok(None);
        };
        let gateway = match gateway {
            Some(g) if g.platform.is_some() => Some((
                g.default_secret_name.as_str(),
                g.header.as_str(),
                g.platform.as_deref(),
            )),
            // Vault-only with the vault refused cannot be expressed on a
            // stored transfer. Unreachable today — resolution sets
            // `platform_only` only together with `platform` — but refusing is
            // the safe reading if that ever changes.
            Some(g) if g.platform_only => {
                return Err(AppError::BadRequest(
                    "media transfers are not supported for this instance's endpoint".into(),
                ));
            }
            Some(g) => Some((g.default_secret_name.as_str(), g.header.as_str(), None)),
            None => None,
        };
        Ok(Some(Self {
            secret_name,
            gateway,
        }))
    }
}

/// Re-resolve credentials for a stored request and open the upstream stream.
///
/// The mirror image of the mint: whatever the row named, resolve it *now*
/// against the current vault, inject, and dial. A secret rotated since mint
/// works; a secret deleted since mint fails closed with `CredentialMissing`.
pub async fn open_upstream(
    state: &AppState,
    scope: &OrgScope,
    service_key: Option<&str>,
    request: &ActionRequest,
    requester: Uuid,
) -> Result<reqwest::Response, AppError> {
    let Resolved { url, headers } =
        resolve_for_replay(state, scope, service_key, request, requester).await?;

    // The deployment default, not a D56-resolved budget: a token redemption
    // has no caller-supplied `timeout_ms` and no action key to read the
    // template rungs from — the request was resolved when the token was
    // minted, possibly under a different org policy. Bounding the header
    // phase at the default is strictly better than the unbounded wait this
    // replaced; wiring the full cascade through token minting is tracked in
    // TECH_DEBT.md.
    http_caller::call_streaming(
        &request.method,
        &url,
        &headers,
        &http_caller::credential_headers(request, None),
        request.body.as_deref().map(Into::into),
        std::time::Duration::from_millis(state.config.call_timeout_ms),
    )
    .await
    .map_err(|e| match e {
        // Nothing was dialed — the stored request names an address the guard
        // refuses. A 502 would blame an upstream that was never contacted.
        http_caller::CallError::Blocked(reason) => AppError::BadRequest(reason),
        http_caller::CallError::GuardFailed(reason) => AppError::Internal(reason),
        e => AppError::BadGateway(format!("download upstream request failed: {e}")),
    })
}

/// A stored request with its credentials resolved as they stand right now.
pub struct Resolved {
    pub url: String,
    pub headers: HashMap<String, String>,
}

/// Re-resolve a stored request's credentials against the current vault.
///
/// Split out of [`open_upstream`] because the two byte directions share this
/// half and nothing else: a download dials and streams the response, an upload
/// dials and streams the *request*. Keeping one credential path means a
/// rotated secret is picked up and a deleted one fails closed identically in
/// both directions — the alternative is two resolutions that agree until
/// someone changes one of them.
pub async fn resolve_for_replay(
    state: &AppState,
    scope: &OrgScope,
    service_key: Option<&str>,
    request: &ActionRequest,
    requester: Uuid,
) -> Result<Resolved, AppError> {
    let creds = crate::services::action_caller::resolve_credentials(
        state,
        scope,
        service_key,
        request,
        requester,
    )
    .await?;
    let (url, mut headers) =
        inject_secrets(request, &creds.values).map_err(|e| AppError::BadRequest(e.to_string()))?;
    // A media transfer on a platform gateway behind Cloud Run IAM takes the
    // gateway's ID token, exactly as the tool call that minted it did.
    creds
        .apply_serverless_auth(&state.config, &url, &mut headers)
        .await?;
    Ok(Resolved {
        url: state.config.apply_base_overrides(&url),
        headers,
    })
}

/// Resolve a byte location against the origin that served the tool call,
/// refusing anything that would send the credential elsewhere.
///
/// Accepts a path (`/media/abc`) or an absolute URL on the same origin.
/// Everything else — a different host, a different scheme, a non-URL — is an
/// error rather than a best-effort request.
///
/// # Why the origin is pinned
///
/// Both directions attach the service instance's credential to whatever this
/// returns. On a download the untrusted input is the MCP server's own response,
/// so an unconstrained URL lets a hostile or compromised server name
/// `http://169.254.169.254/…` and have the gateway deliver the bearer to it. On
/// an upload the untrusted input is the *template*, which is a lower-trust
/// surface once orgs author their own and a higher-consequence one, since a
/// redemption sends the caller's bytes as well as the credential. Requiring the
/// route to live on the host we just talked to closes both, and costs nothing:
/// "the bytes are on that host" is the actual contract.
pub fn resolve_same_origin(base_url: &str, raw: &str) -> Result<String, AppError> {
    let base = url::Url::parse(base_url).map_err(|e| {
        AppError::BadGateway(format!(
            "service instance url `{base_url}` is not a URL: {e}"
        ))
    })?;
    let joined = base
        .join(raw)
        .map_err(|e| AppError::BadGateway(format!("byte location `{raw}` is not a URL: {e}")))?;
    let same_origin = joined.scheme() == base.scheme()
        && joined.host_str() == base.host_str()
        && joined.port_or_known_default() == base.port_or_known_default();
    if !same_origin {
        return Err(AppError::BadGateway(format!(
            "byte location `{raw}` points outside the MCP server's origin ({}); \
             refusing to send this service's credential to another host",
            base.origin().ascii_serialization()
        )));
    }
    Ok(joined.to_string())
}

/// Pipe an upstream response straight through to the caller: raw bytes, the
/// upstream status, and the [`FORWARDED_HEADERS`] allowlist.
///
/// Nothing is buffered, so `max_response_body_bytes` never applies — which is
/// the point. A 40 MB video is exactly the case the 5 MB buffered cap exists to
/// prevent from reaching a context window, and exactly the case this path is
/// for.
///
/// The body is wrapped in a [`Metered`](super::response_size::Metered) counter;
/// `on_done` receives the bytes that actually flowed once the transfer ends,
/// errors, or the client hangs up.
pub fn stream_through(
    upstream: reqwest::Response,
    idle: std::time::Duration,
    on_done: impl FnOnce(super::response_size::StreamTally) + Send + 'static,
) -> Response {
    let status = upstream.status().as_u16();
    let headers = upstream.headers().clone();
    // Guarded per chunk rather than in total: the response is already
    // committed by the time bytes flow, so the only failure worth acting on
    // is a stall. Applied here rather than at the two call sites so the
    // inline `prefer_stream` path and `GET /v1/downloads/{token}` cannot
    // drift apart on it, exactly as they already share the header allowlist.
    let declared = upstream.content_length();
    let body = axum::body::Body::from_stream(super::response_size::Metered::new(
        crate::services::http_caller::idle_guarded_stream(upstream, idle),
        declared,
        on_done,
    ));

    let mut builder = Response::builder().status(status);
    for (name, value) in headers.iter() {
        if FORWARDED_HEADERS.contains(&name.as_str()) {
            builder = builder.header(name, value);
        }
    }
    builder
        .body(body)
        .expect("status + allowlisted headers always build a valid response")
}

/// Moved here with `resolve_same_origin` itself, unchanged: passing after the
/// move is the evidence the upload path inherited exactly the download path's
/// refusals rather than a re-derived approximation of them.
#[cfg(test)]
mod same_origin_tests {
    use super::resolve_same_origin;

    const MCP: &str = "https://wa.example.com:8443/mcp";

    /// The shape the shipped WhatsApp template uses: the tool hands back a
    /// path, which resolves against the server that served the tool call.
    #[test]
    fn a_relative_path_resolves_against_the_mcp_server() {
        let out = resolve_same_origin(MCP, "/media/abc123").unwrap();
        assert_eq!(out, "https://wa.example.com:8443/media/abc123");
    }

    #[test]
    fn an_absolute_same_origin_url_is_accepted_verbatim() {
        let out = resolve_same_origin(MCP, "https://wa.example.com:8443/media/abc123?x=1").unwrap();
        assert_eq!(out, "https://wa.example.com:8443/media/abc123?x=1");
    }

    /// The control that matters. The URL comes from the MCP server's own
    /// response and the deferred fetch attaches that instance's credential —
    /// so a hostile or compromised server naming another host must not be able
    /// to have the gateway deliver the bearer to it.
    #[test]
    fn a_different_host_is_refused() {
        let err = resolve_same_origin(MCP, "http://169.254.169.254/latest/meta-data/")
            .expect_err("off-origin must be refused");
        assert!(
            format!("{err:?}").contains("outside the MCP server's origin"),
            "{err:?}"
        );
    }

    #[test]
    fn a_different_scheme_on_the_same_host_is_refused() {
        // Downgrading https→http on the same host would put the credential on
        // the wire in plaintext, so origin comparison includes the scheme.
        resolve_same_origin(MCP, "http://wa.example.com:8443/media/abc")
            .expect_err("scheme change must be refused");
    }

    #[test]
    fn a_different_port_on_the_same_host_is_refused() {
        resolve_same_origin(MCP, "https://wa.example.com:9999/media/abc")
            .expect_err("port change must be refused");
    }

    /// Default ports compare equal to their explicit form — otherwise a server
    /// configured as `https://host/mcp` returning `https://host:443/…` would
    /// be rejected for no reason.
    #[test]
    fn an_implicit_default_port_matches_its_explicit_form() {
        resolve_same_origin(
            "https://wa.example.com/mcp",
            "https://wa.example.com:443/media/abc",
        )
        .expect("443 is https's default port");
    }

    #[test]
    fn a_protocol_relative_url_cannot_smuggle_a_new_host() {
        // `//evil.com/x` inherits the scheme but not the host — the classic
        // way past a naive "starts with http" check.
        resolve_same_origin(MCP, "//evil.com/media/abc")
            .expect_err("protocol-relative host swap must be refused");
    }

    /// The guarantee is "never leaves the origin", not "rejects anything odd".
    /// A non-URL string joins as a relative path and stays on the MCP host, so
    /// the worst case is a 404 upstream — and the control characters that could
    /// otherwise smuggle a second request get percent-encoded on the way.
    #[test]
    fn a_non_url_string_stays_on_the_origin_and_is_escaped() {
        let out = resolve_same_origin(MCP, "not a url at all\n").unwrap();
        assert!(out.starts_with("https://wa.example.com:8443/"), "{out}");
        assert!(!out.contains('\n') && !out.contains(' '), "{out}");
    }
}
