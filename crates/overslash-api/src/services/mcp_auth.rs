//! Resolve `McpAuth` into the HTTP headers Overslash sends to the external
//! MCP server. Secret lookup goes through the same namespaced vault that
//! HTTP-runtime auth uses (`scope.get_current_secret_value` + AES-GCM).
//!
//! `Bearer` may carry a second, deployment-level gateway key in its own
//! header (`McpGateway`, hosted-runtimes.md Phase 0), and per-instance
//! credentials sent only on the tools that name them (`McpSecretHeader`). Future `Header` /
//! `Headers` variants will extend this file — the router is a `match` on the
//! `McpAuth` enum and is intentionally exhaustive so the compiler flags
//! new variants as they're added.

use overslash_core::crypto;
use overslash_core::types::{
    McpAuth, McpGateway, McpSecretHeader, ParsedBinding, SecretNamespace, SecretPath,
};
use overslash_db::scopes::OrgScope;
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue};

use crate::AppState;
use crate::config::PlatformCredential;
use crate::error::AppError;

/// Translate an `McpAuth` into the HeaderMap to attach to every outbound
/// MCP JSON-RPC request. Empty headers for `McpAuth::None`; populated from
/// the org secret vault for `McpAuth::Bearer`.
///
/// `url` is the request's destination *before* any test-only base override:
/// a platform credential (D39) is only ever released to the host it is pinned
/// to, and this is where that is re-checked for every send — an approval
/// resolved against the platform gateway and replayed after the instance was
/// repointed cannot carry the key out.
///
/// `tool` is the tool being called: only the secret headers naming it are
/// attached (`None` attaches none).
pub async fn resolve_headers(
    state: &AppState,
    scope: &OrgScope,
    auth: &McpAuth,
    url: &str,
    tool: Option<&str>,
) -> Result<HeaderMap, AppError> {
    let mut headers = HeaderMap::new();
    match auth {
        McpAuth::None => {}
        // OAuth tokens are resolved earlier (in the action resolver, which has
        // the caller's owner identity + connection context) and injected
        // out-of-band via `McpTarget.auth_header`. Nothing to add from the
        // vault here — return empty and let the caller merge the bearer.
        McpAuth::OAuth { .. } => {}
        McpAuth::Bearer {
            secret_name,
            gateway,
            headers: secret_headers,
            ..
        } => {
            // secret_name must be resolved to Some before invocation; None here
            // is an internal bug (resolution should have caught it in actions.rs).
            let name = secret_name.as_deref().ok_or_else(|| {
                AppError::Internal("mcp bearer secret_name not resolved before invocation".into())
            })?;
            let value = fetch_secret(state, scope, name).await?;
            let header_value = HeaderValue::from_str(&format!("Bearer {value}")).map_err(|_| {
                AppError::BadRequest(format!(
                    "secret `{name}` contains characters not allowed in an HTTP header"
                ))
            })?;
            headers.insert(AUTHORIZATION, header_value);
            if let Some(gw) = gateway
                && let Some((key, platform)) = gateway_value(state, scope, gw, url).await?
            {
                let name = HeaderName::from_bytes(gw.header.as_bytes()).map_err(|_| {
                    AppError::Internal(format!("invalid MCP gateway header name `{}`", gw.header))
                })?;
                let value = HeaderValue::from_str(&key).map_err(|_| {
                    AppError::BadRequest(format!(
                        "the gateway key for `{}` contains characters not allowed in an HTTP header",
                        gw.header
                    ))
                })?;
                headers.insert(name, value);
                // The platform's own gateway behind Cloud Run IAM: its ID
                // token rides next to the key, never anywhere else. Fetch
                // failure fails the call — sending without it would only get
                // Google's 403.
                if let Some(cred) = platform
                    && let Some(token) =
                        crate::services::serverless_auth::header_value(&state.config, cred).await?
                {
                    let value = HeaderValue::from_str(&token).map_err(|_| {
                        AppError::Internal("the Cloud Run ID token is not a valid header".into())
                    })?;
                    headers.insert(
                        HeaderName::from_static(crate::services::serverless_auth::HEADER),
                        value,
                    );
                }
            }
            if let Some(tool) = tool {
                for h in secret_headers
                    .iter()
                    .filter(|h| h.tools.iter().any(|t| t == tool))
                {
                    if let Some((name, value)) = secret_header_value(scope, state, h).await? {
                        headers.insert(name, value);
                    }
                }
            }
        }
    }
    Ok(headers)
}

/// One resolved [`McpSecretHeader`]: its bound secret from the vault, as
/// raw bytes so a non-ASCII password survives (only control bytes are
/// refused). `None` when nothing is bound or the secret has gone missing —
/// a secret header is always optional. The value is never logged.
async fn secret_header_value(
    scope: &OrgScope,
    state: &AppState,
    h: &McpSecretHeader,
) -> Result<Option<(HeaderName, HeaderValue)>, AppError> {
    let Some(raw) = h.path.as_deref() else {
        return Ok(None);
    };
    let ParsedBinding::Qualified(path) = SecretPath::parse(raw) else {
        return Err(AppError::Internal(format!(
            "mcp secret header `{}` was not qualified before invocation",
            h.header
        )));
    };
    let Some(version) = scope.get_current_secret_value(&path).await? else {
        return Ok(None);
    };
    let key = state.config.keyring()?;
    let decrypted = crypto::decrypt(&key, &version.encrypted_value)?;
    let name = HeaderName::from_bytes(h.header.as_bytes()).map_err(|_| {
        AppError::Internal(format!("invalid MCP secret header name `{}`", h.header))
    })?;
    let mut value = HeaderValue::from_bytes(&decrypted).map_err(|_| {
        AppError::BadRequest(format!(
            "secret `{}` (sent as `{}`) contains characters not allowed in an HTTP header",
            path.name, h.header
        ))
    })?;
    value.set_sensitive(true);
    Ok(Some((name, value)))
}

/// The gateway key for a *resolved* [`McpGateway`] (see
/// `mcp_resolve::resolve_mcp_gateway`): the platform credential pinned to
/// `url`'s host when resolution admitted it (`gw.platform`), else its
/// qualified path from the vault. `Ok(None)` when an optional key has gone
/// missing since resolution. The platform credential comes back with the
/// key when it was the one used, for its Cloud Run IAM audience.
async fn gateway_value<'a>(
    state: &'a AppState,
    scope: &OrgScope,
    gw: &McpGateway,
    url: &str,
) -> Result<Option<(String, Option<&'a PlatformCredential>)>, AppError> {
    let ParsedBinding::Qualified(path) = SecretPath::parse(&gw.default_secret_name) else {
        return Err(AppError::Internal(format!(
            "mcp gateway secret `{}` was not qualified before invocation",
            gw.default_secret_name
        )));
    };
    // The platform's own gateway, admitted at resolution (`platform_gate`):
    // its key and nothing else. The host is re-checked here, for every send —
    // an approval resolved against the platform gateway and replayed after
    // the instance was repointed cannot carry the key out.
    if gw.platform.is_some() && path.ns == SecretNamespace::Org {
        if let Some(c) = state.config.platform_credential_pinned(&path.name, url) {
            return Ok(Some((c.value.clone(), Some(c))));
        }
    } else if !gw.platform_only
        && let Some(version) = scope.get_current_secret_value(&path).await?
    {
        let key = state.config.keyring()?;
        let decrypted = crypto::decrypt(&key, &version.encrypted_value)?;
        return String::from_utf8(decrypted)
            .map(|v| Some((v, None)))
            .map_err(|_| AppError::Internal("mcp gateway secret is not valid utf-8".into()));
    }
    if gw.optional {
        return Ok(None);
    }
    Err(AppError::CredentialMissing {
        service: None,
        secret_name: path.name.clone(),
        hint_url: Some(state.config.dashboard_url_for(&format!(
            "/secrets?name={}",
            urlencoding::encode(&path.name)
        ))),
    })
}

/// `name` is the secret path `resolve_effective_mcp` qualified under the
/// instance read rule; anything unqualified here is an internal bug.
async fn fetch_secret(state: &AppState, scope: &OrgScope, name: &str) -> Result<String, AppError> {
    let ParsedBinding::Qualified(path) = SecretPath::parse(name) else {
        return Err(AppError::Internal(format!(
            "mcp bearer secret `{name}` was not qualified before invocation"
        )));
    };
    let version = scope
        .get_current_secret_value(&path)
        .await?
        .ok_or_else(|| AppError::BadRequest(format!("secret `{}` not found", path.name)))?;
    let key = state.config.keyring()?;
    let decrypted = crypto::decrypt(&key, &version.encrypted_value)?;
    String::from_utf8(decrypted)
        .map_err(|_| AppError::Internal("mcp secret is not valid utf-8".into()))
}

#[cfg(test)]
mod tests {
    use reqwest::header::{AUTHORIZATION, HeaderValue};

    /// Bearer values that contain invalid header chars (control bytes, newlines)
    /// must be rejected at the HeaderValue boundary — otherwise they'd either
    /// panic or silently corrupt the outbound request.
    #[test]
    fn bearer_with_control_char_is_rejected_by_headervalue() {
        let bad = "Bearer abc\ndef";
        assert!(HeaderValue::from_str(bad).is_err());
    }

    #[test]
    fn bearer_with_plain_ascii_is_accepted() {
        let ok = HeaderValue::from_str("Bearer abcdef123").expect("valid header value");
        let mut h = reqwest::header::HeaderMap::new();
        h.insert(AUTHORIZATION, ok);
        assert_eq!(h.get(AUTHORIZATION).unwrap(), "Bearer abcdef123");
    }
}
