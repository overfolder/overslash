//! Headers an MCP template sets itself: the names it may use, and its
//! per-tool secret headers (`x-overslash-mcp.auth.headers`).

use serde_json::Value;

use crate::template_validation::ValidationIssue;
use crate::types::{McpGateway, McpSecretHeader};

/// Headers a gateway key may not ride in: the bearer's own, the platform
/// gateway's Cloud Run IAM token (set only by Overslash), and the ones the
/// transport owns. Compared lowercased.
pub(super) const RESERVED_GATEWAY_HEADERS: &[&str] = &[
    "authorization",
    "x-serverless-authorization",
    "content-type",
    "content-length",
    "host",
    "accept",
    "connection",
    "transfer-encoding",
    "mcp-session-id",
    "mcp-protocol-version",
];

/// A header name an MCP template may set itself: an HTTP token, and not one
/// the bearer or the transport owns.
pub(super) fn header_name_error(header: &str, at: &str) -> Option<ValidationIssue> {
    let invalid = |msg: String| ValidationIssue::new("mcp_invalid", msg, at.to_string());
    let is_token = !header.is_empty()
        && header
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    if !is_token {
        return Some(invalid(format!("{at} must be a valid HTTP header name")));
    }
    if RESERVED_GATEWAY_HEADERS.contains(&header.to_ascii_lowercase().as_str()) {
        return Some(invalid(format!(
            "{at} `{header}` is reserved; the bearer or the transport owns it"
        )));
    }
    None
}

/// `x-overslash-mcp.auth.headers` → [`McpSecretHeader`]s. Whether each
/// `secret` names a declared slot is checked by the compiler, which sees
/// `components.x-overslash-secrets`.
pub(super) fn parse_secret_headers(
    v: &Value,
    gateway: Option<&McpGateway>,
) -> Result<Vec<McpSecretHeader>, ValidationIssue> {
    let path = "x-overslash-mcp.auth.headers";
    let invalid = |msg: String, at: String| ValidationIssue::new("mcp_invalid", msg, at);
    let Value::Array(items) = v else {
        return Err(invalid(format!("{path} must be a list"), path.into()));
    };
    let mut out: Vec<McpSecretHeader> = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let at = format!("{path}[{i}]");
        let Value::Object(h) = item else {
            return Err(invalid(format!("{at} must be an object"), at));
        };
        for key in h.keys() {
            if !matches!(key.as_str(), "header" | "secret" | "tools") {
                return Err(invalid(
                    format!("{at}.{key} is not a field of a secret header (header, secret, tools)"),
                    format!("{at}.{key}"),
                ));
            }
        }
        let header = h
            .get("header")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        if let Some(issue) = header_name_error(header, &format!("{at}.header")) {
            return Err(issue);
        }
        let lower = header.to_ascii_lowercase();
        if gateway.is_some_and(|g| g.header.eq_ignore_ascii_case(header))
            || out.iter().any(|o| o.header.to_ascii_lowercase() == lower)
        {
            return Err(invalid(
                format!("{at}.header `{header}` is already sent by this template"),
                format!("{at}.header"),
            ));
        }
        let secret = h
            .get("secret")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        if secret.is_empty() {
            return Err(invalid(
                format!("{at}.secret must name a `components.x-overslash-secrets` slot"),
                format!("{at}.secret"),
            ));
        }
        let tools: Vec<String> = match h.get("tools") {
            Some(Value::Array(ts)) if !ts.is_empty() => {
                let mut tools = Vec::with_capacity(ts.len());
                for t in ts {
                    match t.as_str().map(str::trim) {
                        Some(t) if !t.is_empty() => tools.push(t.to_string()),
                        _ => {
                            return Err(invalid(
                                format!("{at}.tools must be a list of tool names"),
                                format!("{at}.tools"),
                            ));
                        }
                    }
                }
                tools
            }
            _ => {
                // Never "every tool": a credential goes only where a tool
                // that needs it is named.
                return Err(invalid(
                    format!("{at}.tools must list the tools the header is sent on"),
                    format!("{at}.tools"),
                ));
            }
        };
        out.push(McpSecretHeader {
            header: header.to_string(),
            secret: secret.to_string(),
            tools,
            path: None,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::types::McpSpec;

    fn spec(auth: Value) -> Result<McpSpec, Vec<ValidationIssue>> {
        let root = json!({ "x-overslash-mcp": { "url": "https://gw.example/mcp", "auth": auth } });
        super::super::mcp::extract_mcp_spec(root.as_object().unwrap())
    }

    #[test]
    fn secret_headers_name_a_slot_and_their_tools() {
        let s = spec(json!({
            "kind": "bearer",
            "gateway": { "header": "X-Gateway-Key", "default_secret_name": "k" },
            "headers": [{
                "header": "X-Telegram-Password",
                "secret": "telegram_2fa_password",
                "tools": ["pairing_start", "pairing_complete"]
            }]
        }))
        .unwrap();
        assert_eq!(
            s.auth.secret_headers(),
            &[McpSecretHeader {
                header: "X-Telegram-Password".into(),
                secret: "telegram_2fa_password".into(),
                tools: vec!["pairing_start".into(), "pairing_complete".into()],
                path: None,
            }]
        );
    }

    #[test]
    fn secret_headers_are_refused_when_malformed() {
        let ok = json!({ "header": "X-Pw", "secret": "pw", "tools": ["t"] });
        for (bad, why) in [
            (json!("X-Pw"), "not a list"),
            (json!([{ "secret": "pw", "tools": ["t"] }]), "no header"),
            (
                json!([{ "header": "Authorization", "secret": "pw", "tools": ["t"] }]),
                "reserved",
            ),
            (
                json!([{ "header": "X-Gateway-Key", "secret": "pw", "tools": ["t"] }]),
                "gateway's",
            ),
            (json!([ok.clone(), ok.clone()]), "twice"),
            (json!([{ "header": "X-Pw", "tools": ["t"] }]), "no secret"),
            (json!([{ "header": "X-Pw", "secret": "pw" }]), "no tools"),
            (
                json!([{ "header": "X-Pw", "secret": "pw", "tools": [] }]),
                "empty tools",
            ),
            (
                json!([{ "header": "X-Pw", "secret": "pw", "tools": [1] }]),
                "tool not a name",
            ),
            (
                json!([{ "header": "X-Pw", "secret": "pw", "tools": ["t"], "path": "org/x" }]),
                "authored path",
            ),
        ] {
            let r = spec(json!({
                "kind": "bearer",
                "gateway": { "header": "X-Gateway-Key", "default_secret_name": "k" },
                "headers": bad,
            }));
            assert!(r.is_err(), "accepted: {why}");
        }
    }
}
