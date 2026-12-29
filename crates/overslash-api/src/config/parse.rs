//! Env-var parsing helpers behind [`Config::from_env`](super::Config::from_env).
//!
//! Each function takes the already-read raw value (or reads the env var
//! itself where the default depends on other vars) and is unit-tested
//! directly — which is why they stay `pub(super)` rather than private.

use super::*;
use overslash_env as env;

/// Parse the `PREVIEW_ORIGIN_ALLOWLIST` env var into a compiled regex.
/// Fail-closed: any error (empty string, invalid regex syntax) returns
/// None and the preview-handoff feature stays off. We also log the
/// failure so an operator who fat-fingers the regex notices instead of
/// silently disabling the feature.
///
/// Wraps the user pattern in `^(?:<pat>)$` so `is_match` does a
/// full-string match. Without this, an unanchored config like
/// `overslash\.vercel\.app` would let `overslash.vercel.app.attacker.com`
/// pass — the partial-match default would be a session-theft footgun.
/// Wrapping is idempotent for already-anchored patterns: `^foo$` becomes
/// `^(?:^foo$)$`, which the regex engine collapses to the same
/// language as `^foo$`.
pub(super) fn parse_preview_origin_allowlist(raw: Option<&str>) -> Option<regex::Regex> {
    let pattern = raw.map(str::trim).filter(|s| !s.is_empty())?;
    let anchored = format!("^(?:{pattern})$");
    match regex::Regex::new(&anchored) {
        Ok(re) => Some(re),
        Err(e) => {
            tracing::warn!(
                pattern = pattern,
                error = %e,
                "PREVIEW_ORIGIN_ALLOWLIST regex did not compile; preview handoff disabled",
            );
            None
        }
    }
}

pub(super) fn parse_connection_return_url_allowed_hosts(raw: Option<&str>) -> Vec<String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    // Lowercased because the callback lowercases the URL's `host_str()` before
    // comparing; a `Cloud.Example.COM` entry would otherwise never match.
    s.split(',')
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect()
}

/// A comma-separated list of provider keys, trimmed and lowercased. `none`
/// spells the empty list, since an empty variable reads as unset.
pub(super) fn parse_provider_keys(s: &str) -> Vec<String> {
    s.split(',')
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty() && k != "none")
        .collect()
}

/// Build the platform credential from its three env vars. All three must be
/// present and non-empty — a partial config (a host with no key, a key with no
/// host) is a misconfiguration that must not silently degrade into "inject
/// nowhere" or, worse, "inject everywhere".
pub(super) fn parse_platform_credential(
    secret_name: Option<&str>,
    host: Option<&str>,
    value: Option<&str>,
    template: &str,
    iam_audience: Option<&str>,
) -> Option<PlatformCredential> {
    let secret_name = secret_name.map(str::trim).filter(|s| !s.is_empty())?;
    let host = host.map(str::trim).filter(|s| !s.is_empty())?;
    let value = value.map(str::trim).filter(|s| !s.is_empty())?;
    Some(PlatformCredential {
        secret_name: secret_name.to_string(),
        host: host.to_ascii_lowercase(),
        value: value.to_string(),
        template: template.to_string(),
        iam_audience: iam_audience
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
    })
}

/// The shipped template a credential set serves when it names none with
/// `_TEMPLATE`: `email` for the unsuffixed triple (D39's overfwd key, which
/// predates the field), else the set's id lowercased (`WHATSAPP` →
/// `whatsapp`).
fn default_platform_template(id: &str) -> String {
    if id.is_empty() {
        "email".to_string()
    } else {
        id.to_ascii_lowercase()
    }
}

pub(super) const PLATFORM_GATEWAY_PREFIX: &str = "OVERSLASH_PLATFORM_GATEWAY_";

/// Every platform credential this deployment holds, from the environment.
///
/// Two spellings, both a complete triple of `SECRET_NAME` / `HOST` / `KEY`,
/// plus an optional `TEMPLATE` naming the shipped template the key serves
/// (see [`PlatformCredential::template`]; defaults below) and an optional
/// `IAM_AUDIENCE`, set when the gateway sits behind Cloud Run IAM (see
/// [`PlatformCredential::iam_audience`]):
/// - the original unsuffixed `OVERSLASH_PLATFORM_GATEWAY_{SECRET_NAME,HOST,KEY}`
///   (D39's overfwd key — existing deployments keep working untouched), and
/// - `OVERSLASH_PLATFORM_GATEWAY_<ID>_{SECRET_NAME,HOST,KEY}` for each further
///   hosted service, `<ID>` being any `[A-Z0-9_]+` label (`WHATSAPP`).
///
/// An incomplete set is skipped with a warning, as the single triple always
/// was. One secret name on two hosts is a boot failure: the lookup is by name,
/// so the second entry would be silently unreachable — or, worse, a reader
/// would assume it is reachable. The result is sorted by secret name so the
/// order never depends on the environment's iteration order.
pub(super) fn parse_platform_credentials(
    vars: impl IntoIterator<Item = (String, String)>,
) -> Vec<PlatformCredential> {
    use std::collections::BTreeMap;
    // id ("" for the unsuffixed triple) →
    // (secret_name, host, key, template, iam_audience)
    let mut sets: BTreeMap<String, [Option<String>; 5]> = BTreeMap::new();
    for (name, value) in vars {
        let Some(rest) = name.strip_prefix(PLATFORM_GATEWAY_PREFIX) else {
            continue;
        };
        let (id, field) = if let Some(id) = rest.strip_suffix("IAM_AUDIENCE") {
            (id, 4)
        } else if let Some(id) = rest.strip_suffix("SECRET_NAME") {
            (id, 0)
        } else if let Some(id) = rest.strip_suffix("HOST") {
            (id, 1)
        } else if let Some(id) = rest.strip_suffix("KEY") {
            (id, 2)
        } else if let Some(id) = rest.strip_suffix("TEMPLATE") {
            (id, 3)
        } else {
            continue;
        };
        // "" is the unsuffixed triple; anything else must end in the `_`
        // that separates it from the field (`WHATSAPP_` + `HOST`).
        let id = match id {
            "" => "",
            _ => match id.strip_suffix('_') {
                Some(id)
                    if !id.is_empty()
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') =>
                {
                    id
                }
                _ => continue,
            },
        };
        sets.entry(id.to_string()).or_default()[field] = Some(value);
    }

    let mut out: Vec<PlatformCredential> = Vec::new();
    for (id, [secret_name, host, key, template, iam_audience]) in sets {
        let template = template
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| default_platform_template(&id));
        let Some(cred) = parse_platform_credential(
            secret_name.as_deref(),
            host.as_deref(),
            key.as_deref(),
            &template,
            iam_audience.as_deref(),
        ) else {
            let label = if id.is_empty() {
                "OVERSLASH_PLATFORM_GATEWAY_*".to_string()
            } else {
                format!("OVERSLASH_PLATFORM_GATEWAY_{id}_*")
            };
            tracing::warn!(
                "{label} is incomplete (SECRET_NAME, HOST and KEY are all required); \
                 that platform credential is disabled"
            );
            continue;
        };
        if let Some(dup) = out.iter().find(|c| c.secret_name == cred.secret_name) {
            panic!(
                "platform credential `{}` is configured twice (hosts `{}` and `{}`); \
                 each secret name may be pinned to one host only",
                cred.secret_name, dup.host, cred.host
            );
        }
        out.push(cred);
    }
    out.sort_by(|a, b| a.secret_name.cmp(&b.secret_name));
    out
}

/// The instance's Google Directory service account, from exactly one of an
/// inline JSON key or a path to one. Panics — the boot-time failure — on both
/// set, an unreadable file, or a key that does not parse; the message never
/// includes key material.
pub(super) fn parse_google_directory(
    inline: Option<String>,
    file: Option<String>,
) -> GoogleDirectoryInstance {
    let inline = inline.filter(|s| !s.trim().is_empty());
    let file = file.filter(|s| !s.trim().is_empty());
    let json = match (inline, file) {
        (None, None) => return GoogleDirectoryInstance::default(),
        (Some(_), Some(_)) => panic!(
            "set only one of OVERSLASH_GOOGLE_DIRECTORY_SA_KEY and \
             OVERSLASH_GOOGLE_DIRECTORY_SA_KEY_FILE"
        ),
        (Some(json), None) => json,
        (None, Some(path)) => std::fs::read_to_string(path.trim()).unwrap_or_else(|e| {
            panic!("OVERSLASH_GOOGLE_DIRECTORY_SA_KEY_FILE: cannot read {path:?} ({e})")
        }),
    };
    let key = crate::services::google_directory::ServiceAccountKey::parse(&json)
        .unwrap_or_else(|e| panic!("Google Directory service account key: {e}"));
    GoogleDirectoryInstance {
        service_account: Some(key),
    }
}

pub(super) fn parse_service_base_overrides(raw: Option<&str>) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Some(s) = raw.filter(|s| !s.trim().is_empty()) else {
        return out;
    };
    for entry in s.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let Some((k, v)) = entry.split_once('=') else {
            continue;
        };
        let host = k.trim();
        let base = v.trim();
        if host.is_empty() || base.is_empty() {
            continue;
        }
        out.insert(host.to_string(), base.to_string());
    }
    out
}

/// Whether a `OVERSLASH_SERVICE_BASE_OVERRIDES` target is one this deployment
/// could dial anyway.
///
/// Mirrors the SSRF guard so a production deploy can leave the variable set
/// harmlessly: a target the guard would refuse is silently dropped here rather
/// than rewriting a host into a request that then fails at the transport.
///
/// Loopback, or inside a range the operator listed in
/// `OVERSLASH_SSRF_ALLOWED_CIDRS` — the same allow-list
/// [`crate::services::ssrf_guard`] consults, and the only way past the
/// deny-list there. A hostname target resolves to `false`: this check is
/// synchronous and a name is not an address, and the guard will make the real
/// decision at call time either way.
pub(super) fn ssrf_allowed_for(base_url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(base_url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if matches!(host, "localhost" | "127.0.0.1" | "::1") {
        return true;
    }
    // `host_str` brackets an IPv6 literal; `Host` hands back the bare form.
    let ip = match parsed.host() {
        Some(url::Host::Ipv4(v4)) => std::net::IpAddr::V4(v4),
        Some(url::Host::Ipv6(v6)) => std::net::IpAddr::V6(v6),
        _ => return false,
    };
    if ip.is_loopback() {
        return true;
    }
    let allowed = env::optional("OVERSLASH_SSRF_ALLOWED_CIDRS")
        .map(|raw| crate::services::ssrf_guard::parse_allowed_cidrs(&raw))
        .unwrap_or_default();
    allowed.iter().any(|net| net.contains(&ip))
}

/// Build the default `public_url` from the bind host/port. We map
/// wildcard binds (`0.0.0.0`, `::`) to `localhost` because the public URL
/// is meant to be reachable from a browser — `http://0.0.0.0:8080` is not
/// a valid origin to advertise. Raw IPv6 literals (e.g. `::1`,
/// `2001:db8::1`) are wrapped in brackets per RFC 3986 so the resulting
/// URL parses cleanly. Set `PUBLIC_URL` explicitly for production
/// deployments behind a reverse proxy.
/// Parse `SECRETS_ENCRYPTION_KEY_ACTIVE_ID` from the env. Defaults to `1`
/// when unset. **Panics** if set to a value that doesn't parse as a `u8`
/// (e.g. `256`, `0x02`, `two`) — silently folding such typos back to the
/// default `1` would re-tag fresh writes with the historical key id while
/// the active slot holds new key bytes, so old blobs (tagged id=1, old
/// key) would stop decrypting at runtime. Better to surface the typo at
/// boot, in the same `from_env` panic-on-misconfig path the required env
/// vars use.
pub(super) fn secrets_encryption_key_active_id_from_env() -> u8 {
    env::parse_or_die("SECRETS_ENCRYPTION_KEY_ACTIVE_ID", 1)
}

/// Parse `SECRETS_ENCRYPTION_KEY_PREVIOUS_ID` from the env. Defaults to
/// `active_id - 1` (the only legal rotation shape) when unset. Same
/// fail-fast posture as the active-id helper.
pub(super) fn secrets_encryption_key_previous_id_from_env(active_id: u8) -> u8 {
    env::parse_or_die(
        "SECRETS_ENCRYPTION_KEY_PREVIOUS_ID",
        active_id.saturating_sub(1),
    )
}

pub fn default_public_url(host: &str, port: u16) -> String {
    let display: std::borrow::Cow<'_, str> = match host {
        "0.0.0.0" | "::" | "[::]" => "localhost".into(),
        h if h.starts_with('[') => h.into(),
        // An unbracketed colon means an IPv6 literal — bracket it so
        // `host:port` doesn't collide with the address's own colons.
        h if h.contains(':') => format!("[{h}]").into(),
        h => h.into(),
    };
    format!("http://{display}:{port}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::ENV_LOCK;

    #[test]
    fn default_public_url_maps_wildcard_hosts_to_localhost() {
        assert_eq!(default_public_url("0.0.0.0", 8080), "http://localhost:8080");
        assert_eq!(default_public_url("::", 3000), "http://localhost:3000");
        assert_eq!(default_public_url("[::]", 7676), "http://localhost:7676");
    }

    #[test]
    fn default_public_url_passes_through_explicit_hosts() {
        assert_eq!(
            default_public_url("127.0.0.1", 7676),
            "http://127.0.0.1:7676"
        );
        assert_eq!(
            default_public_url("api.example.com", 8080),
            "http://api.example.com:8080"
        );
    }

    #[test]
    fn default_public_url_brackets_raw_ipv6_literals() {
        // RFC 3986 requires IPv6 in URLs to be bracketed so the host's
        // colons can be told apart from the host:port colon.
        assert_eq!(default_public_url("::1", 8080), "http://[::1]:8080");
        assert_eq!(
            default_public_url("2001:db8::1", 8080),
            "http://[2001:db8::1]:8080"
        );
    }

    #[test]
    fn default_public_url_does_not_double_bracket_already_bracketed_ipv6() {
        assert_eq!(default_public_url("[::1]", 8080), "http://[::1]:8080");
        assert_eq!(
            default_public_url("[2001:db8::1]", 8080),
            "http://[2001:db8::1]:8080"
        );
    }

    #[test]
    fn parse_service_base_overrides_handles_multiple_entries() {
        let map = parse_service_base_overrides(Some(
            "api.github.com=http://127.0.0.1:9101,slack.com=http://127.0.0.1:9102",
        ));
        assert_eq!(
            map.get("api.github.com"),
            Some(&"http://127.0.0.1:9101".to_string())
        );
        assert_eq!(
            map.get("slack.com"),
            Some(&"http://127.0.0.1:9102".to_string())
        );
    }

    #[test]
    fn parse_service_base_overrides_skips_malformed_entries() {
        let map = parse_service_base_overrides(Some(
            "api.github.com=http://127.0.0.1:9101,bad-no-equals,=http://x,foo=",
        ));
        assert_eq!(map.len(), 1);
        assert!(map.contains_key("api.github.com"));
    }

    #[test]
    fn parse_provider_keys_trims_lowercases_and_spells_none() {
        assert_eq!(
            parse_provider_keys(" GitHub, okta ,"),
            vec!["github", "okta"]
        );
        assert!(parse_provider_keys("none").is_empty());
    }

    // ── connection_return_url_allowed_hosts ─────────────────────────────
    //
    // The OAuth callback uses this list as its fail-closed gate on whether
    // to honour a flow row's `return_url` (see
    // `routes/connections.rs::resolve_redirect_target`). An empty list
    // *disables* the redirect feature entirely. Parsing has to be
    // forgiving (operators set comma-separated env vars by hand) but never
    // silently widen the host set.

    #[test]
    fn parse_connection_return_url_hosts_handles_multiple_entries() {
        let hosts = parse_connection_return_url_allowed_hosts(Some(
            "cloud.overfolder.com,cloud-dev.overfolder.com,localhost",
        ));
        assert_eq!(
            hosts,
            vec![
                "cloud.overfolder.com".to_string(),
                "cloud-dev.overfolder.com".to_string(),
                "localhost".to_string(),
            ]
        );
    }

    #[test]
    fn parse_connection_return_url_hosts_lowercases_and_trims() {
        // The callback's allow-list check lowercases the URL's host_str()
        // before comparing — entries must come out of the parser in the
        // same shape or a `Cloud.Overfolder.COM` allow-list entry would
        // silently never match a `cloud.overfolder.com` host.
        let hosts =
            parse_connection_return_url_allowed_hosts(Some("  Cloud.Overfolder.COM ,  Localhost "));
        assert_eq!(
            hosts,
            vec!["cloud.overfolder.com".to_string(), "localhost".to_string()]
        );
    }

    #[test]
    fn parse_connection_return_url_hosts_empty_disables_feature() {
        // Empty / unset / whitespace-only all mean "the operator did not
        // opt in" and the callback path stays on the historical JSON
        // response. Important that none of these silently parse as a list
        // with an empty-string entry that could be matched by a bug.
        assert!(parse_connection_return_url_allowed_hosts(None).is_empty());
        assert!(parse_connection_return_url_allowed_hosts(Some("")).is_empty());
        assert!(parse_connection_return_url_allowed_hosts(Some("   ")).is_empty());
        assert!(parse_connection_return_url_allowed_hosts(Some(",,,")).is_empty());
    }

    #[test]
    fn parse_connection_return_url_hosts_skips_blank_entries() {
        // Operators occasionally leave a trailing comma or double-comma
        // in env-var syntax. Drop the empties; keep the rest.
        let hosts =
            parse_connection_return_url_allowed_hosts(Some(",cloud.overfolder.com, ,localhost,"));
        assert_eq!(
            hosts,
            vec!["cloud.overfolder.com".to_string(), "localhost".to_string()]
        );
    }

    #[test]
    fn from_env_loads_connection_return_url_hosts() {
        // The full `from_env` boot path. Exercises that the env-var name
        // is wired correctly and that the parser feeds Config without
        // mangling. We can't call `Config::from_env()` itself (it expects
        // DATABASE_URL / SECRETS_ENCRYPTION_KEY / SIGNING_KEY to be set
        // and panics otherwise), so the assertion mirrors the read-line
        // in `from_env`.
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            std::env::set_var(
                "OVERSLASH_CONNECTION_RETURN_URL_HOSTS",
                "cloud.overfolder.com,localhost",
            );
        }
        let hosts = parse_connection_return_url_allowed_hosts(
            env::optional("OVERSLASH_CONNECTION_RETURN_URL_HOSTS").as_deref(),
        );
        unsafe {
            std::env::remove_var("OVERSLASH_CONNECTION_RETURN_URL_HOSTS");
        }
        assert_eq!(
            hosts,
            vec!["cloud.overfolder.com".to_string(), "localhost".to_string()]
        );
    }

    #[test]
    fn from_env_unset_connection_return_url_hosts_disables_feature() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            std::env::remove_var("OVERSLASH_CONNECTION_RETURN_URL_HOSTS");
        }
        let hosts = parse_connection_return_url_allowed_hosts(
            env::optional("OVERSLASH_CONNECTION_RETURN_URL_HOSTS").as_deref(),
        );
        assert!(hosts.is_empty());
    }

    #[test]
    fn parse_preview_origin_allowlist_disabled_when_empty_or_invalid() {
        assert!(parse_preview_origin_allowlist(None).is_none());
        assert!(parse_preview_origin_allowlist(Some("")).is_none());
        assert!(parse_preview_origin_allowlist(Some("   ")).is_none());
        // Unbalanced group — regex compile fails, fall back to disabled.
        assert!(parse_preview_origin_allowlist(Some("(unbalanced")).is_none());
    }

    #[test]
    fn parse_preview_origin_allowlist_compiles_valid_pattern() {
        let re =
            parse_preview_origin_allowlist(Some(r"^https://overslash-[a-z0-9-]+\.vercel\.app$"))
                .expect("compiles");
        assert!(re.is_match("https://overslash-feat-x.vercel.app"));
        assert!(!re.is_match("https://attacker.example.com"));
    }

    #[test]
    fn parse_preview_origin_allowlist_full_string_matches_even_unanchored_input() {
        // An operator who forgets to anchor their regex must not create a
        // session-theft hole. Substring matches like "...vercel.app..."
        // could otherwise pass.
        let re = parse_preview_origin_allowlist(Some(r"https://allowed\.preview\.test"))
            .expect("compiles");
        assert!(re.is_match("https://allowed.preview.test"));
        assert!(
            !re.is_match("https://allowed.preview.test.attacker.com"),
            "unanchored pattern must not be exploitable via suffix injection"
        );
        assert!(
            !re.is_match("https://prefix.allowed.preview.test"),
            "unanchored pattern must not be exploitable via prefix injection"
        );
    }

    #[test]
    fn parse_preview_origin_allowlist_anchoring_is_idempotent() {
        // Already-anchored input must keep working — the wrapper is
        // `^(?:<pat>)$`, so `^foo$` becomes `^(?:^foo$)$` which is the
        // same language as `^foo$`.
        let re = parse_preview_origin_allowlist(Some(r"^foo$")).expect("compiles");
        assert!(re.is_match("foo"));
        assert!(!re.is_match("foofoo"));
        assert!(!re.is_match("xfoo"));
    }

    #[test]
    fn parse_preview_origin_allowlist_alternation_anchors_each_branch() {
        // `foo|bar` becomes `^(?:foo|bar)$` — both branches must be
        // full-string-matched, not just the first.
        let re = parse_preview_origin_allowlist(Some("foo|bar")).expect("compiles");
        assert!(re.is_match("foo"));
        assert!(re.is_match("bar"));
        assert!(!re.is_match("foobar"));
        assert!(!re.is_match("xfoo"));
        assert!(!re.is_match("barx"));
    }

    // ── env-var helpers ──────────────────────────────────────────────────

    #[test]
    fn previous_id_defaults_to_active_minus_one() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            std::env::remove_var("SECRETS_ENCRYPTION_KEY_ACTIVE_ID");
            std::env::remove_var("SECRETS_ENCRYPTION_KEY_PREVIOUS_ID");
        }
        assert_eq!(secrets_encryption_key_active_id_from_env(), 1);
        assert_eq!(
            secrets_encryption_key_previous_id_from_env(secrets_encryption_key_active_id_from_env()),
            0,
            "previous_id defaults to active_id - 1 (0 when active is 1)"
        );
    }

    #[test]
    fn active_id_reads_env_when_set() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            std::env::set_var("SECRETS_ENCRYPTION_KEY_ACTIVE_ID", "7");
        }
        assert_eq!(secrets_encryption_key_active_id_from_env(), 7);
        unsafe {
            std::env::remove_var("SECRETS_ENCRYPTION_KEY_ACTIVE_ID");
        }
    }

    #[test]
    fn previous_id_reads_env_when_set() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            std::env::set_var("SECRETS_ENCRYPTION_KEY_PREVIOUS_ID", "5");
        }
        assert_eq!(secrets_encryption_key_previous_id_from_env(8), 5);
        unsafe {
            std::env::remove_var("SECRETS_ENCRYPTION_KEY_PREVIOUS_ID");
        }
    }

    #[test]
    fn active_id_panics_on_unparseable_value() {
        // Silent fallback to 1 would be unsafe: typo'd `_ACTIVE_ID=256`
        // would re-tag new writes with the historical id while the
        // active slot holds new key bytes, breaking decryption of every
        // old blob. The helper must surface the typo.
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            std::env::set_var("SECRETS_ENCRYPTION_KEY_ACTIVE_ID", "256");
        }
        let panicked = std::panic::catch_unwind(secrets_encryption_key_active_id_from_env).is_err();
        unsafe {
            std::env::remove_var("SECRETS_ENCRYPTION_KEY_ACTIVE_ID");
        }
        assert!(panicked, "out-of-range u8 must panic at startup");
    }

    #[test]
    fn active_id_panics_on_non_numeric_value() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            std::env::set_var("SECRETS_ENCRYPTION_KEY_ACTIVE_ID", "not-a-number");
        }
        let panicked = std::panic::catch_unwind(secrets_encryption_key_active_id_from_env).is_err();
        unsafe {
            std::env::remove_var("SECRETS_ENCRYPTION_KEY_ACTIVE_ID");
        }
        assert!(panicked, "non-numeric value must panic at startup");
    }

    #[test]
    fn previous_id_panics_on_unparseable_value() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            std::env::set_var("SECRETS_ENCRYPTION_KEY_PREVIOUS_ID", "not-a-number");
        }
        let panicked =
            std::panic::catch_unwind(|| secrets_encryption_key_previous_id_from_env(2)).is_err();
        unsafe {
            std::env::remove_var("SECRETS_ENCRYPTION_KEY_PREVIOUS_ID");
        }
        assert!(panicked, "non-numeric previous_id must panic at startup");
    }

    #[test]
    fn empty_env_falls_back_to_default() {
        // Empty string is treated as "unset" — Cloud Run secret mounts
        // sometimes materialise unset vars as empty strings.
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            std::env::set_var("SECRETS_ENCRYPTION_KEY_ACTIVE_ID", "");
            std::env::set_var("SECRETS_ENCRYPTION_KEY_PREVIOUS_ID", "");
        }
        assert_eq!(secrets_encryption_key_active_id_from_env(), 1);
        assert_eq!(secrets_encryption_key_previous_id_from_env(3), 2);
        unsafe {
            std::env::remove_var("SECRETS_ENCRYPTION_KEY_ACTIVE_ID");
            std::env::remove_var("SECRETS_ENCRYPTION_KEY_PREVIOUS_ID");
        }
    }
}

#[cfg(test)]
mod google_directory_tests {
    use super::parse_google_directory;
    use overslash_fakes::google_directory::service_account_json;

    #[test]
    fn unset_means_the_feature_is_off() {
        assert!(parse_google_directory(None, None).service_account.is_none());
        assert!(
            parse_google_directory(Some("  ".into()), Some(String::new()))
                .service_account
                .is_none()
        );
    }

    #[test]
    fn an_inline_key_is_parsed() {
        let key = parse_google_directory(
            Some(service_account_json("sa@p.iam.gserviceaccount.com")),
            None,
        )
        .service_account
        .unwrap();
        assert_eq!(key.client_email, "sa@p.iam.gserviceaccount.com");
        assert_eq!(key.client_id, "109876543210");
    }

    #[test]
    fn a_key_file_is_read() {
        let path = std::env::temp_dir().join(format!("gdir-key-{}.json", uuid::Uuid::new_v4()));
        std::fs::write(
            &path,
            service_account_json("file@p.iam.gserviceaccount.com"),
        )
        .unwrap();
        let key = parse_google_directory(None, Some(path.display().to_string()))
            .service_account
            .unwrap();
        std::fs::remove_file(&path).ok();
        assert_eq!(key.client_email, "file@p.iam.gserviceaccount.com");
    }

    #[test]
    #[should_panic(expected = "set only one of")]
    fn both_set_is_a_boot_failure() {
        parse_google_directory(Some("{}".into()), Some("/x.json".into()));
    }

    #[test]
    #[should_panic(expected = "cannot read")]
    fn an_unreadable_file_is_a_boot_failure() {
        parse_google_directory(None, Some("/definitely/not/here.json".into()));
    }

    /// A bad key stops boot, and the panic never echoes key material.
    #[test]
    fn a_malformed_key_is_a_boot_failure_without_leaking_it() {
        let err = std::panic::catch_unwind(|| {
            parse_google_directory(
                Some(r#"{"type":"service_account","private_key":"SECRET-MATERIAL"}"#.into()),
                None,
            )
        })
        .unwrap_err();
        let msg = err.downcast_ref::<String>().cloned().unwrap_or_default();
        assert!(
            msg.contains("Google Directory service account key"),
            "{msg}"
        );
        assert!(!msg.contains("SECRET-MATERIAL"), "{msg}");
    }
}
