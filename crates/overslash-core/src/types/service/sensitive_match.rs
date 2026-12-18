//! Sensitivity for calls that name no action.
//!
//! The verb shape (`service` + `method` + `path`) and raw HTTP
//! (`service: "http"`) skip the action map, so an action's `sensitive` mark
//! would be a gate an agent can walk around by spelling the same request as
//! a verb. This module maps the request back onto the template's own HTTP
//! actions — for the sensitivity check only. Nothing else (risk, scope keys,
//! params) is taken from the match.
//!
//! Matching is deliberately loose, because a false match costs one extra
//! approval prompt while a missed match is a bypass:
//! - methods compare case-insensitively;
//! - path literals compare ASCII case-insensitively, after percent-decoding;
//! - empty segments (`//`, a trailing `/`) and the query string are ignored;
//! - a template matches the *tail* of the request path, so a base path an
//!   instance or org layer puts in front of the template's paths still
//!   matches;
//! - when several actions match, any sensitive one makes the call sensitive.

use super::{Runtime, ServiceDefinition};

impl ServiceDefinition {
    /// Whether an HTTP `method path` against this service, naming no action,
    /// is sensitive: the service is sensitive as a whole, or the request
    /// lands on one of its sensitive actions.
    ///
    /// `path` is the request path as sent upstream, optionally with a query.
    pub fn verb_is_sensitive(&self, method: &str, path: &str) -> bool {
        if self.default_sensitive {
            return true;
        }
        if self.runtime != Runtime::Http {
            return false;
        }
        let req = split_path(path);
        self.actions.values().any(|a| {
            a.sensitive
                && !a.path.is_empty()
                && a.method.eq_ignore_ascii_case(method)
                && template_matches_tail(&split_path(&a.path), &req)
        })
    }
}

/// Path segments, query and empty segments dropped, percent-decoded.
fn split_path(path: &str) -> Vec<String> {
    let path = path.split(['?', '#']).next().unwrap_or("");
    path.split('/')
        .filter(|s| !s.is_empty())
        .map(percent_decode)
        .collect()
}

/// Lossy `%XX` decoding. Invalid escapes stay as written; the result only
/// feeds a comparison, never a request.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push(h * 16 + l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

fn template_matches_tail(template: &[String], req: &[String]) -> bool {
    if template.is_empty() || template.len() > req.len() {
        return false;
    }
    let tail = &req[req.len() - template.len()..];
    template
        .iter()
        .zip(tail)
        .all(|(t, r)| segment_matches(t.as_bytes(), r.as_bytes()))
}

/// One template segment against one request segment. `{name}` matches one or
/// more characters; everything else is a case-insensitive literal. Handles
/// mixed segments such as `{id}:modify` or `messages:batchGet`.
fn segment_matches(t: &[u8], r: &[u8]) -> bool {
    match t.first() {
        None => r.is_empty(),
        Some(b'{') => {
            let Some(close) = t.iter().position(|&b| b == b'}') else {
                return literal_matches(t, r);
            };
            let rest = &t[close + 1..];
            (1..=r.len()).any(|n| segment_matches(rest, &r[n..]))
        }
        Some(_) => {
            let lit_end = t.iter().position(|&b| b == b'{').unwrap_or(t.len());
            let lit = &t[..lit_end];
            r.len() >= lit.len()
                && r[..lit.len()].eq_ignore_ascii_case(lit)
                && segment_matches(&t[lit_end..], &r[lit.len()..])
        }
    }
}

fn literal_matches(t: &[u8], r: &[u8]) -> bool {
    t.eq_ignore_ascii_case(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ServiceAction;

    fn svc(actions: &[(&str, &str, &str, bool)]) -> ServiceDefinition {
        let mut def = crate::registry::ServiceRegistry::with_builtins()
            .get(crate::registry::HTTP_PSEUDO_SERVICE)
            .cloned()
            .expect("http pseudo-service");
        def.key = "gmail".into();
        def.hosts = vec!["gmail.googleapis.com".into()];
        def.actions = actions
            .iter()
            .map(|(key, method, path, sensitive)| {
                (
                    key.to_string(),
                    ServiceAction {
                        method: method.to_string(),
                        path: path.to_string(),
                        sensitive: *sensitive,
                        ..Default::default()
                    },
                )
            })
            .collect();
        def
    }

    fn gmail() -> ServiceDefinition {
        svc(&[
            (
                "get_message",
                "GET",
                "/gmail/v1/users/{userId}/messages/{id}",
                true,
            ),
            (
                "list_labels",
                "GET",
                "/gmail/v1/users/{userId}/labels",
                false,
            ),
            (
                "send",
                "POST",
                "/gmail/v1/users/{userId}/messages/send",
                false,
            ),
            ("batch", "POST", "/v1/{name}:batchGet", true),
        ])
    }

    #[test]
    fn a_verb_on_a_sensitive_action_path_is_sensitive() {
        let s = gmail();
        assert!(s.verb_is_sensitive("GET", "/gmail/v1/users/me/messages/abc"));
        assert!(s.verb_is_sensitive("get", "/gmail/v1/users/me/messages/abc?format=full"));
        assert!(!s.verb_is_sensitive("GET", "/gmail/v1/users/me/labels"));
        assert!(!s.verb_is_sensitive("POST", "/gmail/v1/users/me/messages/abc"));
    }

    #[test]
    fn spelling_tricks_do_not_dodge_the_match() {
        let s = gmail();
        assert!(s.verb_is_sensitive("GET", "//gmail/v1/users/me/messages/abc/"));
        assert!(s.verb_is_sensitive("GET", "/GMAIL/v1/users/me/Messages/abc"));
        assert!(s.verb_is_sensitive("GET", "/gmail/v1/users/me/%6Dessages/abc"));
    }

    #[test]
    fn a_base_path_in_front_of_the_template_still_matches() {
        assert!(gmail().verb_is_sensitive("GET", "/proxy/gmail/v1/users/me/messages/abc"));
    }

    #[test]
    fn mixed_segments_match_around_the_placeholder() {
        let s = gmail();
        assert!(s.verb_is_sensitive("POST", "/v1/docs:batchGet"));
        assert!(!s.verb_is_sensitive("POST", "/v1/docs:batchSet"));
        assert!(!s.verb_is_sensitive("POST", "/v1/:batchGet"));
    }

    #[test]
    fn a_service_sensitive_as_a_whole_is_sensitive_for_any_path() {
        let mut s = svc(&[]);
        assert!(!s.verb_is_sensitive("GET", "/anything"));
        s.default_sensitive = true;
        assert!(s.verb_is_sensitive("GET", "/anything"));
    }
}
