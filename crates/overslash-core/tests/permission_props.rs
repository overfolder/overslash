//! Property tests for "Allow & Remember" over values the agent chose.
//!
//! A permission key carries the agent's value verbatim, glob characters
//! included. The rule remembered from the narrowest suggested tier must mean
//! *this value*: it covers the call it was remembered from, and no call that
//! named a different value.

use std::collections::HashMap;

use overslash_core::permissions::{
    PermissionKey, ScopeValues, describe_pattern, key_covers, suggest_tiers,
};
use overslash_core::types::service::ScopeParams;
use proptest::prelude::*;

/// Shapes a scope can be authored in: one bare param, and a shared label.
fn scopes() -> Vec<(&'static str, &'static str, ScopeParams)> {
    vec![
        ("github", "create_pull_request", ScopeParams::from("repo")),
        (
            "email",
            "send",
            ScopeParams::parse_list(["to:recipient", "cc:recipient"]).unwrap(),
        ),
    ]
}

/// The keys one call mints, for a value on the scope's first param.
fn mint(scope: &ScopeParams, service: &str, action: &str, value: &str) -> Vec<String> {
    let param = scope.refs()[0].param.clone();
    let params = HashMap::from([(param, serde_json::Value::String(value.to_string()))]);
    PermissionKey::from_service_action(service, action, &ScopeValues::resolved(scope, &params))
        .into_iter()
        .map(|k| k.0)
        .collect()
}

/// What "Allow & Remember" writes from the narrowest tier.
fn narrowest_rule(keys: &[String]) -> Vec<String> {
    suggest_tiers(keys)
        .into_iter()
        .next()
        .expect("a scoped call always has a tier")
        .keys
}

/// Realistic values, punctuation-heavy ones built from every character with
/// meaning to the key grammar or the glob engine, and arbitrary strings.
fn value() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-z]{1,8}@[a-z]{1,8}\\.(com|org|io)",
        "[a-z]{1,8}/[a-z0-9_.-]{1,12}",
        "[*?\\[\\]{}!\\\\,/=@.a-c -]{0,10}",
        any::<String>(),
    ]
}

/// A second value: unrelated, or the first one nudged — the shape most likely
/// to slip through a half-escaped pattern.
fn other_value(first: String) -> impl Strategy<Value = String> {
    let f1 = first.clone();
    let f2 = first.clone();
    prop_oneof![
        value(),
        "[*?a\\[\\]{}!\\\\,/.-]{1,3}".prop_map(move |s| format!("{f1}{s}")),
        "[*?a\\[\\]{}!\\\\,/.-]{1,3}".prop_map(move |s| format!("{s}{f2}")),
        Just(first.chars().rev().collect::<String>()),
        Just(String::new()),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    /// Property 1: the remembered rule covers the call it came from.
    #[test]
    fn narrowest_rule_covers_its_own_request(v in value()) {
        for (service, action, scope) in scopes() {
            let keys = mint(&scope, service, action, &v);
            let rule = narrowest_rule(&keys);
            for key in &keys {
                prop_assert!(
                    rule.iter().any(|r| key_covers(r, key)),
                    "{rule:?} does not cover its own key {key}"
                );
            }
        }
    }

    /// Property 2: the remembered rule covers no other value.
    #[test]
    fn narrowest_rule_covers_no_other_value(
        (v, w) in value().prop_flat_map(|v| (Just(v.clone()), other_value(v)))
    ) {
        for (service, action, scope) in scopes() {
            let remembered = mint(&scope, service, action, &v);
            let other = mint(&scope, service, action, &w);
            // Two values that sanitize to the same key are the same grant.
            prop_assume!(remembered != other);
            let rule = narrowest_rule(&remembered);
            for key in &other {
                prop_assert!(
                    !rule.iter().any(|r| key_covers(r, key)),
                    "{rule:?} (from {v:?}) also covers {key} (from {w:?})"
                );
            }
        }
    }

    /// The rule never reads as a wildcard, and no backslash reaches the prose.
    #[test]
    fn narrowest_rule_describes_the_value_without_escapes(v in value()) {
        let (service, action, scope) = &scopes()[1];
        let keys = mint(scope, service, action, &v);
        let desc = describe_pattern(&narrowest_rule(&keys)[0]);
        prop_assert!(!desc.contains("any recipient"), "{desc}");
        if !v.contains('\\') {
            prop_assert!(!desc.contains('\\'), "{desc}");
        }
    }
}

/// The two rows of the bug report, pinned.
#[test]
fn a_remembered_star_or_bracket_means_that_character() {
    let (service, action, scope) = &scopes()[1];
    let star = narrowest_rule(&mint(scope, service, action, "*"));
    assert_eq!(star, vec![r"email:send:recipient=\*"]);
    assert!(key_covers(&star[0], "email:send:recipient=*"));
    assert!(!key_covers(
        &star[0],
        "email:send:recipient=jane@example.com"
    ));
    assert_eq!(describe_pattern(&star[0]), "Send on recipient *");

    let bracket = narrowest_rule(&mint(scope, service, action, "["));
    assert!(key_covers(&bracket[0], "email:send:recipient=["));
}
