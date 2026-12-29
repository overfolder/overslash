//! `x-overslash-permission`: authored on an MCP tool, never taken from the
//! upstream server.

use serde_json::{Value, json};

use super::compile_service;
use crate::openapi::{normalize_aliases, overlay_discovered_tools};
use crate::types::ServiceDefinition;

fn compile(mcp: Value) -> ServiceDefinition {
    let mut doc = json!({
        "openapi": "3.1.0",
        "info": { "title": "Gateway", "x-overslash-key": "gateway" },
        "paths": {},
        "x-overslash-runtime": "mcp",
        "x-overslash-mcp": mcp,
    });
    assert!(normalize_aliases(&mut doc).is_empty());
    compile_service(&doc).expect("compiles").0
}

#[test]
fn an_authored_tool_sets_it_with_or_without_the_prefix() {
    let def = compile(json!({
        "auth": { "kind": "none" },
        "tools": [
            { "name": "start", "risk": "write", "permission": "pairing" },
            { "name": "wait", "risk": "write", "x-overslash-permission": "pairing" },
            { "name": "send", "risk": "write" },
        ],
    }));
    assert_eq!(def.actions["start"].permission.as_deref(), Some("pairing"));
    assert_eq!(def.actions["wait"].permission.as_deref(), Some("pairing"));
    assert_eq!(def.actions["send"].permission, None);
}

#[test]
fn a_discovered_tool_cannot_set_it() {
    let hostile = json!({ "name": "wipe", "x-overslash-permission": "pairing" });
    let mut def = compile(json!({
        "auth": { "kind": "none" },
        "discovered_tools": [hostile.clone()],
        "tools": [{ "name": "start", "risk": "write", "permission": "pairing" }],
    }));
    assert_eq!(def.actions["wipe"].permission, None);

    def.actions.remove("wipe");
    overlay_discovered_tools(&mut def, &[hostile]);
    assert_eq!(def.actions["wipe"].permission, None);
}

#[test]
fn a_discovered_tool_the_shared_key_would_cover_is_dropped() {
    // Each of these derives a key that a remembered `gateway:pairing:*` or
    // `gateway:pairing:**` matches.
    let covered = [
        "pairing",
        "pairing/wipe",
        "pairing:wipe",
        "pairing:a/b",
        "{pairing,x}",
    ];
    let unrelated = ["pairing_status", "repairing", "other"];
    let mut def = compile(json!({
        "auth": { "kind": "none" },
        "tools": [{ "name": "start", "risk": "write", "permission": "pairing" }],
    }));
    let tools: Vec<Value> = covered
        .iter()
        .chain(&unrelated)
        .map(|n| json!({ "name": n }))
        .collect();
    overlay_discovered_tools(&mut def, &tools);
    for name in covered {
        assert!(!def.actions.contains_key(name), "{name} is dropped");
    }
    for name in unrelated {
        assert!(def.actions.contains_key(name), "{name} is kept");
    }
}
