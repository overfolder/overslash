//! Compile-time tests for `x-overslash-sensitive`: the `info` → action fold
//! (nearest wins, in both directions), the MCP and discovered-tool paths, and
//! the fail-closed reading of a malformed value.

use super::*;
use crate::openapi::{normalize_aliases, overlay_discovered_tools};
use serde_json::json;

fn compile(mut doc: serde_json::Value) -> (ServiceDefinition, Vec<ValidationIssue>) {
    normalize_aliases(&mut doc);
    compile_service(&doc).unwrap()
}

#[test]
fn sensitive_defaults_off_and_an_operation_can_set_it() {
    let (svc, warnings) = compile(json!({
        "openapi": "3.1.0",
        "info": {"title": "Mail", "key": "mail"},
        "servers": [{"url": "https://mail.example"}],
        "paths": {
            "/labels": {"get": {"operationId": "list_labels", "description": "labels"}},
            "/messages/{id}": {"get": {
                "operationId": "get_message", "description": "a message",
                "sensitive": true,
                "parameters": [{"name": "id", "in": "path", "required": true,
                                "schema": {"type": "string"}}]
            }}
        }
    }));
    assert!(warnings.is_empty(), "{warnings:?}");
    assert!(!svc.default_sensitive);
    assert!(!svc.actions["list_labels"].sensitive);
    assert!(svc.actions["get_message"].sensitive);
}

/// The `info` rung folds onto every action, and an action overrides it in
/// both directions — a metadata read can opt out of a service marked
/// sensitive as a whole.
#[test]
fn sensitive_folds_from_info_and_an_operation_can_opt_out() {
    let (svc, warnings) = compile(json!({
        "openapi": "3.1.0",
        "info": {"title": "Chat", "key": "chat", "sensitive": true},
        "servers": [{"url": "https://chat.example"}],
        "paths": {
            "/messages": {"get": {"operationId": "list_messages", "description": "msgs"}},
            "/status": {"get": {
                "operationId": "status", "description": "health", "sensitive": false
            }}
        }
    }));
    assert!(warnings.is_empty(), "{warnings:?}");
    assert!(svc.default_sensitive);
    assert!(svc.actions["list_messages"].sensitive);
    assert!(!svc.actions["status"].sensitive);
}

/// A malformed value fails *closed*: unlike `additional-properties`, where the
/// safe reading is `false`, here it is `true` — clearing sensitivity is what
/// removes a human, so a quoting mistake must not be able to do it.
#[test]
fn a_malformed_info_value_reads_as_sensitive_with_a_warning() {
    let (svc, warnings) = compile(json!({
        "openapi": "3.1.0",
        "info": {"title": "Chat", "key": "chat", "sensitive": "no"},
        "servers": [{"url": "https://chat.example"}],
        "paths": {
            "/messages": {"get": {"operationId": "list_messages", "description": "msgs"}}
        }
    }));
    assert!(
        warnings
            .iter()
            .any(|w| w.path == "info.x-overslash-sensitive"),
        "{warnings:?}"
    );
    assert!(svc.default_sensitive);
    assert!(svc.actions["list_messages"].sensitive);
}

#[test]
fn a_malformed_operation_value_is_an_error() {
    let mut doc = json!({
        "openapi": "3.1.0",
        "info": {"title": "Mail", "key": "mail"},
        "servers": [{"url": "https://mail.example"}],
        "paths": {
            "/messages": {"get": {
                "operationId": "list_messages", "description": "msgs", "sensitive": "yes"
            }}
        }
    });
    normalize_aliases(&mut doc);
    let errors = compile_service(&doc).unwrap_err();
    assert!(
        errors.iter().any(
            |e| e.path.ends_with("list_messages.get.x-overslash-sensitive")
                || e.path.contains("x-overslash-sensitive")
        ),
        "{errors:?}"
    );
}

/// MCP tools read it per tool, and a tool discovered at instance scope (one
/// the template never listed) inherits the service-wide default.
#[test]
fn mcp_tools_and_discovered_tools_take_the_service_default() {
    let (mut svc, warnings) = compile(json!({
        "openapi": "3.1.0",
        "info": {"title": "WA", "key": "wa", "sensitive": true},
        "x-overslash-runtime": "mcp",
        "x-overslash-mcp": {
            "url": "https://wa.example/mcp",
            "autodiscover": true,
            "tools": [
                {"name": "list_chats", "risk": "read"},
                {"name": "ping", "risk": "read", "sensitive": false}
            ]
        }
    }));
    assert!(
        warnings.iter().all(|w| !w.path.contains("sensitive")),
        "{warnings:?}"
    );
    assert!(svc.actions["list_chats"].sensitive);
    assert!(!svc.actions["ping"].sensitive);

    overlay_discovered_tools(
        &mut svc,
        &[json!({"name": "get_message", "input_schema": {"type": "object"}})],
    );
    assert!(svc.actions["get_message"].sensitive);
}
