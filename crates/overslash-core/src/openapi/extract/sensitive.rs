//! `x-overslash-sensitive`, the one extension whose safe fallback is `true`.

use serde_json::Value;

use crate::openapi::ext::Ext;
use crate::template_validation::ValidationIssue;

/// `x-overslash-sensitive` → whether the action needs a human even under an
/// auto-approving grant.
///
/// Sink-agnostic like [`super::parse_additional_properties`] — a warning at `info`, an
/// error on an action — but it fails the other way: a malformed value reads as
/// `Some(true)`. Relaxing argument validation is a grant, so that key falls
/// back to strict; *clearing* sensitivity is the grant here, so this one falls
/// back to sensitive. `None` means the key is absent.
pub(in crate::openapi) fn parse_sensitive(
    v: Option<&Value>,
    base: &str,
    issues: &mut Vec<ValidationIssue>,
) -> Option<bool> {
    let key = Ext::Sensitive.key();
    match v? {
        Value::Bool(b) => Some(*b),
        other => {
            issues.push(ValidationIssue::new(
                "openapi_invalid",
                format!("{key} must be a boolean (got {other})"),
                format!("{base}.{key}"),
            ));
            Some(true)
        }
    }
}
