//! Canonical JSON digests used to bind approvals and snapshots to exact content.

use serde::Serialize;
use sha2::{Digest, Sha256};

/// Serialize a value to canonical JSON (object keys sorted, no insignificant whitespace).
///
/// `serde_json::Value` objects are backed by a `BTreeMap` (the `preserve_order` feature is
/// not enabled anywhere in the workspace), so round-tripping through `Value` sorts keys.
pub fn canonical_json<T: Serialize>(value: &T) -> String {
    let v = serde_json::to_value(value).expect("serializable value");
    serde_json::to_string(&v).expect("value serializes")
}

/// SHA-256 hex digest of canonical JSON.
pub fn digest_of<T: Serialize>(value: &T) -> String {
    sha256_hex(canonical_json(value).as_bytes())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn digest_is_key_order_independent() {
        let a = json!({"b": 1, "a": {"y": 2, "x": 3}});
        let b = json!({"a": {"x": 3, "y": 2}, "b": 1});
        assert_eq!(digest_of(&a), digest_of(&b));
    }

    #[test]
    fn digest_changes_with_content() {
        assert_ne!(digest_of(&json!({"a": 1})), digest_of(&json!({"a": 2})));
    }
}
