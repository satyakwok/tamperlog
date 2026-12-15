//! Canonical encoding, format v1.
//!
//! v1 is the byte format of the TypeScript writer this crate was extracted
//! from, kept so that existing chains keep verifying. It is defined as:
//!
//! 1. **Canonical JSON.** A `null` payload becomes `{}`. Object members are
//!    sorted by key (byte order), recursively; arrays keep their order. Output
//!    has no whitespace. Strings use JSON escaping as produced by
//!    `JSON.stringify` (`"`, `\`, control characters escaped, other characters
//!    literal UTF-8).
//! 2. **Restrictions** that keep Rust and JavaScript byte-identical: no
//!    floating-point numbers, integers within `+-(2^53 - 1)`, object keys ASCII
//!    only (JavaScript sorts keys by UTF-16 units, Rust by bytes; they agree on
//!    ASCII). Payloads that break these rules are rejected, not silently changed.
//! 3. `payload_hash = lowercase_hex(SHA-256(canonical_bytes))`.
//!
//! Verification hashes the stored canonical text as is, so how a writer
//! prepared the payload is not part of the format. By default the payload is
//! stored exactly as given. **Redaction is an opt-in writer policy**
//! (feature `redact`, `EventBuilder::redact_secrets`): it applies the rules
//! of the original TypeScript writer before canonicalization. Those rules are
//! broad and match inside words (a key containing `token` or `cookie`, a value
//! containing `sk-` followed by 8 letters or digits), so they also hide
//! harmless values such as `tokens_used`.
//!
//! The event hash input is described in [`crate::keys`].

use crate::error::Error;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Largest integer magnitude that JavaScript represents exactly.
pub(crate) const MAX_SAFE_INTEGER: i64 = (1 << 53) - 1;
/// Deepest nesting of arrays and objects accepted in a payload.
pub(crate) const MAX_DEPTH: usize = 128;
/// Upper bound on the canonical payload size, in bytes.
pub(crate) const MAX_CANONICAL_BYTES: usize = 1 << 20;

/// Check nesting depth without recursion, so hostile values cannot overflow
/// the stack before they are rejected.
fn check_depth(value: &Value) -> Result<(), Error> {
    let mut stack = vec![(value, 0_usize)];
    while let Some((v, d)) = stack.pop() {
        let children: Box<dyn Iterator<Item = &Value>> = match v {
            Value::Array(a) => Box::new(a.iter()),
            Value::Object(o) => Box::new(o.values()),
            _ => continue,
        };
        if d + 1 > MAX_DEPTH {
            return Err(Error::encoding(format!(
                "payload nesting exceeds {MAX_DEPTH} levels"
            )));
        }
        stack.extend(children.map(|c| (c, d + 1)));
    }
    Ok(())
}

/// Encode a value as v1 canonical JSON, enforcing the restrictions in step 2.
pub(crate) fn to_canonical(value: &Value) -> Result<String, Error> {
    check_depth(value)?;
    let mut out = String::new();
    write_value(value, &mut out)?;
    if out.len() > MAX_CANONICAL_BYTES {
        return Err(Error::encoding(format!(
            "canonical payload is {} bytes, limit is {MAX_CANONICAL_BYTES}",
            out.len()
        )));
    }
    Ok(out)
}

/// Full v1 pipeline for a payload: null to `{}`, optional redaction,
/// canonicalize. `redact` is only ever true with the `redact` feature.
pub(crate) fn canonical_payload(payload: &Value, redact: bool) -> Result<String, Error> {
    check_depth(payload)?;
    let base = if payload.is_null() {
        Value::Object(serde_json::Map::new())
    } else {
        payload.clone()
    };
    #[cfg(feature = "redact")]
    if redact {
        return to_canonical(&redaction::redact(&base));
    }
    #[cfg(not(feature = "redact"))]
    let _ = redact;
    to_canonical(&base)
}

/// `lowercase_hex(SHA-256(bytes))`.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// The v1 payload hash of a canonical payload string.
pub(crate) fn payload_hash(canonical: &str) -> String {
    sha256_hex(canonical.as_bytes())
}

fn write_value(value: &Value, out: &mut String) -> Result<(), Error> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            let i = if let Some(i) = n.as_i64() {
                i
            } else if let Some(u) = n.as_u64() {
                i64::try_from(u).unwrap_or(i64::MAX)
            } else {
                return Err(Error::encoding(
                    "floating-point numbers are not allowed in v1 payloads",
                ));
            };
            if !(-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&i) {
                return Err(Error::encoding(format!(
                    "integer {n} is outside +-(2^53 - 1)"
                )));
            }
            out.push_str(&i.to_string());
        }
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            if let Some(bad) = keys.iter().find(|k| !k.is_ascii()) {
                return Err(Error::encoding(format!(
                    "object key {bad:?} is not ASCII (not allowed in v1)"
                )));
            }
            keys.sort_unstable();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_value(&map[k.as_str()], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// JSON string escaping identical to `JSON.stringify` for well-formed strings.
fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// The v1 redaction rules of the original TypeScript writer (opt-in).
#[cfg(feature = "redact")]
pub(crate) mod redaction {
    use regex::Regex;
    use serde_json::Value;
    use std::sync::OnceLock;

    /// Keys whose values are redacted (case-insensitive, unanchored).
    pub(crate) const SECRET_KEY_PATTERN: &str = r"(?i)(api[_-]?key|secret|token|password|authorization|bearer|cookie|private[_-]?key|mnemonic|seed[_-]?phrase)";
    /// String values that are redacted (unanchored).
    pub(crate) const SECRET_VALUE_PATTERN: &str =
        r"(sk-[A-Za-z0-9]{8,}|[0-9]{6,}:AA[0-9A-Za-z_-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY)";
    /// Replacement string for redacted values.
    pub(crate) const REDACTED: &str = "[REDACTED]";

    fn key_re() -> &'static Regex {
        static R: OnceLock<Regex> = OnceLock::new();
        R.get_or_init(|| Regex::new(SECRET_KEY_PATTERN).expect("static pattern compiles"))
    }

    fn value_re() -> &'static Regex {
        static R: OnceLock<Regex> = OnceLock::new();
        R.get_or_init(|| Regex::new(SECRET_VALUE_PATTERN).expect("static pattern compiles"))
    }

    /// Apply v1 redaction (step 1) and return the redacted copy. Recursive: call
    /// it only on values that passed the depth check (as `canonical_payload`
    /// does).
    pub(crate) fn redact(value: &Value) -> Value {
        match value {
            Value::String(s) if value_re().is_match(s) => Value::String(REDACTED.to_string()),
            Value::Array(items) => Value::Array(items.iter().map(redact).collect()),
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(k, v)| {
                        let v = if key_re().is_match(k) {
                            Value::String(REDACTED.to_string())
                        } else {
                            redact(v)
                        };
                        (k.clone(), v)
                    })
                    .collect(),
            ),
            other => other.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn default_stores_payload_exactly() {
        let v = serde_json::json!({
            "token": "SRX",
            "tokens_used": 1500,
            "cookie_consent": "accepted",
            "plan": "risk-assessment",
            "job": "task-migration2026",
            "password": "x"
        });
        assert_eq!(
            super::canonical_payload(&v, false).unwrap(),
            r#"{"cookie_consent":"accepted","job":"task-migration2026","password":"x","plan":"risk-assessment","token":"SRX","tokens_used":1500}"#
        );
    }

    #[cfg(feature = "redact")]
    #[test]
    fn opt_in_applies_v1_rules() {
        let v = serde_json::json!({ "b": 1, "a": { "password": "x" }, "tokens_used": 1500, "plan": "risk-assessment" });
        assert_eq!(
            super::canonical_payload(&v, true).unwrap(),
            r#"{"a":{"password":"[REDACTED]"},"b":1,"plan":"[REDACTED]","tokens_used":"[REDACTED]"}"#
        );
    }

    use super::*;
    use serde_json::json;

    #[test]
    fn sorts_keys_recursively_and_keeps_array_order() {
        let v = json!({"b": [3, 1], "a": {"z": 1, "y": null}});
        assert_eq!(
            to_canonical(&v).unwrap(),
            r#"{"a":{"y":null,"z":1},"b":[3,1]}"#
        );
    }

    #[test]
    fn null_payload_is_empty_object() {
        assert_eq!(canonical_payload(&Value::Null, false).unwrap(), "{}");
    }

    #[cfg(feature = "redact")]
    #[test]
    fn redacts_keys_and_values() {
        let v = json!({"api_key": "x", "note": "has sk-ABCDEFGH12345678", "ok": "fine"});
        assert_eq!(
            canonical_payload(&v, true).unwrap(),
            r#"{"api_key":"[REDACTED]","note":"[REDACTED]","ok":"fine"}"#
        );
    }

    #[test]
    fn rejects_deep_nesting_without_recursing() {
        let nest = |depth: usize| {
            let mut v = json!(1);
            for _ in 0..depth {
                v = json!([v]);
            }
            v
        };
        assert!(canonical_payload(&nest(MAX_DEPTH), false).is_ok());
        assert!(canonical_payload(&nest(MAX_DEPTH + 1), false).is_err());
        assert!(to_canonical(&nest(1_000)).is_err());
    }

    #[test]
    fn rejects_floats_big_ints_and_non_ascii_keys() {
        assert!(to_canonical(&json!({"x": 1.5})).is_err());
        assert!(to_canonical(&json!({"x": 9_007_199_254_740_992_i64})).is_err());
        assert!(to_canonical(&json!({"caf\u{e9}": 1})).is_err());
        assert!(to_canonical(&json!({"x": 9_007_199_254_740_991_i64})).is_ok());
    }

    #[test]
    fn escapes_like_json_stringify() {
        let v = json!({"t": "a\"b\\c\nd\u{1}e caf\u{e9}"});
        assert_eq!(
            to_canonical(&v).unwrap(),
            "{\"t\":\"a\\\"b\\\\c\\nd\\u0001e caf\u{e9}\"}"
        );
    }
}
