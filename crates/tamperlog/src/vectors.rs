//! Frozen hash format v1.
//!
//! `tests/vectors/v1_*.json` pin the canonical payload, payload hash, hash
//! input and event hash for epoch 0 (SHA-256) and keyed epochs (HMAC-SHA256).
//! `tests/vectors/parity_ts_*.json` were produced by the TypeScript writer
//! that defined format v1. Both are checked in and must never change: a
//! failure here means existing chains would stop verifying.
//!
//! Redaction is an opt-in writer policy, not part of the format. The vectors
//! that exercise it (`"redact": true` in `v1_inputs.json`, every vector of the
//! TypeScript writer, which always redacted) seal with `redact_secrets` and
//! run with the `redact` feature. The others also run without it.

use crate::ids::{Action, Actor, ChainId, EventTime, EventType};
use crate::keys::KeyRing;
use crate::record::{Event, Record, seal_at};
use serde_json::{Value, json};

fn load(name: &str) -> Vec<Value> {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn seal_vector(v: &Value, chain_key: &str, actor_key: &str, redact: bool) -> Record {
    let s = |k: &str| v[k].as_str().unwrap_or("").to_string();
    let meta = |k: &str| {
        v.get("meta")
            .map_or_else(|| s(k), |m| m[k].as_str().unwrap_or("").to_string())
    };
    let event = Event::builder(
        ChainId::new(meta(chain_key)).unwrap(),
        EventType::new(meta(if v.get("meta").is_some() {
            "eventType"
        } else {
            "event_type"
        }))
        .unwrap(),
    )
    .actor(Actor::new(meta(actor_key)).unwrap())
    .action(Action::new(meta("action")).unwrap())
    .time(
        EventTime::new(meta(if v.get("meta").is_some() {
            "eventTime"
        } else {
            "event_time"
        }))
        .unwrap(),
    )
    .payload(v["payload"].clone())
    .build()
    .unwrap();
    let event = Event { redact, ..event };
    let keys = match (
        v.get("key_epoch").and_then(Value::as_u64),
        v.get("key_hex").and_then(Value::as_str),
    ) {
        (Some(e), Some(hex)) if e > 0 => KeyRing::new()
            .with_key(e as u32, hex::decode(hex).unwrap())
            .unwrap(),
        _ => KeyRing::new(),
    };
    let prev = v
        .get("prev_hash")
        .or_else(|| v.get("previousHash"))
        .and_then(Value::as_str);
    let row_id = if prev.is_some() { 2 } else { 1 };
    seal_at(&event, row_id, prev, &keys).unwrap()
}

fn outputs(r: &Record) -> Value {
    json!({
        "payload_json": r.payload_canonical,
        "payload_hash": r.payload_hash,
        "hash_input": r.hash_input(),
        "event_hash": r.event_hash,
        "key_epoch": r.key_epoch,
    })
}

#[test]
fn v1_vectors_are_frozen() {
    let inputs = load("v1_inputs.json");
    let expected = load("v1_expected.json");
    assert_eq!(inputs.len(), expected.len());
    for (input, want) in inputs.iter().zip(&expected) {
        let name = input["name"].as_str().unwrap();
        assert_eq!(want["name"], input["name"]);
        let redact = input["redact"].as_bool().unwrap_or(false);
        if redact && !cfg!(feature = "redact") {
            continue;
        }
        let mut got = outputs(&seal_vector(input, "chain_id", "actor", redact));
        got["name"] = json!(name);
        assert_eq!(&got, want, "vector {name}");
    }
}

#[test]
fn epoch0_matches_typescript_writer() {
    let inputs = load("parity_ts_inputs.json");
    let expected = load("parity_ts_expected.json");
    assert_eq!(inputs.len(), expected.len());
    assert!(!inputs.is_empty());
    for (input, want) in inputs.iter().zip(&expected) {
        let name = input["name"].as_str().unwrap();
        assert_eq!(want["name"], input["name"]);
        // The TypeScript writer always redacted. Without the feature, only
        // the vectors with nothing to redact can be checked.
        let redact = cfg!(feature = "redact");
        if !redact && name.contains("redact") {
            continue;
        }
        let r = seal_vector(input, "workspaceId", "actorType", redact);
        assert_eq!(r.key_epoch, 0);
        assert_eq!(
            r.payload_canonical,
            want["canonical"].as_str().unwrap(),
            "{name}: canonical"
        );
        assert_eq!(
            r.payload_hash,
            want["payload_hash"].as_str().unwrap(),
            "{name}: payload_hash"
        );
        assert_eq!(
            r.event_hash,
            want["event_hash"].as_str().unwrap(),
            "{name}: event_hash"
        );
    }
}
