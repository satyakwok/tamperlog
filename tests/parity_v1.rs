//! Epoch-0 parity with the TypeScript writer that defined format v1.
//! The fixtures and expected hashes were produced by that writer and are kept
//! byte-for-byte; any change here means existing chains stop verifying.

use serde_json::Value;
use tamperlog::KeyRing;
use tamperlog::canonical::{canonical_payload, payload_hash};
use tamperlog::record::{Event, seal};

fn load(name: &str) -> Vec<Value> {
    let path = format!(
        "{}/tests/fixtures/parity_v1/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn epoch0_matches_typescript_writer() {
    let fixtures = load("fixtures.json");
    let expected = load("expected.json");
    assert_eq!(fixtures.len(), expected.len());
    assert!(!fixtures.is_empty());
    for (f, e) in fixtures.iter().zip(&expected) {
        let name = f["name"].as_str().unwrap();
        assert_eq!(name, e["name"].as_str().unwrap());
        let canonical = canonical_payload(&f["payload"]).unwrap();
        assert_eq!(
            canonical,
            e["canonical"].as_str().unwrap(),
            "{name}: canonical"
        );
        assert_eq!(
            payload_hash(&canonical),
            e["payload_hash"].as_str().unwrap(),
            "{name}: payload_hash"
        );

        let meta = &f["meta"];
        let event = Event {
            chain_id: meta["workspaceId"].as_str().unwrap_or("").to_string(),
            event_type: meta["eventType"].as_str().unwrap().to_string(),
            actor_type: meta["actorType"].as_str().unwrap().to_string(),
            action: meta["action"].as_str().unwrap().to_string(),
            event_time: meta["eventTime"].as_str().unwrap().to_string(),
            payload: f["payload"].clone(),
        };
        let prev = f["previousHash"].as_str();
        let row_id = if prev.is_some() { 2 } else { 1 };
        let rec = seal(&event, row_id, prev, &KeyRing::new()).unwrap();
        assert_eq!(rec.key_epoch, 0);
        assert_eq!(
            rec.event_hash,
            e["event_hash"].as_str().unwrap(),
            "{name}: event_hash"
        );
    }
}
