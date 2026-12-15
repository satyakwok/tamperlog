//! Canonical encoding: any JSON payload either seals or is rejected, never
//! panics, and sealing is stable: re-sealing the canonical output gives the
//! same canonical text and payload hash.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tamperlog::{Action, Actor, ChainId, Event, EventTime, EventType, KeyRing, Record};

fn seal(payload: serde_json::Value) -> Option<Record> {
    let e = Event::builder(ChainId::new("f").unwrap(), EventType::new("f.z").unwrap())
        .actor(Actor::new("a").unwrap())
        .action(Action::new("b").unwrap())
        .time(EventTime::new("2026-01-01T00:00:00.000Z").unwrap())
        .payload(payload)
        .build()
        .ok()?;
    Record::seal(&e, None, &KeyRing::new()).ok()
}

fuzz_target!(|data: &[u8]| {
    // serde_json stops at 128 levels of nesting, so deep input cannot
    // overflow the stack here.
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) else { return };
    let Some(first) = seal(v) else { return };
    let back: serde_json::Value =
        serde_json::from_str(first.payload_json()).expect("canonical output is JSON");
    let again = seal(back).expect("canonical output re-seals");
    assert_eq!(first.payload_json(), again.payload_json(), "canonical encoding is not stable");
    assert_eq!(first.payload_hash(), again.payload_hash());
});
