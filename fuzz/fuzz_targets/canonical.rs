//! Canonical encoding: any JSON payload either seals or is rejected, never
//! panics, and sealing is stable: re-sealing the canonical output gives the
//! same canonical text and payload hash. Without redaction the payload is
//! stored exactly; with opt-in redaction, re-redacting changes nothing.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tamperlog::{Action, Actor, ChainId, Event, EventTime, EventType, KeyRing, Record};

fn seal(payload: serde_json::Value, redact: bool) -> Option<Record> {
    let mut b = Event::builder(ChainId::new("f").unwrap(), EventType::new("f.z").unwrap())
        .actor(Actor::new("a").unwrap())
        .action(Action::new("b").unwrap())
        .time(EventTime::new("2026-01-01T00:00:00.000Z").unwrap())
        .payload(payload);
    if redact {
        b = b.redact_secrets();
    }
    let e = b.build().ok()?;
    Record::seal(&e, None, &KeyRing::new()).ok()
}

fuzz_target!(|data: &[u8]| {
    // serde_json stops at 128 levels of nesting, so deep input cannot
    // overflow the stack here.
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) else { return };
    for redact in [false, true] {
        let Some(first) = seal(v.clone(), redact) else { continue };
        let back: serde_json::Value =
            serde_json::from_str(first.payload_json()).expect("canonical output is JSON");
        // A null payload is stored as {} by design.
        if !redact && !v.is_null() {
            assert_eq!(back, v, "default must store the payload exactly");
        }
        let again = seal(back, redact).expect("canonical output re-seals");
        assert_eq!(first.payload_json(), again.payload_json(), "encoding is not stable");
        assert_eq!(first.payload_hash(), again.payload_hash());
    }
});
