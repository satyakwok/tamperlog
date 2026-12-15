//! Hostile JSONL: records and anchors must parse or fail, never panic.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tamperlog::jsonl::JsonlReader;
use tamperlog::{Anchor, Record};

fuzz_target!(|data: &[u8]| {
    for r in JsonlReader::<_, Record>::new(data) {
        let _ = r;
    }
    for a in JsonlReader::<_, Anchor>::new(data) {
        let _ = a;
    }
});
