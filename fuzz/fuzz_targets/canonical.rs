//! Canonical decode: any JSON value either encodes or is rejected; encoding is
//! stable (canonical(parse(canonical(x))) == canonical(x)) and never panics.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tamperlog::canonical::{canonical_payload, to_canonical};

fuzz_target!(|data: &[u8]| {
    if rejected_by_line_limits(data) {
        return;
    }
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) else { return };
    let Ok(c) = canonical_payload(&v) else { return };
    let back: serde_json::Value = serde_json::from_str(&c).expect("canonical output is JSON");
    let again = to_canonical(&back).expect("canonical output re-encodes");
    assert_eq!(c, again, "canonical encoding is not stable");
});

/// Same pre-parse limits the crate applies to JSONL lines, so deep nesting is
/// rejected before serde_json recurses.
fn rejected_by_line_limits(data: &[u8]) -> bool {
    tamperlog::jsonl::JsonlReader::<_, serde_json::Value>::new(data)
        .next()
        .is_some_and(|r| r.is_err())
        || data.contains(&b'\n')
}
