//! Verification over hostile JSONL: never panics, and a chain that verifies
//! must really link (each row's prev_hash is the previous row's event_hash).
#![no_main]

use libfuzzer_sys::fuzz_target;
use tamperlog::jsonl::JsonlReader;
use tamperlog::{KeyRing, Record, Verdict, Verifier};

fuzz_target!(|data: &[u8]| {
    let keys = KeyRing::new().with_key(1, vec![7; 32]).unwrap();
    let rows: Vec<Record> = JsonlReader::<_, Record>::new(data).filter_map(Result::ok).collect();
    let chain = rows.first().map(|r| r.chain_id.clone()).unwrap_or_default();
    let verdict = Verifier::new(chain, keys)
        .verify(rows.iter().cloned().map(Ok::<_, std::convert::Infallible>))
        .unwrap();
    if let Verdict::Ok { checked, .. } = verdict {
        assert_eq!(checked as usize, rows.len());
        for w in rows.windows(2) {
            assert_eq!(w[1].prev_hash.as_deref(), Some(w[0].event_hash.as_str()));
            assert_eq!(w[1].row_id, w[0].row_id + 1);
        }
    }
});
