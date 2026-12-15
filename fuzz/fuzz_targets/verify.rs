//! Verification over hostile exports: never panics, and a chain that verifies
//! must really link (each row's prev_hash is the previous row's event_hash).
#![no_main]

use libfuzzer_sys::fuzz_target;
use tamperlog::{ExportReader, KeyRing, Record, Verdict, Verifier};

fuzz_target!(|data: &[u8]| {
    let keys = KeyRing::new().with_key(1, vec![7; 32]).unwrap();
    let Ok(reader) = ExportReader::new(data) else { return };
    let chain = reader.chain_id().clone();
    let rows: Vec<Record> = reader.filter_map(Result::ok).collect();
    let verdict = Verifier::new(chain, keys).verify(rows.iter().cloned());
    if let Verdict::Ok { checked, .. } = verdict {
        assert_eq!(checked as usize, rows.len());
        for w in rows.windows(2) {
            assert_eq!(w[1].prev_hash(), Some(w[0].event_hash()));
            assert_eq!(w[1].row_id(), w[0].row_id() + 1);
        }
    }
});
