//! Hostile files: exports and anchor lines must parse or fail, never panic.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tamperlog::{Anchor, ExportReader};

fuzz_target!(|data: &[u8]| {
    if let Ok(reader) = ExportReader::new(data) {
        for r in reader {
            let _ = r;
        }
    }
    for line in String::from_utf8_lossy(data).lines() {
        let _ = Anchor::from_json(line);
    }
});
