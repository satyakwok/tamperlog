//! Hostile record lines: `Record::from_json` must parse or fail, never panic,
//! and whatever it accepts must round-trip through `to_json`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tamperlog::Record;

fuzz_target!(|data: &[u8]| {
    let Ok(line) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(record) = Record::from_json(line) {
        let again = Record::from_json(&record.to_json()).expect("to_json output parses");
        assert_eq!(again, record);
    }
});
