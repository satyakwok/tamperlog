//! tamperlog verification for the browser.
//!
//! [`verify`] takes the text of an export and of an anchors file and returns
//! the same JSON object as `tamperlog verify --json`. Everything runs in the
//! page: no file content leaves the machine.

#![forbid(unsafe_code)]

use tamperlog::{Anchor, ExportCheck, KeyRing, VerifyReport};
use wasm_bindgen::prelude::*;

/// Verify an export.
///
/// - `export_text`: the `tamperlog.export` file.
/// - `anchors_text`: the `tamperlog.anchors` file, or empty for none.
/// - `keys_spec`: `"1:<hex>,2:<hex>"`, or empty for none.
/// - `min_epoch`: the minimum key epoch, or `undefined` for the default.
///
/// Returns the `tamperlog verify --json` object as a string.
#[wasm_bindgen]
pub fn verify(
    export_text: &str,
    anchors_text: &str,
    keys_spec: &str,
    min_epoch: Option<u32>,
) -> String {
    report(export_text, anchors_text, keys_spec, min_epoch).to_json()
}

/// The library version.
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

fn report(
    export_text: &str,
    anchors_text: &str,
    keys_spec: &str,
    min_epoch: Option<u32>,
) -> VerifyReport {
    let keys = match KeyRing::parse(keys_spec) {
        Ok(k) => k,
        Err(e) => return VerifyReport::input_error(None, format!("keys: {e}")),
    };
    let mut check = ExportCheck::new(keys).input_name("export");
    if !anchors_text.trim().is_empty() {
        match Anchor::read(anchors_text.as_bytes()) {
            Ok(a) => check = check.anchors(a),
            Err(e) => return VerifyReport::input_error(None, format!("anchors: {e}")),
        }
    }
    if let Some(m) = min_epoch {
        check = check.min_epoch(m);
    }
    check.run(export_text.as_bytes())
}

#[cfg(test)]
mod tests {
    #[test]
    fn same_report_as_the_library() {
        let export = "{\"format\":\"tamperlog.export\",\"version\":1,\"chain_id\":\"c\"}\n";
        assert_eq!(
            super::verify(export, "", "", None),
            r#"{"result":"ok","exit_code":0,"chain_id":"c","checked":0,"last_hash":null}"#
        );
        assert!(super::verify(export, "", "1:00", None).contains("\"exit_code\":3"));
        assert!(super::verify(export, "junk", "", None).contains("\"exit_code\":3"));
    }
}
