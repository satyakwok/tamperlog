//! The checks of `tamperlog verify`, as a library: one export in, one report
//! out, with the same exit code and `--json` output as the command.

use crate::anchor::Anchor;
use crate::ids::ChainId;
use crate::jsonl::ExportReader;
use crate::keys::KeyRing;
use crate::verify::{Verdict, Verifier};
use serde_json::{Map, Value, json};
use std::fmt;
use std::io::BufRead;

const EXIT_OK: u8 = 0;
const EXIT_EVIDENCE: u8 = 1;
const EXIT_UNKNOWN_EPOCH: u8 = 2;
const EXIT_INPUT: u8 = 3;

/// Verify one chain export the way `tamperlog verify` does: check the
/// expected chain id, that the anchors name this chain and do not conflict,
/// then every row.
///
/// ```
/// use tamperlog::{Action, Actor, Chain, ChainId, EventType, ExportCheck, KeyRing};
///
/// let keys = KeyRing::new().with_key(1, vec![7; 32])?;
/// let mut chain = Chain::new(ChainId::new("orders")?, keys.clone());
/// let e = chain.event(EventType::new("order.created")?)
///     .actor(Actor::new("user")?).action(Action::new("create")?).build()?;
/// chain.append(&e)?;
/// let mut export = Vec::new();
/// chain.export_jsonl(&mut export)?;
///
/// let report = ExportCheck::new(keys)
///     .anchors(vec![chain.anchor().unwrap()])
///     .run(export.as_slice());
/// assert_eq!(report.exit_code(), 0);
/// assert!(report.to_json().starts_with(r#"{"result":"ok","exit_code":0"#));
/// # Ok::<(), tamperlog::Error>(())
/// ```
#[derive(Debug, Clone)]
#[must_use]
pub struct ExportCheck {
    keys: KeyRing,
    anchors: Vec<Anchor>,
    chain: Option<String>,
    min_epoch: Option<u32>,
    name: Option<String>,
}

impl ExportCheck {
    /// Check with `keys` and no anchors.
    pub fn new(keys: KeyRing) -> Self {
        ExportCheck {
            keys,
            anchors: Vec::new(),
            chain: None,
            min_epoch: None,
            name: None,
        }
    }

    /// A name for the input, such as its path, put in front of input error
    /// messages.
    pub fn input_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    fn label(&self, e: crate::Error) -> String {
        match &self.name {
            Some(n) => format!("{n}: {e}"),
            None => e.to_string(),
        }
    }

    /// Anchors to check against, for any chains. Without anchors, deleting
    /// the newest rows cannot be detected.
    pub fn anchors(mut self, anchors: Vec<Anchor>) -> Self {
        self.anchors = anchors;
        self
    }

    /// Fail unless the export is for this chain.
    pub fn expect_chain(mut self, chain: &ChainId) -> Self {
        self.chain = Some(chain.as_str().to_string());
        self
    }

    /// The minimum key epoch (see [`Verifier::min_epoch`]).
    pub fn min_epoch(mut self, epoch: u32) -> Self {
        self.min_epoch = Some(epoch);
        self
    }

    /// Read the export from `input` and verify it.
    pub fn run(mut self, input: impl BufRead) -> VerifyReport {
        let rows = match ExportReader::new(input) {
            Ok(r) => r,
            Err(e) => return VerifyReport::input_error(None, self.label(e)),
        };
        let chain_id = rows.chain_id().clone();
        let chain = chain_id.as_str().to_string();
        let some_chain = || Some(chain.clone());
        if let Some(expected) = &self.chain {
            if *expected != chain {
                return VerifyReport::evidence(
                    some_chain(),
                    "chain_id_mismatch",
                    format!("the export is for chain {chain:?}, not {expected:?}"),
                );
            }
        }
        if !self.anchors.is_empty() && !self.anchors.iter().any(|x| x.chain_id() == chain) {
            return VerifyReport::evidence(
                some_chain(),
                "no_anchor_for_chain",
                format!(
                    "none of the {} anchors names chain {chain:?}; the input may be a different chain",
                    self.anchors.len()
                ),
            );
        }
        let anchors = std::mem::take(&mut self.anchors);
        let keys = std::mem::take(&mut self.keys);
        let mut verifier = match Verifier::new(chain_id.clone(), keys).with_anchors(anchors) {
            Ok(v) => v,
            Err(e) => {
                return VerifyReport::evidence(
                    some_chain(),
                    "conflicting_anchors",
                    format!("anchors file: {e}"),
                );
            }
        };
        if let Some(m) = self.min_epoch {
            verifier = verifier.min_epoch(m);
        }
        match verifier.try_verify(rows) {
            Ok(v) => VerifyReport::for_verdict(&chain_id, &v),
            Err(e) => VerifyReport::input_error(Some(&chain), self.label(e)),
        }
    }
}

/// The result of a verification in the form of `tamperlog verify`: an exit
/// code, a stable JSON object ([`to_json`](Self::to_json)) and a line of text
/// for people (`Display`, not stable).
///
/// Exit codes: 0 intact, 1 tampering evidence, 2 unknown key epoch, 3 usage
/// or input error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    exit: u8,
    result: &'static str,
    chain_id: Option<String>,
    text: String,
    fields: Map<String, Value>,
}

impl VerifyReport {
    /// The report for a verdict on `chain`, as `PgStore::verify` or
    /// [`Verifier::verify`] return it.
    pub fn for_verdict(chain: &ChainId, verdict: &Verdict) -> Self {
        let (exit, result, fields) = match verdict {
            Verdict::Ok {
                checked, last_hash, ..
            } => (
                EXIT_OK,
                "ok",
                json!({ "checked": checked, "last_hash": last_hash }),
            ),
            Verdict::Broken { row_id, reason, .. } => (
                EXIT_EVIDENCE,
                "broken",
                json!({ "row_id": row_id, "reason": reason.code(), "message": reason.to_string() }),
            ),
            Verdict::TruncatedSinceAnchor { anchor, .. } => (
                EXIT_EVIDENCE,
                "truncated",
                json!({ "row_id": anchor.row_id(), "event_hash": anchor.event_hash() }),
            ),
            Verdict::KeyEpochUnknown { row_id, epoch, .. } => (
                EXIT_UNKNOWN_EPOCH,
                "key_epoch_unknown",
                json!({ "row_id": row_id, "epoch": epoch }),
            ),
        };
        VerifyReport {
            exit,
            result,
            chain_id: Some(chain.as_str().to_string()),
            text: verdict.to_string(),
            fields: into_map(fields),
        }
    }

    /// A usage or input error (exit code 3), such as an unreadable file or a
    /// bad key spec. `chain_id` is the export's chain if its header was read.
    pub fn input_error(chain_id: Option<&str>, message: impl Into<String>) -> Self {
        let message = message.into();
        VerifyReport {
            exit: EXIT_INPUT,
            result: "error",
            chain_id: chain_id.map(str::to_string),
            text: format!("error: {message}"),
            fields: into_map(json!({ "message": message })),
        }
    }

    fn evidence(chain_id: Option<String>, reason: &str, message: String) -> Self {
        VerifyReport {
            exit: EXIT_EVIDENCE,
            result: "broken",
            chain_id,
            text: format!("BROKEN: {message}"),
            fields: into_map(json!({ "reason": reason, "message": message })),
        }
    }

    /// 0 intact, 1 tampering evidence, 2 unknown key epoch, 3 usage or input
    /// error.
    pub fn exit_code(&self) -> u8 {
        self.exit
    }

    /// True only when the chain is intact (exit code 0).
    pub fn is_ok(&self) -> bool {
        self.exit == EXIT_OK
    }

    /// `ok`, `broken`, `truncated`, `key_epoch_unknown` or `error`.
    pub fn result(&self) -> &str {
        self.result
    }

    /// The stable one-line JSON object of `tamperlog verify --json`:
    /// `result`, `exit_code` and `chain_id` first, then the members of that
    /// result.
    pub fn to_json(&self) -> String {
        let head = [
            ("result", json!(self.result)),
            ("exit_code", json!(self.exit)),
            ("chain_id", json!(self.chain_id)),
        ];
        let members = head
            .iter()
            .map(|(k, v)| (*k, v))
            .chain(self.fields.iter().map(|(k, v)| (k.as_str(), v)))
            .map(|(k, v)| format!("{}:{v}", Value::from(k)))
            .collect::<Vec<_>>();
        format!("{{{}}}", members.join(","))
    }
}

impl fmt::Display for VerifyReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

fn into_map(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_and_mismatches() {
        let r = ExportCheck::new(KeyRing::new()).run("not json".as_bytes());
        assert_eq!(r.exit_code(), 3);
        assert_eq!(r.result(), "error");
        let export = "{\"format\":\"tamperlog.export\",\"version\":1,\"chain_id\":\"a\"}\n";
        let r = ExportCheck::new(KeyRing::new())
            .expect_chain(&ChainId::new("b").unwrap())
            .run(export.as_bytes());
        assert_eq!(r.exit_code(), 1);
        assert!(r.to_json().contains("\"reason\":\"chain_id_mismatch\""));
        let r = ExportCheck::new(KeyRing::new()).run(export.as_bytes());
        assert!(r.is_ok());
        assert_eq!(r.to_string(), "OK: 0 rows, last hash (none)");
        assert_eq!(
            VerifyReport::input_error(None, "x").to_json(),
            r#"{"result":"error","exit_code":3,"chain_id":null,"message":"x"}"#
        );
    }
}
