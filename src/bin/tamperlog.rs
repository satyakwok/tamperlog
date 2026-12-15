//! `tamperlog verify`: verify an exported chain offline, without a database.
//!
//! Exit codes (stable, see STABILITY.md): 0 intact, 1 tampering evidence,
//! 2 a key epoch is unknown, 3 usage or input error. `--json` output is
//! stable; the text output is for humans and may change.

#![forbid(unsafe_code)]

use serde_json::{Value, json};
use std::process::ExitCode;
use tamperlog::{Anchor, ExportReader, KeyRing, Verdict, Verifier};

const USAGE: &str = "usage: tamperlog verify --input <export.jsonl> [--anchors <anchors.jsonl>] \
[--key-env <VAR>] [--chain <id>] [--min-epoch <n>] [--json]

  --input      chain export (tamperlog.export version 1)
  --anchors    anchors file written by a FileSink (strongly recommended:
               without it, deleted rows at the end of the chain go unnoticed)
  --key-env    environment variable holding keys as \"1:<hex>,2:<hex>\"
  --chain      expected chain id; fails if the export is for another chain
  --min-epoch  reject rows with a lower key epoch; default 1 when keys are
               given (unkeyed rewrites fail), use 0 for legacy epoch-0 rows
  --json       print one JSON object (stable) instead of text (not stable)

  -h, --help   print this help
  --version    print the version

exit codes: 0 intact, 1 tampering evidence, 2 unknown key epoch, 3 usage or input error";

/// What the command line asks for, besides a verify run.
enum Request {
    Help,
    Version,
}

const EXIT_OK: u8 = 0;
const EXIT_EVIDENCE: u8 = 1;
const EXIT_UNKNOWN_EPOCH: u8 = 2;
const EXIT_INPUT: u8 = 3;

#[derive(Default)]
struct Args {
    input: String,
    anchors: Option<String>,
    key_env: Option<String>,
    chain: Option<String>,
    min_epoch: Option<u32>,
    json: bool,
}

fn parse_args(raw: Vec<String>) -> Result<Result<Args, Request>, String> {
    let mut it = raw.into_iter();
    match it.next().as_deref() {
        Some("verify") => {}
        Some("-h" | "--help") => return Ok(Err(Request::Help)),
        Some("--version" | "-V") => return Ok(Err(Request::Version)),
        None => return Err(String::new()),
        Some(other) => return Err(format!("unknown command {other:?}")),
    }
    let mut a = Args::default();
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "-h" | "--help" => return Ok(Err(Request::Help)),
            "--version" | "-V" => return Ok(Err(Request::Version)),
            "--json" => {
                a.json = true;
                continue;
            }
            "--input" | "--anchors" | "--key-env" | "--chain" | "--min-epoch" => {}
            other => return Err(format!("unknown flag {other:?}")),
        }
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--input" => a.input = value,
            "--anchors" => a.anchors = Some(value),
            "--key-env" => a.key_env = Some(value),
            "--chain" => a.chain = Some(value),
            "--min-epoch" => {
                a.min_epoch = Some(value.parse().map_err(|_| "--min-epoch must be a number")?);
            }
            _ => unreachable!("flag checked above"),
        }
    }
    if a.input.is_empty() {
        return Err("--input is required".into());
    }
    Ok(Ok(a))
}

/// The outcome of one run: what to print and how to exit.
struct Outcome {
    exit: u8,
    result: &'static str,
    chain_id: Option<String>,
    text: String,
    fields: Value,
}

impl Outcome {
    fn input(chain_id: Option<String>, msg: String) -> Self {
        Outcome {
            exit: EXIT_INPUT,
            result: "error",
            chain_id,
            text: format!("error: {msg}"),
            fields: json!({ "message": msg }),
        }
    }

    fn evidence(chain_id: Option<String>, reason: &str, msg: String) -> Self {
        Outcome {
            exit: EXIT_EVIDENCE,
            result: "broken",
            chain_id,
            text: format!("BROKEN: {msg}"),
            fields: json!({ "reason": reason, "message": msg }),
        }
    }

    fn verdict(chain_id: String, v: &Verdict) -> Self {
        let (exit, result, fields) = match v {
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
            // A verdict this build does not know: not intact.
            _ => (EXIT_EVIDENCE, "broken", json!({ "reason": "unknown" })),
        };
        Outcome {
            exit,
            result,
            chain_id: Some(chain_id),
            text: v.to_string(),
            fields,
        }
    }

    fn print(&self, as_json: bool) {
        if as_json {
            let mut obj = json!({
                "result": self.result,
                "exit_code": self.exit,
                "chain_id": self.chain_id,
            });
            if let (Value::Object(o), Value::Object(f)) = (&mut obj, &self.fields) {
                o.extend(f.clone());
            }
            println!("{obj}");
        } else if self.exit == EXIT_INPUT {
            eprintln!("{}", self.text);
        } else {
            println!("{}", self.text);
        }
    }
}

fn run(a: &Args) -> Outcome {
    let keys = match &a.key_env {
        Some(var) => {
            let Ok(spec) = std::env::var(var).map(zeroize::Zeroizing::new) else {
                return Outcome::input(None, format!("environment variable {var} is not set"));
            };
            match KeyRing::parse(&spec) {
                Ok(k) => k,
                Err(e) => return Outcome::input(None, e.to_string()),
            }
        }
        None => KeyRing::new(),
    };
    let anchors = match &a.anchors {
        Some(p) => match Anchor::read_file(p) {
            Ok(x) => x,
            Err(e) => return Outcome::input(None, format!("{p}: {e}")),
        },
        None => {
            if !a.json {
                eprintln!(
                    "warning: no --anchors given; deletion of the newest rows cannot be detected"
                );
            }
            Vec::new()
        }
    };
    // Open the input once, so pipes such as /dev/stdin work.
    let rows = match ExportReader::open(&a.input) {
        Ok(r) => r,
        Err(e) => return Outcome::input(None, format!("{}: {e}", a.input)),
    };
    let chain_id = rows.chain_id().clone();
    let chain = chain_id.as_str().to_string();
    let some_chain = || Some(chain.clone());
    if let Some(expected) = &a.chain {
        if *expected != chain {
            return Outcome::evidence(
                some_chain(),
                "chain_id_mismatch",
                format!("the export is for chain {chain:?}, not {expected:?}"),
            );
        }
    }
    if !anchors.is_empty() && !anchors.iter().any(|x| x.chain_id() == chain) {
        return Outcome::evidence(
            some_chain(),
            "no_anchor_for_chain",
            format!(
                "none of the {} anchors names chain {chain:?}; the input may be a different chain",
                anchors.len()
            ),
        );
    }
    let mut verifier = match Verifier::new(chain_id, keys).with_anchors(anchors) {
        Ok(v) => v,
        Err(e) => {
            return Outcome::evidence(
                some_chain(),
                "conflicting_anchors",
                format!("anchors file: {e}"),
            );
        }
    };
    if let Some(m) = a.min_epoch {
        verifier = verifier.min_epoch(m);
    }
    match verifier.try_verify(rows) {
        Ok(v) => Outcome::verdict(chain, &v),
        Err(e) => Outcome::input(some_chain(), format!("{}: {e}", a.input)),
    }
}

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let as_json = raw.iter().any(|a| a == "--json");
    let outcome = match parse_args(raw) {
        Ok(Ok(a)) => run(&a),
        Ok(Err(Request::Help)) => {
            println!("{USAGE}");
            return ExitCode::from(EXIT_OK);
        }
        Ok(Err(Request::Version)) => {
            println!("tamperlog {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::from(EXIT_OK);
        }
        Err(msg) if msg.is_empty() => {
            eprintln!("{USAGE}");
            return ExitCode::from(EXIT_INPUT);
        }
        Err(msg) => {
            if !as_json {
                eprintln!("{USAGE}");
            }
            Outcome::input(None, msg)
        }
    };
    outcome.print(as_json);
    ExitCode::from(outcome.exit)
}
