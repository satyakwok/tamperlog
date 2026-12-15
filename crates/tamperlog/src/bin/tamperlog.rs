//! `tamperlog verify`: verify an exported chain offline, without a database.
//!
//! Exit codes (stable, see STABILITY.md): 0 intact, 1 tampering evidence,
//! 2 a key epoch is unknown, 3 usage or input error. `--json` output is
//! stable; the text output is for humans and may change.

#![forbid(unsafe_code)]

use std::process::ExitCode;
use tamperlog::{Anchor, ChainId, ExportCheck, KeyRing, VerifyReport};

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

fn run(a: &Args) -> VerifyReport {
    let keys = match &a.key_env {
        Some(var) => {
            let Ok(spec) = std::env::var(var).map(zeroize::Zeroizing::new) else {
                return VerifyReport::input_error(
                    None,
                    format!("environment variable {var} is not set"),
                );
            };
            match KeyRing::parse(&spec) {
                Ok(k) => k,
                Err(e) => return VerifyReport::input_error(None, e.to_string()),
            }
        }
        None => KeyRing::new(),
    };
    let mut check = ExportCheck::new(keys);
    match &a.anchors {
        Some(p) => match Anchor::read_file(p) {
            Ok(x) => check = check.anchors(x),
            Err(e) => return VerifyReport::input_error(None, format!("{p}: {e}")),
        },
        None => {
            if !a.json {
                eprintln!(
                    "warning: no --anchors given; deletion of the newest rows cannot be detected"
                );
            }
        }
    }
    if let Some(c) = &a.chain {
        match ChainId::new(c.as_str()) {
            Ok(id) => check = check.expect_chain(&id),
            Err(e) => return VerifyReport::input_error(None, format!("--chain: {e}")),
        }
    }
    if let Some(m) = a.min_epoch {
        check = check.min_epoch(m);
    }
    // Open the input once, so pipes such as /dev/stdin work.
    let file = match std::fs::File::open(&a.input) {
        Ok(f) => f,
        Err(e) => return VerifyReport::input_error(None, format!("{}: {e}", a.input)),
    };
    check
        .input_name(a.input.as_str())
        .run(std::io::BufReader::new(file))
}

fn print(report: &VerifyReport, as_json: bool) {
    if as_json {
        println!("{}", report.to_json());
    } else if report.exit_code() == EXIT_INPUT {
        eprintln!("{report}");
    } else {
        println!("{report}");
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
            VerifyReport::input_error(None, msg)
        }
    };
    print(&outcome, as_json);
    ExitCode::from(outcome.exit_code())
}
