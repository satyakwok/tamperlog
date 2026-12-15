//! `tamperlog verify`: verify an exported chain offline, without a database.
//!
//! Exit codes: 0 intact, 1 tampering evidence (broken or truncated),
//! 2 a key epoch is unknown, 3 usage or input error.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::BufReader;
use std::process::ExitCode;
use tamperlog::anchor::read_anchors;
use tamperlog::jsonl::JsonlReader;
use tamperlog::{KeyRing, Record, Verdict, Verifier};

const USAGE: &str = "usage: tamperlog verify --input <chain.jsonl> [--anchors <anchors.jsonl>] \
[--key-env <VAR>] [--chain <id>] [--min-epoch <n>]

  --input      exported chain, one record per line, in row order
  --anchors    anchors file written by a FileSink (strongly recommended:
               without it, deleted rows at the end of the chain go unnoticed)
  --key-env    environment variable holding keys as \"1:<hex>,2:<hex>\"
  --chain      chain id to verify (default: the chain of the first record)
  --min-epoch  reject rows with a lower key epoch (blocks unkeyed rewrites)";

struct Args {
    input: String,
    anchors: Option<String>,
    key_env: Option<String>,
    chain: Option<String>,
    min_epoch: u32,
}

fn parse_args() -> Result<Args, String> {
    let mut it = std::env::args().skip(1);
    match it.next().as_deref() {
        Some("verify") => {}
        Some("-h" | "--help") | None => return Err(String::new()),
        Some(other) => return Err(format!("unknown command {other:?}")),
    }
    let mut a = Args {
        input: String::new(),
        anchors: None,
        key_env: None,
        chain: None,
        min_epoch: 0,
    };
    while let Some(flag) = it.next() {
        if flag == "-h" || flag == "--help" {
            return Err(String::new());
        }
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--input" => a.input = value,
            "--anchors" => a.anchors = Some(value),
            "--key-env" => a.key_env = Some(value),
            "--chain" => a.chain = Some(value),
            "--min-epoch" => {
                a.min_epoch = value.parse().map_err(|_| "--min-epoch must be a number")?;
            }
            other => return Err(format!("unknown flag {other:?}")),
        }
    }
    if a.input.is_empty() {
        return Err("--input is required".into());
    }
    Ok(a)
}

fn run(a: Args) -> Result<Verdict, String> {
    let keys = match &a.key_env {
        Some(var) => {
            let spec = std::env::var(var)
                .map(zeroize::Zeroizing::new)
                .map_err(|_| format!("environment variable {var} is not set"))?;
            KeyRing::parse(&spec).map_err(|e| e.to_string())?
        }
        None => KeyRing::new(),
    };
    let anchors = match &a.anchors {
        Some(p) => read_anchors(p).map_err(|e| format!("{p}: {e}"))?,
        None => {
            eprintln!(
                "warning: no --anchors given; deletion of the newest rows cannot be detected"
            );
            Vec::new()
        }
    };
    let open = || -> Result<JsonlReader<BufReader<File>, Record>, String> {
        let f = File::open(&a.input).map_err(|e| format!("{}: {e}", a.input))?;
        Ok(JsonlReader::new(BufReader::new(f)))
    };
    let chain = match &a.chain {
        Some(c) => c.clone(),
        None => match open()?.next() {
            Some(Ok(r)) => r.chain_id,
            Some(Err(e)) => return Err(format!("{}: {e}", a.input)),
            None => anchors
                .first()
                .map(|x| x.chain_id.clone())
                .unwrap_or_default(),
        },
    };
    let verifier = Verifier::new(chain, keys)
        .with_anchors(anchors)
        .map_err(|e| e.to_string())?
        .min_epoch(a.min_epoch);
    verifier
        .verify(open()?)
        .map_err(|e| format!("{}: {e}", a.input))
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(msg) => {
            if !msg.is_empty() {
                eprintln!("error: {msg}");
            }
            eprintln!("{USAGE}");
            return ExitCode::from(3);
        }
    };
    match run(args) {
        Ok(v) => {
            println!("{v}");
            match v {
                Verdict::Ok { .. } => ExitCode::SUCCESS,
                Verdict::KeyEpochUnknown { .. } => ExitCode::from(2),
                // Broken, truncated, or a verdict this build does not know: not intact.
                _ => ExitCode::from(1),
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(3)
        }
    }
}
