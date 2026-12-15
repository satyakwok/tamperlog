<!-- llms: Verdicts and break reasons, the tamperlog verify CLI, exit codes, --json output and ExportCheck. -->

# Verifying

Verification returns one of four verdicts. Only `Ok` means the chain is intact.

| Verdict | Means | CLI exit code |
|---|---|---|
| `Ok { checked, last_hash }` | every row checked, every anchor found | 0 |
| `Broken { row_id, reason }` | the first row that fails, and why | 1 |
| `TruncatedSinceAnchor { anchor }` | an anchored row is missing: newest rows were deleted | 1 |
| `KeyEpochUnknown { row_id, epoch }` | a row uses a key you did not supply | 2 |

`Broken` reasons, in the order they are checked for each row:

| `reason` | Cause |
|---|---|
| `invalid_record` | the row is malformed |
| `chain_id_mismatch` | a row from another chain |
| `seq_gap` | a missing, extra or reordered row |
| `genesis_has_prev` | row 1 claims a previous row |
| `prev_hash_mismatch` | the link to the previous row is wrong |
| `epoch_regression` | a lower key epoch than the row before |
| `epoch_below_minimum` | an epoch below `min_epoch`, for example unkeyed rows in a keyed chain |
| `payload_hash_mismatch` | the payload was edited |
| `event_hash_mismatch` | the row was edited, or written with another key |
| `anchor_mismatch` | an anchored row has a different hash |

Both enums are `#[non_exhaustive]`. Match with a wildcard arm and treat it as a failure:

```rust
use tamperlog::{BreakReason, Verdict};

fn alert_text(verdict: &Verdict) -> Option<String> {
    match verdict {
        Verdict::Ok { .. } => None,
        Verdict::Broken { row_id, reason: BreakReason::PayloadHashMismatch, .. } => {
            Some(format!("payload of row {row_id} was edited"))
        }
        Verdict::Broken { row_id, reason, .. } => Some(format!("row {row_id}: {reason}")),
        Verdict::TruncatedSinceAnchor { anchor, .. } => {
            Some(format!("rows deleted: anchored row {} is missing", anchor.row_id()))
        }
        other => Some(format!("not verified: {other}")),
    }
}
#
# fn main() {
#     let keys = tamperlog::KeyRing::parse(&std::env::var("AUDIT_KEYS").unwrap()).unwrap();
#     assert_eq!(alert_text(&tamperlog::Chain::new(tamperlog::ChainId::new("c").unwrap(), keys).verify()), None);
# }
```

## The CLI

```sh
cargo install --git https://github.com/satyakwok/tamperlog tamperlog
AUDIT_KEYS="1:<64 hex chars>" tamperlog verify \
  --input chain.jsonl --anchors anchors.jsonl --key-env AUDIT_KEYS --json
```

```text
{"result":"ok","exit_code":0,"chain_id":"billing","checked":5,"last_hash":"dd69..."}
```

| Flag | Does |
|---|---|
| `--input <file>` | the export, from `PgStore::export_jsonl`, `Chain::export_jsonl` or `GET .../export` |
| `--anchors <file>` | the anchors file; without it, deleted newest rows go unnoticed |
| `--key-env <VAR>` | the environment variable holding `"1:<hex>,2:<hex>"`; keys never go on the command line |
| `--chain <id>` | fail if the export is for another chain |
| `--min-epoch <n>` | default 1 with keys; 0 only for legacy chains |
| `--json` | one JSON object; stable |

Exit codes are stable: 0 intact, 1 tampering evidence, 2 unknown key epoch, 3 usage or input error.
The text output is for people and may change. Scripts read `--json` or the exit code.

## `--json` members

| `result` | Other members |
|---|---|
| `ok` | `checked`, `last_hash` (null for an empty chain) |
| `broken` | `reason`, `row_id` (absent for `no_anchor_for_chain` and `conflicting_anchors`) |
| `truncated` | `row_id`, `event_hash` of the missing anchored row |
| `key_epoch_unknown` | `row_id`, `epoch` |
| `error` | none; the input could not be read |

Every object has `result`, `exit_code` and `chain_id`, plus `message` for people. `message` text is not stable.

The CLI adds two checks to the library ones:

- `no_anchor_for_chain`: `--anchors` was given but has no anchor for this chain. A deleted chain or a wrong file look the same, so it fails.
- `conflicting_anchors`: two anchors name the same row with different hashes.

## From code

`ExportCheck` runs the same checks on an export and gives a `VerifyReport` with the same exit code and JSON:

```rust
use tamperlog::{Anchor, ExportCheck, KeyRing};

fn main() -> Result<(), Box<dyn std::error::Error>> {
#   let dir = std::env::temp_dir().join(format!("tl-book-{}", std::process::id()));
#   std::fs::create_dir_all(&dir)?;
#   std::env::set_current_dir(&dir)?;
#   let keys = KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?;
#   let mut chain = tamperlog::Chain::new(tamperlog::ChainId::new("billing")?, keys);
#   let e = chain.event(tamperlog::EventType::new("invoice.paid")?).actor(tamperlog::Actor::new("user:7")?).action(tamperlog::Action::new("pay")?).build()?;
#   chain.append(&e)?;
#   chain.export_jsonl(&mut std::fs::File::create("chain.jsonl")?)?;
#   tamperlog::AnchorSink::write(&tamperlog::FileSink::new("anchors.jsonl"), &chain.anchor().unwrap())?;
    let report = ExportCheck::new(KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?)
        .anchors(Anchor::read_file("anchors.jsonl")?)
        .run(std::io::BufReader::new(std::fs::File::open("chain.jsonl")?));
    println!("{}", report.to_json());
    if !report.is_ok() {
        std::process::exit(report.exit_code().into());
    }
    Ok(())
}
```

## Without Rust

- [`tools/verify.py`](https://github.com/satyakwok/tamperlog/blob/main/tools/verify.py): Python, standard library only, the same verdicts and JSON.
- [The browser verifier](verify/index.html).
- [The Python package](python.md): `verify_export`.
