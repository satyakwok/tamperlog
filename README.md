# tamperlog

Tamper-evident, Postgres-native audit log for Rust: hash-chained rows, rotating HMAC keys, tip anchors and offline verification, with its limits stated plainly.

## Install

```sh
cargo add tamperlog                      # core, file anchors, CLI; no database
cargo add tamperlog --features postgres  # Postgres store (also enables `anchorer`)
```

Feature `anchorer` alone adds time-bounded, circuit-broken anchor sinks and a health report.

## Example

```rust
use tamperlog::{record::seal, *};

let keys = KeyRing::new().with_key(1, std::env::var("AUDIT_KEY")?.into_bytes())?;
let mut rows: Vec<Record> = Vec::new();
for i in 0..3 {
    let e = Event::now("billing", "invoice.paid", "user", "pay", serde_json::json!({ "n": i }));
    let prev = rows.last().map(|r| r.event_hash.clone());
    rows.push(seal(&e, i + 1, prev.as_deref(), &keys)?);
}
let sink = FileSink::new(std::env::temp_dir().join("anchors.jsonl"));
sink.write(&Anchor::for_record(&rows[2]))?;
let v = Verifier::new("billing", keys).min_epoch(1).with_anchors(anchor::read_anchors(sink.path())?)?;
let verdict = v.verify(rows.into_iter().map(Ok::<_, std::convert::Infallible>))?;
assert!(matches!(verdict, Verdict::Ok { checked: 3, .. }));
println!("{verdict}"); // OK: 3 rows, last hash ...
```

New chains should use a key (epoch 1 or higher) and `min_epoch(1)`. Epoch 0 (unkeyed SHA-256) is legacy only.
With Postgres, `PgStore::append`, `PgStore::anchor` and `PgStore::verify` do the same against a table.

## Detects / Does not detect

| Change to the stored log | Result |
|---|---|
| Edit, delete or reorder a row in the middle | Detected: `Broken { row_id, reason }` |
| Insert a forged row without the key | Detected (keyed epochs) |
| Delete rows from the end, an anchor names a deleted row | Detected: `TruncatedSinceAnchor` |
| Delete rows from the end, no anchor past them | Not detected |
| Full rewrite by someone holding the key | Not detected, unless an earlier anchor is out of their reach |
| Rows before the first row you verify (pre-genesis) | Not detected |

## CLI

```sh
AUDIT_KEYS="1:<64 hex chars>" tamperlog verify --input chain.jsonl --anchors anchors.jsonl --key-env AUDIT_KEYS --min-epoch 1
```

Exit codes: 0 intact, 1 tampering evidence, 2 unknown key epoch, 3 usage or input error.

Built with [reliakit](https://github.com/satyakwok/reliakit).

License: MIT or Apache-2.0. Requires Rust 1.85+ and PostgreSQL 14+.
