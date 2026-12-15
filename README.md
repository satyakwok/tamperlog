# tamperlog

[![CI](https://github.com/satyakwok/tamperlog/actions/workflows/ci.yml/badge.svg)](https://github.com/satyakwok/tamperlog/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

A tamper-evident audit log for Postgres, honest about what it cannot detect.

- **Tamper-evident.** Every row carries the hash of the row before it; editing, deleting or reordering a row breaks the chain at that row.
- **Keyed.** HMAC-SHA256 with per-row key epochs, so keys rotate without rewriting history. Epoch 0 (plain SHA-256) is legacy only.
- **Anchored.** Tip anchors name a committed row and live outside the database, so deleting the newest rows is caught.
- **Streaming verify.** Constant memory over any iterator or paginated query, with a precise `Verdict`.
- **Offline CLI.** `tamperlog verify` checks a JSONL export with no database.

## Install

```sh
cargo add tamperlog
```

- `postgres`: migration, locked append that cannot fork, paginated verify, JSONL export, `anchor()`.
- `anchorer`: time-bounded, circuit-broken anchor sinks and a health report (included by `postgres`).

## Quickstart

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

With `postgres`, `PgStore::append`, `PgStore::anchor` and `PgStore::verify` do the same against a table.

## What it does not detect

tamperlog makes tampering visible; it does not make it impossible.

| Case | Why | Mitigation |
|---|---|---|
| Rows deleted from the end, no anchor past them | A shorter chain is still a valid chain | Anchor often, to storage the database owner cannot rewrite |
| Full rewrite by someone holding the key | They can produce a new valid chain | Keep keys off the database host; keep earlier anchors out of reach |
| Rewrite of an unkeyed (epoch 0) chain | Anyone can recompute SHA-256 | Use keyed epochs and verify with `min_epoch(1)` |
| Rows before the first row you verify | Verification starts where the stream starts | Verify from row 1 |
| Events that were never written | A log only proves what it contains | Out of scope: emit events from every code path that changes data |

## CLI

```sh
AUDIT_KEYS="1:<64 hex chars>" tamperlog verify --input chain.jsonl --anchors anchors.jsonl --key-env AUDIT_KEYS --min-epoch 1
```

Exit codes: 0 intact, 1 tampering evidence, 2 unknown key epoch, 3 usage or input error.

## Safety

- `#![forbid(unsafe_code)]` in the library and the CLI.
- Cryptography comes from RustCrypto (`sha2`, `hmac`); nothing is hand-rolled.
- Built with [reliakit](https://github.com/satyakwok/reliakit) for secrets, retries, timeouts, circuit breaking, JSON limits, validation and health.

## License

MIT or Apache-2.0, at your option. MSRV: Rust 1.85. PostgreSQL 14 or newer.
