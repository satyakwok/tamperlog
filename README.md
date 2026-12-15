# tamperlog

[![CI](https://github.com/satyakwok/tamperlog/actions/workflows/ci.yml/badge.svg)](https://github.com/satyakwok/tamperlog/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

A tamper-evident audit log for Postgres, honest about what it cannot detect.

- **Tamper-evident.** Every row carries the hash of the row before it; editing, deleting (oldest rows included) or reordering a row breaks the chain at that row.
- **Keyed.** HMAC-SHA256 with per-row key epochs, so keys rotate without rewriting history. A keyed verifier rejects unkeyed (epoch 0) rows unless you opt in for legacy chains.
- **Anchored.** Tip anchors name a committed row and live outside the database, so deleting the newest rows is caught.
- **Streaming verify.** Memory stays constant in the chain length, over any iterator or paginated query, with a precise `Verdict`.
- **Offline CLI.** `tamperlog verify` checks an export with no database; stable exit codes and `--json` output.

```text
$ # change "amount" from 990 to 99 in row 3 of the export
$ tamperlog verify --input chain.jsonl --anchors anchors.jsonl --key-env AUDIT_KEYS
BROKEN at row 3: payload hash mismatch
$ # delete rows 4 and 5 instead
$ tamperlog verify --input chain.jsonl --anchors anchors.jsonl --key-env AUDIT_KEYS
TRUNCATED: anchored row 5 (hash efd74a9f...a1f9b9) is missing
```

## Why tamperlog

pgaudit and audit triggers record what happened, but they cannot prove the record was not changed afterwards.
tamperlog makes every edit, deletion or reordering of stored rows detectable, and says exactly which row and why.

## Install

`cargo add tamperlog`, plus the optional `postgres` feature: migration, locked `append` that cannot fork, `append_batch`, paginated verify, export, time-bounded and circuit-broken anchor sinks, health report.

## Quickstart

```rust
use tamperlog::{Action, Actor, Chain, ChainId, EventType, KeyRing};

let keys = KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?; // "1:<64 hex chars>"
let mut chain = Chain::new(ChainId::new("billing")?, keys);
let paid = chain.event(EventType::new("invoice.paid")?)
    .actor(Actor::new("user")?)
    .action(Action::new("pay")?)
    .payload(serde_json::json!({ "invoice": 42 }))
    .build()?;
chain.append(&paid)?;
println!("{}", chain.verify()); // OK: 1 row, last hash 9c1f...
```

## Postgres

```rust
use tamperlog::{Action, Actor, Anchor, ChainId, Event, EventType, FileSink, KeyRing, PgStore};

let store = PgStore::builder(std::env::var("DATABASE_URL")?)
    .keys(KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?) // "1:<64 hex chars>"
    .sink(FileSink::new("anchors.jsonl"))
    .connect().await?;
store.migrate().await?;
let billing = ChainId::new("billing")?;
let paid = Event::builder(billing.clone(), EventType::new("invoice.paid")?)
    .actor(Actor::new("user")?)
    .action(Action::new("pay")?)
    .payload(serde_json::json!({ "invoice": 42 }))
    .build()?;
store.append(&paid).await?;
store.anchor(&billing).await?; // writes the tip to every sink
println!("{}", store.verify(&billing, Anchor::read_file("anchors.jsonl")?).await?);
```

## What it does not detect

| Case | Why | Mitigation |
|---|---|---|
| Rows deleted from the end, no anchor past them | A shorter chain is still a valid chain | Anchor often, to storage the database owner cannot rewrite |
| Full rewrite by someone holding the key | They can produce a new valid chain | Keep keys off the database host; keep earlier anchors out of reach |
| Rewrite of a legacy unkeyed (epoch 0) chain | Anyone can recompute SHA-256 | Use keyed epochs; keyed verifiers reject epoch 0 by default |
| Rows before a checkpoint you resume from | `resume_from` trusts the checkpoint you give it | Keep checkpoints where the database owner cannot change them |
| Events that were never written | A log only proves what it contains | Out of scope: emit events from every code path that changes data |

## CLI

```sh
AUDIT_KEYS="1:<64 hex chars>" tamperlog verify --input chain.jsonl --anchors anchors.jsonl --key-env AUDIT_KEYS --json
# {"result":"ok","exit_code":0,"chain_id":"billing","checked":2,"last_hash":"9c1f..."}
```

Exit codes are stable: 0 intact, 1 tampering evidence, 2 unknown key epoch, 3 usage or input error.
`--json` output is stable; the text output is for humans and may change.

## Performance

Rough numbers on a small cloud VM. Run `cargo bench` to measure on your hardware.

| Operation | Throughput |
|---|---|
| `seal` one row (HMAC) | ~260k rows/s |
| Verify in memory (1M HMAC rows) | ~415k rows/s |
| `PgStore::append`, 1 writer | ~130 rows/s |
| `PgStore::append`, 8 writers on one chain | ~320 rows/s |
| `PgStore::append_batch`, 1,000 events per call | ~24k rows/s |
| `PgStore::verify`, paginated | ~100k rows/s |

Single appends are bound by commit latency; use `append_batch` for bulk writes.

## Safety

- `#![forbid(unsafe_code)]` everywhere; cryptography comes from RustCrypto (`sha2`, `hmac`), nothing is hand-rolled.
- SHA-256 / HMAC-SHA256: NIST-approved, verifiable in SQL with Postgres `sha256()` (HMAC via pgcrypto `hmac()`).
- Built with [reliakit](https://github.com/satyakwok/reliakit) for secrets, retries, timeouts, circuit breaking, JSON limits, validation and health.

## Stability

The hash format, export and anchor file formats, CLI exit codes and `--json` output are covered by semver; see [STABILITY.md](STABILITY.md).

## License

MIT or Apache-2.0, at your option. MSRV: Rust 1.85. PostgreSQL 14 or newer.
