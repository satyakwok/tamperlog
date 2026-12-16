# tamperlog

[![CI](https://github.com/satyakwok/tamperlog/actions/workflows/ci.yml/badge.svg)](https://github.com/satyakwok/tamperlog/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/tamperlog.svg)](https://crates.io/crates/tamperlog)
[![docs.rs](https://img.shields.io/docsrs/tamperlog)](https://docs.rs/tamperlog)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

A tamper-evident audit log for Postgres, honest about what it cannot detect.

Documentation: [tamperlog.satyakwok.dev](https://tamperlog.satyakwok.dev). Verify an export in your browser: [tamperlog.satyakwok.dev/verify](https://tamperlog.satyakwok.dev/verify/).

## What is tamperlog?

Think of a receipt book where every new page carries a fingerprint of the page before it.
If someone changes an old page, its fingerprint no longer matches the one written on the next page, so you can see exactly where the book was changed.
A copy of the newest fingerprint is kept somewhere else, so tearing out the last pages is noticed too.
tamperlog keeps your audit log in exactly this way, inside Postgres or in memory.

<p align="center"><img src="https://raw.githubusercontent.com/satyakwok/tamperlog/main/assets/how-it-works.svg" alt="Five linked rows: editing row 3 breaks the chain at row 3; deleting rows 4 and 5 is caught by an anchor kept outside the database" width="640"></p>

- **Tamper-evident.** Every row carries the hash of the row before it; editing, deleting (oldest rows included) or reordering a row breaks the chain at that row.
- **Keyed.** HMAC-SHA256 with per-row key epochs, so keys rotate without rewriting history. A keyed verifier rejects unkeyed (epoch 0) rows unless you opt in for legacy chains.
- **Anchored.** Tip anchors name a committed row and live outside the database, so deleting the newest rows is caught.
- **Streaming verify.** Memory stays constant in the chain length, over any iterator or paginated query, with a precise `Verdict`.
- **Offline CLI.** `tamperlog verify` checks an export with no database; stable exit codes and `--json` output.

<p align="center"><img src="https://raw.githubusercontent.com/satyakwok/tamperlog/main/assets/demo.gif" alt="Terminal demo: tamperlog verify reports OK, then BROKEN at row 3 after an edit, then TRUNCATED after the last rows are deleted" width="800"></p>

<details><summary>Text version</summary>

```text
$ tamperlog verify --input chain.jsonl --anchors anchors.jsonl --key-env AUDIT_KEYS
OK: 5 rows, last hash dd692586...a1803e
$ sed -i '4s/:990/:99/' chain.jsonl    # change the amount in row 3
BROKEN at row 3: payload hash mismatch
$ sed -i '5,6d' chain.jsonl            # or delete rows 4 and 5
TRUNCATED: anchored row 5 (hash dd692586...a1803e) is missing
```

</details>

## Why tamperlog

pgaudit and audit triggers record what happened, but they cannot prove the record was not changed afterwards.
tamperlog makes every edit, deletion or reordering of stored rows detectable, and says exactly which row and why.

## Install

`cargo add tamperlog`, plus optional features:

- `postgres`: migration, locked `append` that cannot fork, `append_batch`, paginated verify, export, time-bounded and circuit-broken anchor sinks, health report.
- `redact`: opt-in secret redaction before storing (`EventBuilder::redact_secrets`).
- `tls-rustls` or `tls-native-tls`: TLS to Postgres (`?sslmode=require` or `verify-full` in the URL). Without one of them, connecting to a server that requires TLS fails with "SQLx was built without TLS support".
- `sqlx-08`: append inside your own sqlx 0.8 transaction (`PgStore::append_in`, `append_batch_in`) and reuse your pool (`PgStore::from_pool`). Tied to sqlx 0.8.

Other storage: `Record::to_json` and `Record::from_json` turn a record into one line of the export format and back, so any store that keeps strings in order can hold a chain. See [`crates/tamperlog/examples/custom_store.rs`](https://github.com/satyakwok/tamperlog/blob/main/crates/tamperlog/examples/custom_store.rs).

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

## Use it from anywhere

| From | Use |
|---|---|
| Rust | the `tamperlog` crate: `Chain` in memory, `PgStore` in Postgres |
| Any language, over HTTP | [`tamperlog-server`](https://tamperlog.satyakwok.dev/server.html): append, read, anchor, verify, export |
| Any storage | `Record::to_json` and `Record::from_json`: one line per record, verify with `Verifier` |
| Python | [`tamperlog-py`](https://tamperlog.satyakwok.dev/python.html), imported as `tamperlog`: `KeyRing`, `Chain`, `verify_export` |
| A browser | [the verifier page](https://tamperlog.satyakwok.dev/verify/) ([source](https://github.com/satyakwok/tamperlog/tree/main/crates/tamperlog-wasm)): drop an export and its anchors, nothing is uploaded |
| A shell | `tamperlog verify` on an export, no database needed |
| Python, no build step | [`tools/verify.py`](https://github.com/satyakwok/tamperlog/blob/main/tools/verify.py), standard library only |

This project is not related to the PyPI package "tamperlog", which belongs to someone else.

## Payload rules

- No floats: store money as integer minor units (`1999` cents) or as strings.
- Integers must be within +-(2^53 - 1), so JavaScript reads them exactly.
- Object keys must be ASCII.
- At most 128 levels of nesting and 1 MiB of canonical JSON per payload.
- Payloads are stored exactly as given; redaction is opt-in (`redact_secrets`, feature `redact`).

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
| A whole chain deleted | Nothing is left to verify | Verify every chain named in your anchors, not only the ones you find in the database |

## Operating it

- Generate each key with `openssl rand -hex 32` and pass it as `AUDIT_KEYS="1:<hex>"`.
- Keep keys off the database host: whoever holds the key and the database can rewrite history.
- Anchor on a schedule (`PgStore::anchor`) to storage the database owner cannot rewrite, such as an object store with retention lock.
- Rotate by adding a higher epoch (`"1:<old>,2:<new>"`); keep old epochs for as long as rows use them.
- Verify on a schedule (`tamperlog verify ... --anchors ...`) and alert on any non-zero exit code.

## CLI

```sh
cargo install tamperlog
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

## AI coding assistants

Usage rules for assistants are in [`context7.json`](https://github.com/satyakwok/tamperlog/blob/main/context7.json) and on the [AI agents page](https://tamperlog.satyakwok.dev/ai-agents.html). An agent skill with tested examples and a checker is in [`skills/tamperlog`](https://github.com/satyakwok/tamperlog/tree/main/skills/tamperlog): `npx skills add satyakwok/tamperlog`.

## Security

Report vulnerabilities privately; see [SECURITY.md](https://github.com/satyakwok/tamperlog/blob/main/SECURITY.md).

## Stability

The hash format, export and anchor file formats, CLI exit codes and `--json` output are covered by semver; see [STABILITY.md](https://tamperlog.satyakwok.dev/stability.html).
[SPEC.md](https://tamperlog.satyakwok.dev/spec.html) defines them precisely enough to write a verifier in another language; [`tools/verify.py`](https://github.com/satyakwok/tamperlog/blob/main/tools/verify.py) is one, in Python with only the standard library.

## License

MIT or Apache-2.0, at your option. MSRV: Rust 1.85. PostgreSQL 14 or newer.
