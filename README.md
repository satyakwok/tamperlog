# tamperlog

A tamper-evident audit log for Rust, built for Postgres, that is honest about
its limits.

Each event stores the hash of the event before it. Editing, deleting or
reordering a stored row breaks the chain, and verification tells you which row
and why. Rows can be keyed with HMAC-SHA256, so write access to the database
alone is not enough to forge a valid chain. Tip anchors, written outside the
database, catch the one thing a hash chain cannot see on its own: rows deleted
from the end.

- Core (no database, default features): record type, a documented canonical
  encoding, SHA-256 / HMAC-SHA256 event hashes with per-row key epochs,
  streaming constant-memory verification.
- Anchors: `AnchorSink` trait and an append-only, fsynced `FileSink`.
- Postgres (feature `postgres`): migration, per-chain locked append that
  cannot fork, paginated verification, JSONL export, `anchor()`.
- CLI: `tamperlog verify` checks an exported chain offline, no database needed.

Status: v0.1, not published. The API may change.

## Example

```rust
use tamperlog::{Anchor, AnchorSink, Event, FileSink, KeyRing, Verdict, Verifier};
use tamperlog::record::seal;

let keys = KeyRing::new().with_key(1, std::env::var("AUDIT_KEY")?.into_bytes())?;
let mut rows = Vec::new();
for i in 0..3 {
    let e = Event::now("billing", "invoice.issued", "service", "create", serde_json::json!({ "n": i }));
    let prev = rows.last().map(|r: &tamperlog::Record| r.event_hash.clone());
    rows.push(seal(&e, i + 1, prev.as_deref(), &keys)?);
}
let sink = FileSink::new(std::env::temp_dir().join("anchors.jsonl"));
sink.write(&Anchor::for_record(rows.last().unwrap()))?;
let anchors = tamperlog::anchor::read_anchors(sink.path())?;
let verdict = Verifier::new("billing", keys).min_epoch(1).with_anchors(anchors)?.verify(rows.into_iter().map(Ok::<_, std::convert::Infallible>))?;
assert!(matches!(verdict, Verdict::Ok { checked: 3, .. }));
```

New chains should always be keyed: give the `KeyRing` a key (epoch 1 or
higher) before the first append, and verify with `min_epoch(1)` (CLI:
`--min-epoch 1`) so that a chain rewritten as unkeyed rows is rejected.
Epoch 0 (plain SHA-256, no key) is legacy only: it exists so chains written
by the original TypeScript writer keep verifying. Do not start new chains on
it.

With Postgres, `PgStore::append(&event)` does the sealing inside a locked
transaction, `PgStore::anchor(chain)` writes the tip to the sinks, and
`PgStore::verify(chain, anchors)` streams the chain page by page.

From the command line:

```sh
tamperlog verify --input chain.jsonl --anchors anchors.jsonl --key-env AUDIT_KEYS --min-epoch 1
# AUDIT_KEYS="1:<64 hex chars>,2:<64 hex chars>"
# exit 0 = intact, 1 = tampering evidence, 2 = unknown key epoch, 3 = usage/input error
```

## Verdicts

| Verdict | Meaning |
|---|---|
| `Ok { checked, last_hash }` | Every row links and hashes correctly; every anchor for this chain names a row that is present with the same hash. |
| `Broken { row_id, reason }` | The first bad row: edited payload or metadata, wrong key, missing or moved row, foreign row, epoch downgrade, anchor mismatch. |
| `TruncatedSinceAnchor { anchor }` | The chain ends before a row that an anchor says was committed. |
| `KeyEpochUnknown { row_id, epoch }` | A row uses a key epoch the verifier was not given. Nothing can be said about it. |

## Detected / Not detected

| Change to the stored log | Detected? | Notes |
|---|---|---|
| Edit any field of a middle row | Yes | `Broken`, at that row or the next one. |
| Delete a middle row | Yes | `Broken` with a sequence gap, or a broken link if renumbered. |
| Reorder rows | Yes | `Broken`. |
| Insert a forged row (no key) | Yes, for keyed epochs | Epoch 0 is unkeyed SHA-256 and can be recomputed by anyone. |
| Delete rows from the end, with an anchor past them | Yes | `TruncatedSinceAnchor`. |
| Delete rows from the end, without an anchor | **No** | The shorter chain is valid. Anchor often. |
| Full rewrite by someone holding the HMAC key | **No** | They can produce a valid new chain. Only anchors taken before the rewrite, kept where they cannot reach, expose it. |
| Full rewrite of an epoch-0 (unkeyed) chain | **No**, unless anchored | Anyone can recompute SHA-256. Use keyed epochs and `--min-epoch`. |
| Rows before the first row you verify (pre-genesis) | **No** | Verification starts where the stream starts. A chain exported from row 50 says nothing about rows 1 to 49. |
| Downgrade keyed rows to epoch 0 | Yes, with `min_epoch` | Without it, a rewritten unkeyed prefix is indistinguishable from a legacy one. |
| Payload content that redaction removed | Not applicable | Redaction runs before hashing; removed secrets are never stored. Redaction is pattern-based and best-effort. |
| Event that was never written | **No** | A log only proves what it contains. |

## Threat model

Who we defend against: someone who can change rows in the database (a
compromised application role, an operator, a restored backup) but does not hold
the HMAC key and cannot change the anchor files.

What we promise against them: any edit, deletion, insertion or reordering of
keyed rows is reported with the first affected row. Deleting the newest rows is
reported if an anchor exists past them.

What we do not promise:

- Anyone who holds the key can rewrite the whole chain. Keep the key out of the
  database host, rotate it with a new epoch, and anchor regularly to a place
  the key holder cannot rewrite.
- Epoch 0 (plain SHA-256) is legacy only, kept so existing chains verify. It
  only catches clumsy or partial tampering. New chains use keyed epochs and
  are verified with `min_epoch(1)`.
- Anchors are only as safe as where you keep them. A `FileSink` on the same
  disk as the database adds little. Use another machine, a write-once bucket,
  or (planned) a timestamping service.
- The append-only trigger in the migration stops mistakes, not owners. It is
  not a security boundary.
- Timestamps are what the writer said. They are hashed, not proven.

## Format v1

`payload_hash = hex(SHA-256(canonical))`, where `canonical` is the redacted
payload as JSON with keys sorted, no whitespace, no floats, integers within
+-(2^53 - 1) and ASCII keys. `event_hash` is SHA-256 (epoch 0) or
HMAC-SHA256 (epoch 1 and up) over
`prev_hash|payload_hash|event_type|actor_type|action|event_time|chain_id`.
Details and the redaction patterns are in `src/canonical.rs` and `src/keys.rs`.
Epoch 0 is legacy only and byte-compatible with an existing TypeScript writer; the parity
fixtures in `tests/fixtures/parity_v1` keep it that way.

## Built with reliakit

| Crate | Used for |
|---|---|
| `reliakit-secret` | Holding HMAC keys; `Debug` prints them redacted. |
| `reliakit-retry` + `reliakit-backoff` | Retrying Postgres appends on serialization failure, deadlock, lock timeout or connection loss: bounded attempts and total budget, exponential backoff with equal jitter. |
| `reliakit-timeout` | A deadline for every anchor-sink write. |
| `reliakit-circuit` | One breaker per anchor sink: a failing sink is skipped so appends never wait on it. |
| `reliakit-json` | Size, depth and node limits on every JSONL line before serde sees it. |
| `reliakit-validate` | Validating chain ids, event types, actor types, actions, timestamps and stored records. |
| `reliakit-health` | `health()` report: chain verdict (critical) and anchor sinks (optional). |

Cryptography is RustCrypto `sha2` and `hmac`. Nothing is hand-rolled.

## Roadmap

- v0.2: crypto-shredding for GDPR erasure (per-subject payload keys, so a
  payload can be made unreadable without breaking the chain); RFC 3161
  timestamping and EVM anchor sinks.
- v0.3: an Agent Audit Trail record format; RFC 8785 (JCS) canonical JSON as
  format v2.

## Development

```sh
cargo test                                   # core and CLI
DATABASE_URL=postgres://... cargo test --all-features   # plus Postgres tests
```

Postgres tests print `SKIPPED` and pass when `DATABASE_URL` is not set.
Requires PostgreSQL 14 or newer and Rust 1.85 or newer.

## License

MIT or Apache-2.0, at your option.
