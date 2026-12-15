---
name: tamperlog
description: Use when writing code that needs a tamper-evident audit log: recording payments, permission changes, admin actions or AI agent actions so that later edits, deletions or reordering of the records can be detected; verifying an audit export offline; or storing a keyed hash chain in Postgres, in memory or in another store from Rust, Python, a browser or over HTTP.
---

# tamperlog

tamperlog is an audit log where every row carries the hash of the row before it, keyed with HMAC-SHA256.
Editing, deleting or reordering a stored row makes verification fail at that row, and tip anchors kept outside the database catch deletion of the newest rows.
It detects tampering; it does not prevent it.

Docs: https://tamperlog.satyakwok.dev (full text for agents: https://tamperlog.satyakwok.dev/llms-full.txt).

## When to use it

- The user must later show that audit records were not changed: payments, refunds, permission grants, admin actions, AI agent tool calls.
- The project uses Postgres and wants audit rows next to the data, in the same transaction.
- Someone without database access (an auditor, a customer) must verify the log.

## When NOT to use it

Say so plainly instead of forcing it:

- The user needs to prevent changes. tamperlog only detects them; use database permissions and WORM storage for prevention.
- The user needs a trusted third-party timestamp or public transparency. Use a timestamping service or a transparency log, possibly on top of tamperlog anchors.
- High-volume telemetry or logs. Single appends run at about 130 rows per second per chain; this is an audit log, not a log pipeline.
- The user only wants change history for debugging. A plain history table or pgaudit is simpler.

## Pick the API

| Need | Use | Read |
|---|---|---|
| Audit rows in Postgres | `PgStore::append` (feature `postgres`) | references/postgres.md |
| Audit row in the same transaction as the change | `PgStore::append_in` (feature `sqlx-08`) | references/postgres.md |
| Many events at once | `PgStore::append_batch` | references/postgres.md |
| Keep the newest hash outside the database | `PgStoreBuilder::sink`, `PgStore::anchor` | references/postgres.md |
| A chain in memory or in tests | `Chain` | references/memory-and-storage.md |
| A chain in another store (files, queues, KV) | `Record::seal`, `to_json`, `from_json`, `Verifier` | references/memory-and-storage.md |
| Check an export file from code | `ExportCheck` | references/verify.md |
| Act on a verdict | `match` on `Verdict` with a wildcard arm | references/verify.md |
| Rotate keys | add a higher epoch to the key spec | references/verify.md |
| Any language, over HTTP | `tamperlog-server` | references/other-languages.md |
| Python | `tamperlog-py` Python package (`import tamperlog`) | references/other-languages.md |
| Shell or CI check | `tamperlog verify --json` | references/verify.md |

Read only the reference file for the task.

## Add the dependency

```toml
[dependencies]
tamperlog = { version = "0.1", features = ["postgres", "tls-rustls"] }   # also "sqlx-08", "redact"
serde_json = "1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

For a database that requires TLS, add feature `tls-rustls` (or `tls-native-tls`) and `?sslmode=verify-full` to `DATABASE_URL`; without a TLS feature the connection fails.

Keys come from the environment as `AUDIT_KEYS="1:<64 hex chars>"`, made with `openssl rand -hex 32`.

## Rules

1. Always use a keyed KeyRing with epoch 1 or higher and a key of at least 32 bytes, for example KeyRing::parse("1:KEY_HEX") with 64 hex characters. Epoch 0 (an empty KeyRing) is unkeyed SHA-256 and is for legacy chains only.
2. Keep keys off the database host and never log them: load them from the environment or a secret manager, and never print the key spec string.
3. Anchor on a schedule (PgStore::anchor) to storage the database owner cannot rewrite, and always verify with anchors: without them, rows deleted from the end of a chain go unnoticed.
4. Payloads must have no floats (store money as integer minor units or strings), integers within +-(2^53-1), and ASCII object keys.
5. Treat every verdict except Verdict::Ok as a failure, and match Verdict and BreakReason with a wildcard arm: both are non_exhaustive.
6. Use PgStore::append_batch for bulk writes, and PgStore::append_in (feature sqlx-08) to commit the audit row in the same transaction as the business change.
7. Never UPDATE or DELETE rows of tamperlog_events, and never edit a released tamperlog migration.
8. Records read from files or the database (Record::from_json, ExportReader, PgStore::records) are untrusted until a Verifier returns Verdict::Ok for them.
9. Rotate keys by adding a higher epoch ("1:OLD_HEX,2:NEW_HEX"); never reuse an epoch number for a different key, and never drop an epoch that rows still use.
10. Redaction is opt-in: payloads are stored exactly as given unless feature redact is on and EventBuilder::redact_secrets is called, so keep secrets out of payloads.

## Common mistakes

| Mistake | Fix |
|---|---|
| `KeyRing::new()` passed to a `Chain`, `PgStore` or `Verifier` | `KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?` |
| Hard-coded key bytes (`with_key(1, vec![7; 32])`) outside tests | load keys from the environment or a secret manager |
| Printing or logging the `AUDIT_KEYS` string | log nothing about keys; `KeyRing`'s `Debug` is already redacted |
| `store.verify(&chain, [])` in production | pass the anchors read from the copy outside the database |
| `if let Verdict::Broken { .. } = v` as the only check | `if !v.is_ok()`: `TruncatedSinceAnchor` and `KeyEpochUnknown` are failures too |
| `json!({ "amount": 19.99 })` | `json!({ "amount_cents": 1999 })` |
| `store.append(&e).await` in a loop over many events | `store.append_batch(&events).await` |
| `store.append(&e)` next to an open `tx` for the same change | `store.append_in(&mut tx, &e)`, then `tx.commit()` |
| `DELETE FROM tamperlog_events` to clean up | export the chain, keep the export, start a new chain id |
| Trusting rows from `Record::from_json` or `PgStore::records` | verify them with a `Verifier` first |
| `min_epoch(0)` on a keyed chain | only for legacy chains that start with epoch-0 rows |
| Replacing key 1 with a new key under the same epoch | add epoch 2: `"1:<old>,2:<new>"` |

## Workflow

1. Pick the API from the table and read its reference file.
2. Write the code following the reference and the rules above.
3. Run the checker, then compile:

```sh
python3 scripts/check_tamperlog.py <path-to-crate-or-src>
cargo check
```

The checker flags the mistakes above. Fix every `error` before reporting the work as done; explain or fix each `warning`.
