<!-- llms: What tamperlog is, how the hash chain, keys and anchors work, and when to use it or not. -->

# tamperlog

tamperlog is an audit log where every row carries the hash of the row before it.
Edit, delete or reorder a stored row and verification names the row and the reason.

It runs in memory or in Postgres, verifies offline from an export file, and says plainly what it cannot detect.

<p align="center"><img src="how-it-works.svg" alt="Five linked rows: editing row 3 breaks the chain at row 3; deleting rows 4 and 5 is caught by an anchor kept outside the database" width="640"></p>

## How it works

- **Hash chain.** Each row stores `prev_hash`, the hash of the row before it. Change row 3 and its hash no longer matches what row 4 says it should be.
- **Keys.** Hashes are HMAC-SHA256 under a key the database does not hold. Someone with write access to the table but without the key cannot recompute a valid chain.
- **Anchors.** The hash of the newest row is copied to storage outside the database. Deleting the newest rows leaves an anchor that points at a missing row.
- **Verdicts.** Verification returns `Ok`, `Broken` (with the row and reason), `TruncatedSinceAnchor` or `KeyEpochUnknown`.

## When to use it

- Payments, permissions, admin actions, AI agent actions: anything where you must later show the record was not changed.
- You already have Postgres and want the audit rows next to your data, in the same transaction.
- An auditor needs to check the log without access to your database.

## When not to use it

- You need to prevent changes, not detect them. tamperlog detects; it does not stop a database owner.
- You need a public, third-party timestamp. Anchors go where you put them; use a transparency log or a timestamping service for that.
- High-volume telemetry. Single appends are bound by commit latency (about 130 rows per second); batches reach about 24,000 rows per second.

## Where it runs

| From | Use |
|---|---|
| Rust | the `tamperlog` crate: `Chain` in memory, `PgStore` in Postgres |
| Any language, over HTTP | [the HTTP server](server.md) |
| Any storage | `Record::to_json` and `Record::from_json`, see [Custom storage](custom-storage.md) |
| Python | [the Python package](python.md) |
| A browser | [the browser verifier](verify/index.html), nothing is uploaded |
| A shell | `tamperlog verify`, see [Verifying](verifying.md) |

Source: [github.com/satyakwok/tamperlog](https://github.com/satyakwok/tamperlog). License: MIT or Apache-2.0.
