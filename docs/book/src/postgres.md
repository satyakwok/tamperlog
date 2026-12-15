<!-- llms: PgStore: migration, locked appends, batches, paging, verification, export and settings. -->

# Postgres

Feature `postgres` adds `PgStore`: a table, a per-chain lock so concurrent writers cannot fork a chain, paginated verification, export and anchoring.

```sh
cargo add tamperlog --features postgres
cargo add tokio --features macros,rt-multi-thread
cargo add serde_json
```

```rust
use tamperlog::{Action, Actor, Anchor, ChainId, Event, EventType, FileSink, KeyRing, PgStore};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let store = PgStore::builder(std::env::var("DATABASE_URL")?)
        .keys(KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?)
        .sink(FileSink::new("anchors.jsonl"))
        .connect()
        .await?;
    store.migrate().await?; // safe to run on every start

    let billing = ChainId::new("billing")?;
    let paid = Event::builder(billing.clone(), EventType::new("invoice.paid")?)
        .actor(Actor::new("user:7")?)
        .action(Action::new("pay")?)
        .payload(serde_json::json!({ "invoice": 42, "amount_cents": 1999 }))
        .build()?;
    let record = store.append(&paid).await?;
    println!("stored row {}", record.row_id());

    store.anchor(&billing).await?; // writes the tip to every sink
    let verdict = store.verify(&billing, Anchor::read_file("anchors.jsonl")?).await?;
    if !verdict.is_ok() {
        return Err(format!("audit log failed verification: {verdict}").into());
    }
    Ok(())
}
```

## The table

`migrate` creates `tamperlog_events` and a trigger that rejects `UPDATE`, `DELETE` and `TRUNCATE`.
The trigger stops mistakes by application roles. It is not a security boundary: a table owner can disable it. Detecting that is the job of the hash chain and the anchors.

Never `UPDATE` or `DELETE` rows of `tamperlog_events`, and never edit the migration SQL. To retire old rows, export the chain and keep the export; there is no supported delete.

## Writing

| Call | Use it for |
|---|---|
| `append(&event)` | one event; takes the chain lock, commits, retries on conflicts |
| `append_batch(&events)` | up to `PgStore::MAX_BATCH` (10,000) events, all or none, one commit |
| `append_in(&mut tx, &event)` | inside your own transaction, feature `sqlx-08`; see [Transactions](transactions.md) |

Single appends are bound by commit latency: about 130 rows per second for one writer.
`append_batch` with 1,000 events reaches about 24,000 rows per second.

```rust
# use tamperlog::{Action, Actor, ChainId, Event, EventType, KeyRing, PgStore};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let store = PgStore::connect(&std::env::var("DATABASE_URL")?, KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?).await?;
# store.migrate().await?;
let imports = ChainId::new("imports")?;
let events = (1..=500)
    .map(|line| {
        Event::builder(imports.clone(), EventType::new("row.imported")?)
            .actor(Actor::new("job:nightly-import")?)
            .action(Action::new("import")?)
            .payload(serde_json::json!({ "line": line }))
            .build()
    })
    .collect::<Result<Vec<_>, _>>()?;
let records = store.append_batch(&events).await?;
println!("stored rows {}..={}", records[0].row_id(), records[records.len() - 1].row_id());
# Ok(())
# }
```

## Reading

`records(&chain, after_row_id, limit)` returns one page of rows, at most `PgStore::MAX_PAGE` (10,000).
`tip(&chain)` returns the newest row.
Rows read this way are untrusted until a verifier returns `Ok` for them.

## Verifying and exporting

`verify(&chain, anchors)` pages through the chain with constant memory.
`export_jsonl(&chain, writer)` writes the export file that `tamperlog verify` reads; see [Verifying](verifying.md).

`health(&chain, anchors)` reports chain verification and the state of each anchor sink, for a health endpoint.

## Settings

| Builder call | Default |
|---|---|
| `max_connections(n)` | 10 |
| `append_attempts(n)` | 6 attempts, with backoff, on serialization failures, deadlocks and lock timeouts |
| `page_size(n)` | 1,000 rows per page in `verify` and `export_jsonl` |
| `min_epoch(n)` | 1 when the ring has keys |
| `anchor_write_timeout(d)` | 2 s per sink write |
| `anchor_failure_threshold(n)`, `anchor_cooldown(d)` | a sink is skipped after 3 failures, for 30 s |

PostgreSQL 14 or newer.

## TLS

Enable one TLS feature and say what you require in the URL:

```sh
cargo add tamperlog --features postgres,tls-rustls     # or tls-native-tls (uses OpenSSL on Linux)
export DATABASE_URL="postgres://app:secret@db.internal:5432/app?sslmode=verify-full"
```

| Feature | TLS library | Root certificates |
|---|---|---|
| `tls-rustls` | rustls (ring) | built-in Mozilla roots (webpki-roots) |
| `tls-native-tls` | the platform's: OpenSSL, Secure Transport, SChannel | the system store |

- `sslmode=require` encrypts but does not check the server certificate. `verify-full` also checks the certificate and host name; use it outside a private network. Add `&sslrootcert=/path/ca.pem` for a private CA.
- Without a TLS feature, a server that requires TLS refuses the connection, and the error says "SQLx was built without TLS support". With the default `sslmode=prefer`, a server that also accepts plain connections gets an unencrypted one, without an error.
