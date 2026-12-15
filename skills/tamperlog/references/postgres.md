# Postgres

Feature `postgres` for `PgStore`; feature `sqlx-08` adds `append_in`, `append_batch_in` and `from_pool`.
Every example reads `DATABASE_URL` and `AUDIT_KEYS` from the environment.

## Store, append, anchor, verify

```rust
use tamperlog::{Action, Actor, Anchor, ChainId, Event, EventType, FileSink, KeyRing, PgStore};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let store = PgStore::builder(std::env::var("DATABASE_URL")?)
        .keys(KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?)
        // In production: a path on storage the database owner cannot rewrite.
        .sink(FileSink::new("anchors.jsonl"))
        .connect()
        .await?;
    store.migrate().await?; // idempotent; run at startup

    let billing = ChainId::new("billing")?;
    let paid = Event::builder(billing.clone(), EventType::new("invoice.paid")?)
        .actor(Actor::new("user:7")?)
        .action(Action::new("pay")?)
        .payload(serde_json::json!({ "invoice": 42, "amount_cents": 1999 }))
        .build()?;
    let record = store.append(&paid).await?;
    println!("row {} hash {}", record.row_id(), record.event_hash());

    // Run this on a schedule (for example every few minutes), not per event.
    store.anchor(&billing).await?;

    let verdict = store.verify(&billing, Anchor::read_file("anchors.jsonl")?).await?;
    if !verdict.is_ok() {
        return Err(format!("audit log failed verification: {verdict}").into());
    }
    Ok(())
}
```

## Many events: append_batch

Up to `PgStore::MAX_BATCH` (10,000) events, all or none, one commit.

```rust
use tamperlog::{Action, Actor, ChainId, Event, EventType, KeyRing, PgStore};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let store = PgStore::connect(&std::env::var("DATABASE_URL")?, KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?).await?;
    store.migrate().await?;
    let imports = ChainId::new("imports")?;
    let events = (1..=1000)
        .map(|line| {
            Event::builder(imports.clone(), EventType::new("row.imported")?)
                .actor(Actor::new("job:nightly-import")?)
                .action(Action::new("import")?)
                .payload(serde_json::json!({ "line": line }))
                .build()
        })
        .collect::<Result<Vec<_>, _>>()?;
    for chunk in events.chunks(PgStore::MAX_BATCH) {
        store.append_batch(chunk).await?;
    }
    Ok(())
}
```

## Same transaction as the change: append_in

```rust
use tamperlog::{Action, Actor, ChainId, Event, EventType, KeyRing, PgStore};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pool = sqlx::PgPool::connect(&std::env::var("DATABASE_URL")?).await?;
    let store = PgStore::from_pool(pool.clone(), KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?)?;
    store.migrate().await?;
    sqlx::query("CREATE TABLE IF NOT EXISTS grants (user_id bigint, role text, PRIMARY KEY (user_id, role))")
        .execute(&pool)
        .await?;

    let access = ChainId::new("access")?;
    let granted = Event::builder(access, EventType::new("role.granted")?)
        .actor(Actor::new("admin:3")?)
        .action(Action::new("grant")?)
        .payload(serde_json::json!({ "user_id": 7, "role": "refunds" }))
        .build()?;

    let mut tx = pool.begin().await?;
    sqlx::query("INSERT INTO grants VALUES (7, 'refunds') ON CONFLICT DO NOTHING")
        .execute(&mut *tx)
        .await?;
    store.append_in(&mut tx, &granted).await?; // holds the chain lock until commit
    tx.commit().await?;
    Ok(())
}
```

- No retry inside `append_in`: on an error, roll back and retry the whole transaction.
- Keep the transaction short; other writers to the same chain wait for it.
- Never `UPDATE` or `DELETE` rows of `tamperlog_events`. A trigger rejects it for application roles, but it is not a security boundary.
