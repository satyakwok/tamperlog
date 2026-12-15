<!-- llms: append_in and append_batch_in: commit the audit row in the same sqlx transaction as the business change. -->

# Transactions

With feature `sqlx-08`, the audit row commits in the same transaction as the business change.
Both are stored, or neither is.

```sh
cargo add tamperlog --features sqlx-08
cargo add sqlx@0.8 --features postgres,runtime-tokio
```

```rust
use tamperlog::{Action, Actor, ChainId, Event, EventType, KeyRing, PgStore};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pool = sqlx::PgPool::connect(&std::env::var("DATABASE_URL")?).await?;
    let store = PgStore::from_pool(pool.clone(), KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?)?;
    store.migrate().await?;
#   sqlx::query("CREATE TABLE IF NOT EXISTS invoices (id bigint PRIMARY KEY, paid bool NOT NULL)")
#       .execute(&pool).await?;
#   sqlx::query("INSERT INTO invoices VALUES (42, false) ON CONFLICT (id) DO UPDATE SET paid = false")
#       .execute(&pool).await?;

    let billing = ChainId::new("billing")?;
    let paid = Event::builder(billing.clone(), EventType::new("invoice.paid")?)
        .actor(Actor::new("user:7")?)
        .action(Action::new("pay")?)
        .payload(serde_json::json!({ "invoice": 42, "amount_cents": 1999 }))
        .build()?;

    let mut tx = pool.begin().await?;
    sqlx::query("UPDATE invoices SET paid = true WHERE id = 42")
        .execute(&mut *tx)
        .await?;
    store.append_in(&mut tx, &paid).await?;
    tx.commit().await?; // the invoice and its audit row commit together
    Ok(())
}
```

## What to know

- `append_in` takes the same per-chain lock as `append`. The lock is held until you commit or roll back, so keep the transaction short.
- There is no retry inside. On an error, roll back and retry the whole transaction.
- Your `lock_timeout` applies to the chain lock.
- Under `REPEATABLE READ` or `SERIALIZABLE`, a concurrent writer can make the insert fail with a unique violation. Retry the transaction.
- `append_batch_in(&mut tx, &events)` stores many events in the same way.
- `PgStore::from_pool` reuses your pool. `PgStore::builder(url).build_with_pool(pool)` does the same with anchor sinks and settings.

The feature ties tamperlog to sqlx 0.8. A later sqlx gets a new feature; `sqlx-08` stays.
