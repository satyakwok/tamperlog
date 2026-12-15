<!-- llms: Store a payment and its audit row in one transaction. -->

# Audit a payment

The payment row and its audit row commit in one transaction, so there is never a payment without its audit row, or the reverse.

- One chain per merchant, so merchants do not wait on each other's lock.
- Amounts in integer minor units, never floats.
- The actor is who asked, not the service that ran it.

```sh
cargo add tamperlog --features sqlx-08
cargo add sqlx@0.8 --features postgres,runtime-tokio
cargo add tokio --features macros,rt-multi-thread
cargo add serde_json
```

```rust
use tamperlog::{Action, Actor, ChainId, Event, EventType, KeyRing, PgStore};

struct Payment {
    id: i64,
    merchant: i64,
    amount_cents: i64,
    currency: &'static str,
    requested_by: String,
}

async fn capture(
    pool: &sqlx::PgPool,
    audit: &PgStore,
    payment: &Payment,
) -> Result<(), Box<dyn std::error::Error>> {
    let chain = ChainId::new(format!("payments:merchant-{}", payment.merchant))?;
    let event = Event::builder(chain, EventType::new("payment.captured")?)
        .actor(Actor::new(payment.requested_by.as_str())?)
        .action(Action::new("capture")?)
        .payload(serde_json::json!({
            "payment_id": payment.id,
            "amount_cents": payment.amount_cents,
            "currency": payment.currency,
        }))
        .build()?;

    let mut tx = pool.begin().await?;
    sqlx::query("INSERT INTO payments (id, amount_cents, currency, status) VALUES ($1, $2, $3, 'captured')")
        .bind(payment.id)
        .bind(payment.amount_cents)
        .bind(payment.currency)
        .execute(&mut *tx)
        .await?;
    audit.append_in(&mut tx, &event).await?;
    tx.commit().await?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pool = sqlx::PgPool::connect(&std::env::var("DATABASE_URL")?).await?;
    let audit = PgStore::from_pool(pool.clone(), KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?)?;
    audit.migrate().await?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS payments \
         (id bigint PRIMARY KEY, amount_cents bigint NOT NULL, currency text NOT NULL, status text NOT NULL)",
    )
    .execute(&pool)
    .await?;
#   let next: i64 = sqlx::query_scalar("SELECT COALESCE(max(id), 0) + 1 FROM payments").fetch_one(&pool).await?;

    let payment = Payment {
        id: next,
        merchant: 17,
        amount_cents: 1999,
        currency: "EUR",
        requested_by: "user:7".into(),
    };
    capture(&pool, &audit, &payment).await?;

    let chain = ChainId::new("payments:merchant-17")?;
    let verdict = audit.verify(&chain, []).await?;
    assert!(verdict.is_ok(), "{verdict}");
    println!("payment {} captured and audited", payment.id);
    Ok(())
}
```

If the `INSERT` fails, the transaction rolls back and no audit row is stored.
If the audit append fails, the payment is not stored either. Retry the whole transaction.

Anchor each merchant chain on a schedule: see [Anchors](../anchors.md). The check above passes no anchors only to keep the example short.
