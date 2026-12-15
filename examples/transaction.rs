//! Write the audit row in the same transaction as the business change, so
//! both commit or neither does. Needs DATABASE_URL.
//! Run: cargo run --example transaction --features sqlx-08

use serde_json::json;
use tamperlog::{Action, Actor, ChainId, Event, EventType, KeyRing, PgStore};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pool = sqlx::PgPool::connect(&std::env::var("DATABASE_URL")?).await?;
    let keys = KeyRing::new().with_key(1, vec![7; 32])?; // use KeyRing::parse(env) in production
    let store = PgStore::from_pool(pool.clone(), keys)?;
    store.migrate().await?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS example_invoices (id bigint PRIMARY KEY, paid bool NOT NULL)",
    )
    .execute(&pool)
    .await?;
    sqlx::query("INSERT INTO example_invoices VALUES (42, false) ON CONFLICT (id) DO UPDATE SET paid = false")
        .execute(&pool)
        .await?;

    let billing = ChainId::new("billing-example")?;
    let paid = Event::builder(billing.clone(), EventType::new("invoice.paid")?)
        .actor(Actor::new("user:7")?)
        .action(Action::new("pay")?)
        .payload(json!({ "invoice": 42, "amount_cents": 1999 }))
        .build()?;

    let mut tx = pool.begin().await?;
    sqlx::query("UPDATE example_invoices SET paid = true WHERE id = 42")
        .execute(&mut *tx)
        .await?;
    let record = store.append_in(&mut tx, &paid).await?;
    tx.commit().await?; // the invoice and its audit row commit together

    println!("stored row {} of {}", record.row_id(), billing.as_str());
    println!("{}", store.verify(&billing, []).await?);
    Ok(())
}
