//! The README Postgres example. Needs DATABASE_URL and AUDIT_KEY (32+ chars).
//! Run: cargo run --example postgres --features postgres

// readme-begin
use std::sync::Arc;
use tamperlog::{anchor::read_anchors, pg::*, *};
// readme-end

#[tokio::main]
#[rustfmt::skip]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // readme-begin
    let pool = PgPool::connect(&std::env::var("DATABASE_URL")?).await?;
    let keys = KeyRing::new().with_key(1, std::env::var("AUDIT_KEY")?.into_bytes())?;
    let store = PgStore::new(pool, keys).with_sinks(vec![Arc::new(FileSink::new("anchors.jsonl"))]);
    store.migrate().await?;
    let event = Event::now("billing", "invoice.paid", "user", "pay", serde_json::json!({ "invoice": 42 }));
    store.append(&event).await?;
    store.anchor("billing").await?; // writes the tip to every sink
    println!("{}", store.verify("billing", read_anchors("anchors.jsonl")?).await?);
    // readme-end
    Ok(())
}
