//! The README Postgres example. Needs DATABASE_URL and AUDIT_KEYS="1:<64 hex chars>".
//! Run: cargo run --example postgres --features postgres

// readme-begin
use tamperlog::{Action, Actor, Anchor, ChainId, Event, EventType, FileSink, KeyRing, PgStore};
// readme-end

#[tokio::main]
#[rustfmt::skip]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // readme-begin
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
    // readme-end
    Ok(())
}
