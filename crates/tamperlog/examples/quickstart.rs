//! The README quickstart. Run with AUDIT_KEYS="1:<64 hex chars>".
//! README.md shows the lines between the readme markers; `tests/readme.rs`
//! checks that they match.

// readme-begin
use tamperlog::{Action, Actor, Chain, ChainId, EventType, KeyRing};
// readme-end

#[rustfmt::skip]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    // readme-begin
    let keys = KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?; // "1:<64 hex chars>"
    let mut chain = Chain::new(ChainId::new("billing")?, keys);
    let paid = chain.event(EventType::new("invoice.paid")?)
        .actor(Actor::new("user")?)
        .action(Action::new("pay")?)
        .payload(serde_json::json!({ "invoice": 42 }))
        .build()?;
    chain.append(&paid)?;
    println!("{}", chain.verify()); // OK: 1 row, last hash 9c1f...
    // readme-end
    Ok(())
}
