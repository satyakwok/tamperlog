//! The README quickstart. Run with AUDIT_KEY set to at least 32 characters.
//! README.md shows the lines between the readme markers; `tests/readme.rs`
//! checks that they match.

// readme-begin
use tamperlog::{Chain, KeyRing};
// readme-end

#[rustfmt::skip]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    // readme-begin
    let keys = KeyRing::new().with_key(1, std::env::var("AUDIT_KEY")?.into_bytes())?;
    let mut chain = Chain::new("billing", keys);
    chain.record("invoice.paid", "user", "pay", serde_json::json!({ "invoice": 42 }))?;
    chain.record("invoice.refunded", "admin", "refund", serde_json::json!({ "invoice": 42 }))?;
    println!("{}", chain.verify()); // OK: 2 rows, last hash 9c1f...
    // readme-end
    Ok(())
}
