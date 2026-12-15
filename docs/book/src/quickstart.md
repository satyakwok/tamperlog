<!-- llms: Make a key, append events to a chain and verify it in a few lines of Rust. -->

# Quickstart

Add the crate:

```sh
cargo add tamperlog serde_json
```

Make a key and keep it outside the code and the database:

```sh
export AUDIT_KEYS="1:$(openssl rand -hex 32)"
```

Append two events to an in-memory chain, then verify it:

```rust
use tamperlog::{Action, Actor, Chain, ChainId, EventType, KeyRing, Verdict};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let keys = KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?; // "1:<64 hex chars>"
    let mut chain = Chain::new(ChainId::new("billing")?, keys);

    for invoice in [41, 42] {
        let paid = chain
            .event(EventType::new("invoice.paid")?)
            .actor(Actor::new("user:7")?)
            .action(Action::new("pay")?)
            .payload(serde_json::json!({ "invoice": invoice, "amount_cents": 1999 }))
            .build()?;
        chain.append(&paid)?;
    }

    let anchor = chain.anchor().expect("the chain has rows");
    match chain.verify_with_anchors([anchor])? {
        Verdict::Ok { checked, .. } => println!("OK: {checked} rows"),
        other => return Err(format!("audit log failed verification: {other}").into()),
    }
    Ok(())
}
```

```text
OK: 2 rows
```

Next:

- Store the chain in Postgres: [Postgres](postgres.md).
- Write the audit row in the same transaction as the change: [Transactions](transactions.md).
- Keep the newest hash outside the database: [Anchors](anchors.md).
