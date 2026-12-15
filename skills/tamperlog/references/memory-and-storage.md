# In memory and in other stores

## Chain in memory

```rust
use tamperlog::{Action, Actor, Chain, ChainId, EventType, KeyRing, Verdict};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let keys = KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?;
    let mut chain = Chain::new(ChainId::new("orders")?, keys);
    let created = chain
        .event(EventType::new("order.created")?)
        .actor(Actor::new("user:7")?)
        .action(Action::new("create")?)
        .payload(serde_json::json!({ "order": 5512, "total_cents": 4200 }))
        .build()?;
    chain.append(&created)?;

    let anchor = chain.anchor().expect("the chain has rows");
    match chain.verify_with_anchors([anchor])? {
        Verdict::Ok { checked, .. } => println!("ok: {checked} rows"),
        other => return Err(format!("not verified: {other}").into()),
    }
    Ok(())
}
```

## Any other store

One JSON line per record. One writer per chain at a time, or two writers fork the chain.

```rust
use tamperlog::{Action, Actor, ChainId, Event, EventType, KeyRing, Record, Verifier};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let keys = KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?;
    let chain = ChainId::new("payments")?;

    let mut lines: Vec<String> = Vec::new(); // your store
    let mut tip: Option<Record> = None;
    for amount in [1200, 450] {
        let event = Event::builder(chain.clone(), EventType::new("payment.captured")?)
            .actor(Actor::new("service:billing")?)
            .action(Action::new("capture")?)
            .payload(serde_json::json!({ "amount_cents": amount }))
            .build()?;
        let record = Record::seal(&event, tip.as_ref(), &keys)?;
        lines.push(record.to_json());
        tip = Some(record);
    }

    // Read back: untrusted until verified. try_verify streams with constant memory.
    let verdict = Verifier::new(chain, keys).try_verify(lines.iter().map(|l| Record::from_json(l)))?;
    if !verdict.is_ok() {
        return Err(format!("not verified: {verdict}").into());
    }
    Ok(())
}
```

Store anchors (`Anchor::for_record(&tip).to_json()`) somewhere else, and pass them with `Verifier::with_anchors`.
