<!-- llms: Keep a chain in any store with Record::seal, to_json, from_json and Verifier. -->

# Custom storage

Any store that keeps strings in order can hold a chain: a file, a queue, a key-value store, another database.

- `Record::seal(&event, previous, &keys)` makes the next record.
- `Record::to_json()` turns it into one line of the export format.
- `Record::from_json(line)` reads it back.
- `Verifier` checks the records you read.

```rust
use tamperlog::{Action, Actor, ChainId, Event, EventType, KeyRing, Record, Verdict, Verifier};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let keys = KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?;
    let chain = ChainId::new("payments")?;

    // Write: seal each event after the previous record and store its line.
    let mut store: Vec<String> = Vec::new();
    let mut tip: Option<Record> = None;
    for amount in [1200, 450, 990] {
        let event = Event::builder(chain.clone(), EventType::new("payment.captured")?)
            .actor(Actor::new("service:billing")?)
            .action(Action::new("capture")?)
            .payload(serde_json::json!({ "amount_cents": amount }))
            .build()?;
        let record = Record::seal(&event, tip.as_ref(), &keys)?;
        store.push(record.to_json());
        tip = Some(record);
    }

    // Read: parsed records are untrusted until the verifier says Ok.
    let records = store.iter().map(|line| Record::from_json(line)).collect::<Result<Vec<_>, _>>()?;
    let verdict = Verifier::new(chain.clone(), keys.clone()).verify(records);
    assert!(matches!(verdict, Verdict::Ok { checked: 3, .. }));

    // Edit the stored amount of row 2: verification names it.
    store[1] = store[1].replace("450", "45");
    let records = store.iter().map(|line| Record::from_json(line)).collect::<Result<Vec<_>, _>>()?;
    let verdict = Verifier::new(chain, keys).verify(records);
    assert!(matches!(verdict, Verdict::Broken { row_id: 2, .. }));
    println!("{verdict}");
    Ok(())
}
```

```text
BROKEN at row 2: payload hash mismatch
```

## Rules for your store

- One writer per chain at a time. Two writers that seal after the same tip fork the chain, and verification reports it. `PgStore` takes a lock for this; your store needs its own.
- Keep lines exactly as written. `from_json` rejects unknown fields, floats and oversized lines.
- Keep the order. Rows must come back in `row_id` order.
- To read a large store, pass an iterator of `Result<Record, E>` to `Verifier::try_verify`; memory stays constant.

To produce a file `tamperlog verify` can read, write the header line `{"format":"tamperlog.export","version":1,"chain_id":"payments"}` and then one record per line. See [Specification](spec.md), section 6.
