//! Keep records in your own storage: here a `Vec<String>`, one JSON line per
//! record. Any store that keeps strings in order works the same way.

use serde_json::json;
use tamperlog::{Action, Actor, ChainId, Event, EventType, KeyRing, Record, Verdict, Verifier};

fn main() -> Result<(), tamperlog::Error> {
    let keys = KeyRing::new().with_key(1, vec![7; 32])?;
    let chain = ChainId::new("payments")?;

    // Write: seal each event after the previous record and store its line.
    let mut store: Vec<String> = Vec::new();
    let mut tip: Option<Record> = None;
    for amount in [1200, 450, 990] {
        let event = Event::builder(chain.clone(), EventType::new("payment.captured")?)
            .actor(Actor::new("service:billing")?)
            .action(Action::new("capture")?)
            .payload(json!({ "amount_cents": amount }))
            .build()?;
        let record = Record::seal(&event, tip.as_ref(), &keys)?;
        store.push(record.to_json());
        tip = Some(record);
    }

    // Read back. Parsed records are untrusted until the verifier says Ok.
    let records = store
        .iter()
        .map(|line| Record::from_json(line))
        .collect::<Result<Vec<_>, _>>()?;
    let verdict = Verifier::new(chain.clone(), keys.clone()).verify(records);
    println!("{verdict}");
    assert!(matches!(verdict, Verdict::Ok { checked: 3, .. }));

    // Edit the stored amount of the second record: verification names it.
    store[1] = store[1].replace("450", "45");
    let records = store
        .iter()
        .map(|line| Record::from_json(line))
        .collect::<Result<Vec<_>, _>>()?;
    let verdict = Verifier::new(chain, keys).verify(records);
    println!("{verdict}");
    assert!(matches!(verdict, Verdict::Broken { row_id: 2, .. }));
    Ok(())
}
