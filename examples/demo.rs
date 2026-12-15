//! Writes a small demo chain for `assets/demo.tape`: `chain.jsonl` (5 rows)
//! and `anchors.jsonl` (an anchor on the last row), in the current directory.
//! Needs AUDIT_KEYS="1:<64 hex chars>".

use tamperlog::{
    Action, Actor, AnchorSink, Chain, ChainId, EventTime, EventType, FileSink, KeyRing,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let keys = KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?;
    let mut chain = Chain::new(ChainId::new("billing")?, keys);
    for (i, amount) in [120, 450, 990, 75, 300].into_iter().enumerate() {
        let event = chain
            .event(EventType::new("invoice.paid")?)
            .actor(Actor::new("user")?)
            .action(Action::new("pay")?)
            .time(EventTime::new(format!("2026-01-0{}T09:00:00.000Z", i + 1))?)
            .payload(serde_json::json!({ "invoice": 1001 + i, "amount": amount }))
            .build()?;
        chain.append(&event)?;
    }
    chain.export_jsonl(&mut std::fs::File::create("chain.jsonl")?)?;
    let _ = std::fs::remove_file("anchors.jsonl");
    FileSink::new("anchors.jsonl").write(&chain.anchor().expect("5 rows"))?;
    println!("wrote chain.jsonl (5 rows) and anchors.jsonl");
    Ok(())
}
