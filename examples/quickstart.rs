//! The README example. Run with AUDIT_KEY set to at least 32 characters.

use tamperlog::record::seal;
use tamperlog::{Anchor, AnchorSink, Event, FileSink, KeyRing, Verdict, Verifier};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let keys = KeyRing::new().with_key(1, std::env::var("AUDIT_KEY")?.into_bytes())?;
    let mut rows = Vec::new();
    for i in 0..3 {
        let e = Event::now(
            "billing",
            "invoice.issued",
            "service",
            "create",
            serde_json::json!({ "n": i }),
        );
        let prev = rows
            .last()
            .map(|r: &tamperlog::Record| r.event_hash.clone());
        rows.push(seal(&e, i + 1, prev.as_deref(), &keys)?);
    }
    let sink = FileSink::new(std::env::temp_dir().join("anchors.jsonl"));
    sink.write(&Anchor::for_record(rows.last().unwrap()))?;
    let anchors = tamperlog::anchor::read_anchors(sink.path())?;
    let verdict = Verifier::new("billing", keys)
        .min_epoch(1)
        .with_anchors(anchors)?
        .verify(rows.into_iter().map(Ok::<_, std::convert::Infallible>))?;
    assert!(matches!(verdict, Verdict::Ok { checked: 3, .. }));
    println!("{verdict}");
    Ok(())
}
