//! The README example. Run with AUDIT_KEY set to at least 32 characters.
//! `tests/readme.rs` checks that README.md shows exactly this code: everything
//! between these doc lines and `#[rustfmt::skip]`, then the body of `main` up to
//! the end marker.

use tamperlog::{record::seal, *};

#[rustfmt::skip]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let keys = KeyRing::new().with_key(1, std::env::var("AUDIT_KEY")?.into_bytes())?;
    let mut rows: Vec<Record> = Vec::new();
    for i in 0..3 {
        let e = Event::now("billing", "invoice.paid", "user", "pay", serde_json::json!({ "n": i }));
        let prev = rows.last().map(|r| r.event_hash.clone());
        rows.push(seal(&e, i + 1, prev.as_deref(), &keys)?);
    }
    let sink = FileSink::new(std::env::temp_dir().join("anchors.jsonl"));
    sink.write(&Anchor::for_record(&rows[2]))?;
    let v = Verifier::new("billing", keys).min_epoch(1).with_anchors(anchor::read_anchors(sink.path())?)?;
    let verdict = v.verify(rows.into_iter().map(Ok::<_, std::convert::Infallible>))?;
    assert!(matches!(verdict, Verdict::Ok { checked: 3, .. }));
    println!("{verdict}"); // OK: 3 rows, last hash ...
    // README example ends here.
    Ok(())
}
