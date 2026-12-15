<!-- llms: Anchors catch deleted newest rows: sinks, where to keep them, how often, and verifying with them. -->

# Anchors

A chain cannot tell that its newest rows were deleted: a shorter chain is still a valid chain.
An anchor fixes that. It records the `row_id` and `event_hash` of the newest row, outside the database.
If that row is later missing, verification returns `TruncatedSinceAnchor`. If it is there with another hash, `Broken` with `anchor_mismatch`.

## Write anchors

`FileSink` appends one JSON line per anchor and fsyncs:

```text
{"format":"tamperlog.anchors","version":1}
{"chain_id":"billing","row_id":5,"event_hash":"dd69...","key_epoch":1,"anchored_at":"2026-12-16T02:00:00.000Z"}
```

With `PgStore`, add sinks to the builder and call `anchor` on a schedule:

```rust
# use tamperlog::{ChainId, FileSink, KeyRing, PgStore};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
let store = PgStore::builder(std::env::var("DATABASE_URL")?)
    .keys(KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?)
    .sink(FileSink::new("anchors.jsonl"))
    .connect()
    .await?;
# store.migrate().await?;
let billing = ChainId::new("billing")?;
if let Some(report) = store.anchor(&billing).await? {
    for (sink, outcome) in report.outcomes() {
        println!("{sink}: {outcome:?}");
    }
}
# Ok(())
# }
```

A failing sink never blocks appends. Each write has a time budget, and a sink that keeps failing is skipped for a cooldown; `PgStore::health` shows it.

## Where anchors go

Somewhere the database owner cannot rewrite:

- an object store bucket with retention lock (S3 Object Lock, GCS bucket lock);
- a different host, run by a different team;
- a ticket, email or chat message to people outside the database team.

A file on the database host protects against nothing its administrator does.
To write anywhere else, implement `AnchorSink`:

```rust
use tamperlog::{Anchor, AnchorSink, Error};

struct Outbox(std::sync::Mutex<Vec<String>>);

impl AnchorSink for Outbox {
    fn write(&self, anchor: &Anchor) -> Result<(), Error> {
        // Return Ok only when the anchor is stored durably.
        self.0.lock().unwrap().push(anchor.to_json());
        Ok(())
    }
}
#
# fn main() {
#     let _ = Outbox(Default::default());
# }
```

## How often

Rows newer than the last anchor can be deleted without detection.
Anchor at least as often as you can afford to lose rows silently: every few minutes, or after each batch.

## Verify with anchors

Always pass anchors when verifying: `store.verify(&chain, anchors)`, `chain.verify_with_anchors(anchors)`, `tamperlog verify --anchors anchors.jsonl`.
Without them, deletion of the newest rows is invisible.

Read anchors from the copy the database owner cannot reach, not from a file on the database host.
Anchors for other chains are ignored. Two anchors that disagree about the same row are an error, since one of them is forged.
