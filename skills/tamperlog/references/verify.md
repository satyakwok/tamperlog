# Verifying, verdicts and keys

## Act on a verdict

`Verdict` and `BreakReason` are `#[non_exhaustive]`: match with a wildcard arm, and treat everything except `Ok` as a failure.

```rust
use tamperlog::{BreakReason, Chain, ChainId, KeyRing, Verdict};

fn describe(verdict: &Verdict) -> Result<u64, String> {
    match verdict {
        Verdict::Ok { checked, .. } => Ok(*checked),
        Verdict::Broken { row_id, reason: BreakReason::SeqGap { expected, .. }, .. } => {
            Err(format!("row {row_id}: expected row {expected}; rows deleted or reordered"))
        }
        Verdict::Broken { row_id, reason, .. } => Err(format!("row {row_id}: {reason} ({})", reason.code())),
        Verdict::TruncatedSinceAnchor { anchor, .. } => {
            Err(format!("anchored row {} is missing: newest rows deleted", anchor.row_id()))
        }
        Verdict::KeyEpochUnknown { row_id, epoch, .. } => {
            Err(format!("row {row_id} uses key epoch {epoch}, which was not supplied"))
        }
        other => Err(format!("not verified: {other}")),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let chain = Chain::new(ChainId::new("orders")?, KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?);
    assert_eq!(describe(&chain.verify()), Ok(0));
    Ok(())
}
```

## Check an export file

`ExportCheck` runs the checks of `tamperlog verify` and gives the same exit code and JSON.

```rust
use std::fs::File;
use std::io::BufReader;
use tamperlog::{Action, Actor, Anchor, AnchorSink, Chain, ChainId, EventType, ExportCheck, FileSink, KeyRing};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let keys = KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?;
    let dir = std::env::temp_dir().join(format!("tamperlog-skill-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let (export, anchors) = (dir.join("chain.jsonl"), dir.join("anchors.jsonl"));

    // Produce the two files (normally PgStore::export_jsonl and a FileSink).
    let mut chain = Chain::new(ChainId::new("billing")?, keys.clone());
    let event = chain.event(EventType::new("invoice.paid")?)
        .actor(Actor::new("user:7")?)
        .action(Action::new("pay")?)
        .build()?;
    chain.append(&event)?;
    chain.export_jsonl(&mut File::create(&export)?)?;
    FileSink::new(&anchors).write(&chain.anchor().expect("one row"))?;

    let report = ExportCheck::new(keys)
        .expect_chain(chain.id())
        .anchors(Anchor::read_file(&anchors)?)
        .run(BufReader::new(File::open(&export)?));
    println!("{}", report.to_json()); // {"result":"ok","exit_code":0,...}
    std::fs::remove_dir_all(&dir)?;
    if !report.is_ok() {
        std::process::exit(report.exit_code().into());
    }
    Ok(())
}
```

From a shell or CI job (`cargo install tamperlog`):

```sh
tamperlog verify --input chain.jsonl --anchors anchors.jsonl --key-env AUDIT_KEYS --chain billing --json
# exit 0 intact, 1 tampering evidence, 2 unknown key epoch, 3 usage or input error
```

## Rotate keys

Add a higher epoch; keep the old ones while rows use them.
For `PgStore` or the server, change `AUDIT_KEYS` from `"1:<old hex>"` to `"1:<old hex>,2:<new hex>"` and restart. In memory:

```rust
use tamperlog::{Action, Actor, Chain, ChainId, EventType, KeyRing, Verdict};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut chain = Chain::new(ChainId::new("billing")?, KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?);
    let paid = |chain: &Chain| {
        chain.event(EventType::new("invoice.paid")?).actor(Actor::new("user:7")?).action(Action::new("pay")?).build()
    };
    let e = paid(&chain)?;
    assert_eq!(chain.append(&e)?.key_epoch(), 1);

    let new_key = vec![9; 32]; // from your secret store
    chain.rotate_key(2, new_key)?;
    let e = paid(&chain)?;
    assert_eq!(chain.append(&e)?.key_epoch(), 2); // new rows use the highest epoch

    assert!(matches!(chain.verify(), Verdict::Ok { checked: 2, .. })); // epoch 1 rows still verify
    Ok(())
}
```

Never reuse an epoch number for a different key, and never drop an epoch that rows still use: those rows would return `KeyEpochUnknown`.
