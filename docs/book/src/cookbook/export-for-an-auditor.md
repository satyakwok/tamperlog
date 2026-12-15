<!-- llms: Export a chain, check it, and hand over files an auditor can verify without your database. -->

# Export for an auditor

An auditor can check a chain without access to your database.
They need three things, from different places:

| File | From | Why separate |
|---|---|---|
| `chain.jsonl`, the export | you | it comes from the database under audit |
| `anchors.jsonl` | whoever keeps anchors out of the database owner's reach | a forged export cannot match independent anchors |
| the keys, `"1:<hex>"` | a separate channel | they let anyone write valid rows, so they never travel with the files |

```sh
cargo add tamperlog --features postgres
cargo add tokio --features macros,rt-multi-thread
```

```rust
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use tamperlog::{Anchor, ChainId, ExportCheck, KeyRing, PgStore};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let keys = KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?;
    let store = PgStore::connect(&std::env::var("DATABASE_URL")?, keys.clone()).await?;
#   store.migrate().await?;
    let chain = ChainId::new("billing")?;
#   let e = tamperlog::Event::builder(chain.clone(), tamperlog::EventType::new("invoice.paid")?).actor(tamperlog::Actor::new("user:7")?).action(tamperlog::Action::new("pay")?).build()?;
#   let tip = store.append(&e).await?;
#   tamperlog::AnchorSink::write(&tamperlog::FileSink::new("anchors.jsonl"), &Anchor::for_record(&tip))?;

    // Write the export.
    let mut out = BufWriter::new(File::create("chain.jsonl")?);
    let rows = store.export_jsonl(&chain, &mut out).await?;
    out.flush()?;

    // Check it before handing it over, with the same checks the auditor runs.
    let report = ExportCheck::new(keys)
        .expect_chain(&chain)
        .anchors(Anchor::read_file("anchors.jsonl")?)
        .run(BufReader::new(File::open("chain.jsonl")?));
    println!("exported {rows} rows: {}", report.to_json());
    assert!(report.is_ok(), "do not hand over a failing export");
    Ok(())
}
```

## The auditor's side

Any of these gives the same verdict:

```sh
tamperlog verify --input chain.jsonl --anchors anchors.jsonl --key-env AUDIT_KEYS --chain billing --json
python3 tools/verify.py verify --input chain.jsonl --anchors anchors.jsonl --key-env AUDIT_KEYS --chain billing --json
```

Or the [browser verifier](../verify/index.html): drop both files, paste the keys. Nothing is uploaded.

`tools/verify.py` needs only Python, and the [specification](../spec.md) lets the auditor write their own verifier.
Record the SHA-256 of both files (`sha256sum chain.jsonl anchors.jsonl`) in the audit report, so the checked files can be identified later.
