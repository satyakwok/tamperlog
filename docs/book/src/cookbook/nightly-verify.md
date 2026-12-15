<!-- llms: Verify every chain each night and alert on any verdict except Ok. -->

# Nightly verify with an alert

Verify every chain once a night and alert on anything but `Ok`.

- Check every chain named in the anchors, not only the chains still in the database: a deleted chain has no rows to find.
- Read the anchors from the copy the database owner cannot reach.
- Any verdict except `Ok` is a failure, including `KeyEpochUnknown`.

```sh
cargo add tamperlog --features sqlx-08
cargo add sqlx@0.8 --features postgres,runtime-tokio
cargo add tokio --features macros,rt-multi-thread
```

```rust
use std::collections::BTreeSet;
use std::process::ExitCode;
use tamperlog::{Anchor, ChainId, KeyRing, PgStore, Verdict};

#[tokio::main]
async fn main() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let pool = sqlx::PgPool::connect(&std::env::var("DATABASE_URL")?).await?;
    let store = PgStore::from_pool(pool.clone(), KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?)?;
#   store.migrate().await?;
#   let anchors_path = std::env::var("ANCHORS").unwrap_or_else(|_| "anchors.jsonl".into());
#   let sink = tamperlog::FileSink::new(&anchors_path);
#   for row in sqlx::query_scalar::<_, String>("SELECT DISTINCT chain_id FROM tamperlog_events").fetch_all(&pool).await? {
#       if let Some(tip) = store.tip(&ChainId::new(row)?).await? {
#           tamperlog::AnchorSink::write(&sink, &Anchor::for_record(&tip))?;
#       }
#   }
    let anchors = Anchor::read_file(std::env::var("ANCHORS").unwrap_or_else(|_| "anchors.jsonl".into()))?;

    // Chains in the anchors, plus chains in the database.
    let mut chains: BTreeSet<String> = anchors.iter().map(|a| a.chain_id().to_string()).collect();
    let in_db: Vec<String> = sqlx::query_scalar("SELECT DISTINCT chain_id FROM tamperlog_events")
        .fetch_all(&pool)
        .await?;
    chains.extend(in_db);

    let mut failures = Vec::new();
    for name in &chains {
        let chain = ChainId::new(name.as_str())?;
        match store.verify(&chain, anchors.iter().cloned()).await? {
            Verdict::Ok { checked, .. } => println!("ok {name}: {checked} rows"),
            other => failures.push(format!("{name}: {other}")),
        }
    }

    if failures.is_empty() {
        return Ok(ExitCode::SUCCESS);
    }
    for failure in &failures {
        eprintln!("AUDIT LOG FAILURE {failure}");
    }
    // Send the alert here: page, chat webhook, email.
    Ok(ExitCode::FAILURE)
}
```

Run it from cron or a scheduled job:

```text
0 3 * * *  ANCHORS=/mnt/offsite/anchors.jsonl /usr/local/bin/audit-nightly || /usr/local/bin/page-oncall "audit log verification failed"
```

## With the CLI only

On a machine that only receives exports:

```sh
#!/bin/sh
set -u
status=0
for export in /srv/audit-exports/*.jsonl; do
  tamperlog verify --input "$export" --anchors /mnt/offsite/anchors.jsonl \
    --key-env AUDIT_KEYS --json > "$export.verdict.json"
  code=$?
  if [ "$code" -ne 0 ]; then
    status=1
    echo "audit verify failed (exit $code): $(cat "$export.verdict.json")" >&2
  fi
done
exit $status
```

Exit code 1 is evidence of tampering. 2 is a missing key, 3 a broken input. Alert on all of them.
