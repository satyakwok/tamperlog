//! Postgres tests. They need DATABASE_URL and print SKIPPED without it.
#![cfg(feature = "postgres")]

use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use tamperlog::anchor::{FileSink, read_anchors};
use tamperlog::anchorer::{Anchorer, AnchorerConfig};
use tamperlog::jsonl::JsonlReader;
use tamperlog::pg::PgStore;
use tamperlog::verify::BreakReason;
use tamperlog::{Event, KeyRing, Record, Verdict, Verifier};

async fn store(test: &str, keys: KeyRing) -> Option<PgStore> {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        println!("SKIPPED {test}: DATABASE_URL is not set");
        return None;
    };
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&url)
        .await
        .unwrap();
    let s = PgStore::new(pool, keys);
    s.migrate().await.unwrap();
    Some(s)
}

fn chain_id(test: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{test}-{nanos}")
}

fn event(chain: &str, i: u64) -> Event {
    Event::now(
        chain,
        "invoice.issued",
        "service",
        "create",
        json!({"invoice": i}),
    )
}

fn ring() -> KeyRing {
    KeyRing::new().with_key(1, vec![0x5a; 32]).unwrap()
}

/// Run `sql` with triggers disabled for this session, as an attacker with
/// owner rights would.
async fn tamper(s: &PgStore, sql: &str, chain: &str, row: i64) {
    let mut tx = s.pool().begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(sql)
        .bind(chain)
        .bind(row)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_appends_do_not_fork_the_chain() {
    let Some(s) = store("concurrent_appends_do_not_fork_the_chain", ring()).await else {
        return;
    };
    let s = Arc::new(s);
    let chain = chain_id("concurrent");
    let mut handles = Vec::new();
    for i in 0..40 {
        let s = Arc::clone(&s);
        let chain = chain.clone();
        handles.push(tokio::spawn(async move {
            s.append(&event(&chain, i)).await.unwrap()
        }));
    }
    let mut ids = Vec::new();
    for h in handles {
        ids.push(h.await.unwrap().row_id);
    }
    ids.sort_unstable();
    assert_eq!(ids, (1..=40).collect::<Vec<u64>>());
    let v = s.verify(&chain, vec![]).await.unwrap();
    assert!(matches!(v, Verdict::Ok { checked: 40, .. }), "{v}");
}

#[tokio::test]
async fn append_anchor_export_and_verify_offline() {
    let Some(s) = store("append_anchor_export_and_verify_offline", ring()).await else {
        return;
    };
    let dir = std::env::temp_dir().join(format!("tamperlog-pg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let anchors_path = dir.join("anchors.jsonl");
    let _ = std::fs::remove_file(&anchors_path);
    let s = s.with_anchorer(Anchorer::new(
        vec![Arc::new(FileSink::new(&anchors_path))],
        AnchorerConfig::default(),
    ));
    let chain = chain_id("export");
    for i in 0..7 {
        s.append(&event(&chain, i)).await.unwrap();
    }
    let report = s.anchor(&chain).await.unwrap().unwrap();
    assert_eq!(report.written(), 1);
    assert_eq!(report.anchor.row_id, 7);

    let anchors = read_anchors(&anchors_path).unwrap();
    // Small pages exercise the pagination path.
    let verifier = Verifier::new(&chain, ring())
        .with_anchors(anchors.clone())
        .unwrap();
    let v = s.verify_with(&chain, &verifier, 3).await.unwrap();
    assert!(matches!(v, Verdict::Ok { checked: 7, .. }), "{v}");

    let mut buf = Vec::new();
    assert_eq!(s.export_jsonl(&chain, &mut buf).await.unwrap(), 7);
    let rows = JsonlReader::<_, Record>::new(std::io::Cursor::new(buf));
    let offline = Verifier::new(&chain, ring()).with_anchors(anchors).unwrap();
    assert!(offline.verify(rows).unwrap().is_ok());

    let h = s.health(&chain, read_anchors(&anchors_path).unwrap()).await;
    assert!(h.is_healthy(), "{:?}", h.components());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn database_tampering_is_detected() {
    let Some(s) = store("database_tampering_is_detected", ring()).await else {
        return;
    };
    let chain = chain_id("tamper");
    for i in 0..6 {
        s.append(&event(&chain, i)).await.unwrap();
    }
    let anchor = tamperlog::Anchor::for_record(&s.tip(&chain).await.unwrap().unwrap());

    tamper(
        &s,
        "UPDATE tamperlog_events SET actor_type = 'user' WHERE chain_id = $1 AND row_id = $2",
        &chain,
        3,
    )
    .await;
    let v = s.verify(&chain, vec![]).await.unwrap();
    assert_eq!(
        v,
        Verdict::Broken {
            row_id: 3,
            reason: BreakReason::EventHashMismatch
        }
    );

    let chain2 = chain_id("tamper-tail");
    for i in 0..6 {
        s.append(&event(&chain2, i)).await.unwrap();
    }
    let anchor2 = tamperlog::Anchor::for_record(&s.tip(&chain2).await.unwrap().unwrap());
    tamper(
        &s,
        "DELETE FROM tamperlog_events WHERE chain_id = $1 AND row_id >= $2",
        &chain2,
        5,
    )
    .await;
    assert!(
        s.verify(&chain2, vec![]).await.unwrap().is_ok(),
        "no anchor: not detectable"
    );
    let v = s.verify(&chain2, vec![anchor2.clone()]).await.unwrap();
    assert_eq!(v, Verdict::TruncatedSinceAnchor { anchor: anchor2 });
    let _ = anchor;
}

#[tokio::test]
async fn append_only_trigger_rejects_update() {
    let Some(s) = store("append_only_trigger_rejects_update", KeyRing::new()).await else {
        return;
    };
    let chain = chain_id("trigger");
    s.append(&event(&chain, 1)).await.unwrap();
    let err = sqlx::query("UPDATE tamperlog_events SET action = 'x' WHERE chain_id = $1")
        .bind(&chain)
        .execute(s.pool())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("append-only"), "{err}");
}

#[tokio::test]
async fn key_rotation_in_the_database() {
    let Some(old) = store("key_rotation_in_the_database", KeyRing::new()).await else {
        return;
    };
    let chain = chain_id("rotate");
    old.append(&event(&chain, 1)).await.unwrap();
    let r2 = ring().with_key(2, vec![0x77; 32]).unwrap();
    let pool = old.pool().clone();
    let e1 = PgStore::new(pool.clone(), ring());
    e1.append(&event(&chain, 2)).await.unwrap();
    let e2 = PgStore::new(pool, r2.clone()).with_min_epoch(0);
    let last = e2.append(&event(&chain, 3)).await.unwrap();
    assert_eq!(last.key_epoch, 2);
    assert!(e2.verify(&chain, vec![]).await.unwrap().is_ok());
    // Without the legacy opt-in, the epoch-0 first row is rejected.
    let strict = PgStore::new(e2.pool().clone(), r2);
    assert!(!strict.verify(&chain, vec![]).await.unwrap().is_ok());
    let v = old.verify(&chain, vec![]).await.unwrap();
    assert_eq!(
        v,
        Verdict::KeyEpochUnknown {
            row_id: 2,
            epoch: 1
        }
    );
}

#[tokio::test]
async fn hashes_are_recomputable_in_sql() {
    let Some(legacy) = store("hashes_are_recomputable_in_sql", KeyRing::new()).await else {
        return;
    };
    let chain = chain_id("sql");
    legacy.append(&event(&chain, 1)).await.unwrap();
    let key = vec![0x5a; 32];
    let keyed = PgStore::new(
        legacy.pool().clone(),
        KeyRing::new().with_key(1, key.clone()).unwrap(),
    );
    keyed.append(&event(&chain, 2)).await.unwrap();
    sqlx::query("CREATE EXTENSION IF NOT EXISTS pgcrypto")
        .execute(legacy.pool())
        .await
        .unwrap();
    let rows: Vec<(i64, bool, bool)> = sqlx::query_as(
        "WITH t AS (
           SELECT row_id, key_epoch, payload_hash, event_hash, payload_canonical,
                  convert_to(concat_ws('|', coalesce(prev_hash, ''), payload_hash, event_type,
                             actor_type, action, event_time, chain_id), 'UTF8') AS input
           FROM tamperlog_events WHERE chain_id = $1)
         SELECT row_id,
                encode(sha256(convert_to(payload_canonical, 'UTF8')), 'hex') = payload_hash,
                CASE WHEN key_epoch = 0 THEN encode(sha256(input), 'hex')
                     ELSE encode(hmac(input, $2, 'sha256'), 'hex') END = event_hash
         FROM t ORDER BY row_id",
    )
    .bind(&chain)
    .bind(&key)
    .fetch_all(legacy.pool())
    .await
    .unwrap();
    assert_eq!(rows, vec![(1, true, true), (2, true, true)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn append_batch_links_and_does_not_fork() {
    let Some(s) = store("append_batch_links_and_does_not_fork", ring()).await else {
        return;
    };
    let s = Arc::new(s);
    let chain = chain_id("batch");
    assert!(s.append_batch(&[]).await.unwrap().is_empty());
    let mixed = [event(&chain, 0), event("other-chain", 1)];
    assert!(s.append_batch(&mixed).await.is_err());
    s.append(&event(&chain, 0)).await.unwrap();
    let mut handles = Vec::new();
    for w in 0..4u64 {
        let (s, chain) = (Arc::clone(&s), chain.clone());
        handles.push(tokio::spawn(async move {
            let batch: Vec<Event> = (0..50).map(|i| event(&chain, w * 100 + i)).collect();
            s.append_batch(&batch).await.unwrap()
        }));
    }
    for h in handles {
        let recs = h.await.unwrap();
        for w in recs.windows(2) {
            assert_eq!(w[1].row_id, w[0].row_id + 1);
        }
    }
    let v = s.verify(&chain, vec![]).await.unwrap();
    assert!(matches!(v, Verdict::Ok { checked: 201, .. }), "{v}");
}
