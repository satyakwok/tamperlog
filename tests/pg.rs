//! Postgres tests. They need DATABASE_URL and print SKIPPED without it.
#![cfg(feature = "postgres")]

use serde_json::json;
use sqlx::PgPool;
use std::sync::Arc;
use tamperlog::{
    Action, Actor, Anchor, BreakReason, ChainId, Event, EventType, ExportReader, FileSink,
    HealthStatus, KeyRing, PgStore, Verdict, Verifier,
};

fn url(test: &str) -> Option<String> {
    let url = std::env::var("DATABASE_URL").ok();
    if url.is_none() {
        println!("SKIPPED {test}: DATABASE_URL is not set");
    }
    url
}

async fn store(test: &str, keys: KeyRing) -> Option<PgStore> {
    let s = PgStore::connect(&url(test)?, keys).await.unwrap();
    s.migrate().await.unwrap();
    Some(s)
}

/// A raw pool, for playing the attacker with direct SQL access.
async fn raw_pool() -> PgPool {
    PgPool::connect(&std::env::var("DATABASE_URL").unwrap())
        .await
        .unwrap()
}

fn chain_id(test: &str) -> ChainId {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    ChainId::new(format!("{test}-{nanos}")).unwrap()
}

fn event(chain: &ChainId, i: u64) -> Event {
    Event::builder(chain.clone(), EventType::new("invoice.issued").unwrap())
        .actor(Actor::new("service").unwrap())
        .action(Action::new("create").unwrap())
        .payload(json!({ "invoice": i }))
        .build()
        .unwrap()
}

fn ring() -> KeyRing {
    KeyRing::new().with_key(1, vec![0x5a; 32]).unwrap()
}

/// Run `sql` with triggers disabled for this session, as an attacker with
/// owner rights would.
async fn tamper(sql: &str, chain: &ChainId, row: i64) {
    let mut tx = raw_pool().await.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(sql)
        .bind(chain.as_str())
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
        ids.push(h.await.unwrap().row_id());
    }
    ids.sort_unstable();
    assert_eq!(ids, (1..=40).collect::<Vec<u64>>());
    let v = s.verify(&chain, []).await.unwrap();
    assert!(matches!(v, Verdict::Ok { checked: 40, .. }), "{v}");
}

#[tokio::test]
async fn append_anchor_export_and_verify_offline() {
    let Some(url) = url("append_anchor_export_and_verify_offline") else {
        return;
    };
    let dir = std::env::temp_dir().join(format!("tamperlog-pg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let anchors_path = dir.join("anchors.jsonl");
    let _ = std::fs::remove_file(&anchors_path);
    // Small pages exercise the pagination path.
    let s = PgStore::builder(url)
        .keys(ring())
        .sink(FileSink::new(&anchors_path))
        .page_size(3)
        .connect()
        .await
        .unwrap();
    s.migrate().await.unwrap();
    let chain = chain_id("export");
    for i in 0..7 {
        s.append(&event(&chain, i)).await.unwrap();
    }
    let report = s.anchor(&chain).await.unwrap().unwrap();
    assert_eq!(report.written(), 1);
    assert_eq!(report.anchor().row_id(), 7);
    let outcomes: Vec<_> = report.outcomes().map(|(n, _)| n.to_string()).collect();
    assert_eq!(outcomes, [format!("file:{}", anchors_path.display())]);

    let anchors = Anchor::read_file(&anchors_path).unwrap();
    let verifier = Verifier::new(chain.clone(), ring())
        .with_anchors(anchors.clone())
        .unwrap();
    let v = s.verify_with(&verifier).await.unwrap();
    assert!(matches!(v, Verdict::Ok { checked: 7, .. }), "{v}");
    // Resume from a checkpoint: only rows after it are read.
    let resumed = Verifier::new(chain.clone(), ring()).resume_from(anchors[0].clone());
    assert!(matches!(
        s.verify_with(&resumed).await.unwrap(),
        Verdict::Ok { checked: 0, .. }
    ));

    let mut buf = Vec::new();
    assert_eq!(s.export_jsonl(&chain, &mut buf).await.unwrap(), 7);
    let rows = ExportReader::new(buf.as_slice()).unwrap();
    assert_eq!(rows.chain_id(), &chain);
    let offline = Verifier::new(chain.clone(), ring())
        .with_anchors(anchors)
        .unwrap();
    assert!(offline.try_verify(rows).unwrap().is_ok());

    let h = s
        .health(&chain, Anchor::read_file(&anchors_path).unwrap())
        .await;
    assert_eq!(h.status(), HealthStatus::Healthy, "{:?}", h);
    let names: Vec<_> = h.components().map(|c| c.name().to_string()).collect();
    assert_eq!(names[0], "chain");
    assert!(h.components().next().unwrap().is_critical());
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
    tamper(
        "UPDATE tamperlog_events SET actor_type = 'user' WHERE chain_id = $1 AND row_id = $2",
        &chain,
        3,
    )
    .await;
    let v = s.verify(&chain, []).await.unwrap();
    assert!(
        matches!(
            v,
            Verdict::Broken {
                row_id: 3,
                reason: BreakReason::EventHashMismatch,
                ..
            }
        ),
        "{v}"
    );

    let chain2 = chain_id("tamper-tail");
    for i in 0..6 {
        s.append(&event(&chain2, i)).await.unwrap();
    }
    let anchor2 = Anchor::for_record(&s.tip(&chain2).await.unwrap().unwrap());
    tamper(
        "DELETE FROM tamperlog_events WHERE chain_id = $1 AND row_id >= $2",
        &chain2,
        5,
    )
    .await;
    assert!(
        s.verify(&chain2, []).await.unwrap().is_ok(),
        "no anchor: not detectable"
    );
    let v = s.verify(&chain2, [anchor2.clone()]).await.unwrap();
    assert!(
        matches!(&v, Verdict::TruncatedSinceAnchor { anchor, .. } if *anchor == anchor2),
        "{v}"
    );
}

#[tokio::test]
async fn append_only_trigger_rejects_update() {
    let Some(s) = store("append_only_trigger_rejects_update", KeyRing::new()).await else {
        return;
    };
    let chain = chain_id("trigger");
    s.append(&event(&chain, 1)).await.unwrap();
    let err = sqlx::query("UPDATE tamperlog_events SET action = 'x' WHERE chain_id = $1")
        .bind(chain.as_str())
        .execute(&raw_pool().await)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("append-only"), "{err}");
}

#[tokio::test]
async fn key_rotation_in_the_database() {
    let Some(old) = store("key_rotation_in_the_database", KeyRing::new()).await else {
        return;
    };
    let url = url("key_rotation_in_the_database").unwrap();
    let chain = chain_id("rotate");
    old.append(&event(&chain, 1)).await.unwrap();
    let r2 = ring().with_key(2, vec![0x77; 32]).unwrap();
    let e1 = PgStore::connect(&url, ring()).await.unwrap();
    e1.append(&event(&chain, 2)).await.unwrap();
    let e2 = PgStore::builder(url.as_str())
        .keys(r2.clone())
        .min_epoch(0)
        .connect()
        .await
        .unwrap();
    let last = e2.append(&event(&chain, 3)).await.unwrap();
    assert_eq!(last.key_epoch(), 2);
    assert!(e2.verify(&chain, []).await.unwrap().is_ok());
    // Without the legacy opt-in, the epoch-0 first row is rejected.
    let strict = PgStore::connect(&url, r2).await.unwrap();
    assert!(!strict.verify(&chain, []).await.unwrap().is_ok());
    let v = old.verify(&chain, []).await.unwrap();
    assert!(
        matches!(
            v,
            Verdict::KeyEpochUnknown {
                row_id: 2,
                epoch: 1,
                ..
            }
        ),
        "{v}"
    );
}

#[tokio::test]
async fn hashes_are_recomputable_in_sql() {
    let Some(legacy) = store("hashes_are_recomputable_in_sql", KeyRing::new()).await else {
        return;
    };
    let url = url("hashes_are_recomputable_in_sql").unwrap();
    let chain = chain_id("sql");
    legacy.append(&event(&chain, 1)).await.unwrap();
    let key = vec![0x5a; 32];
    let keyed = PgStore::connect(&url, KeyRing::new().with_key(1, key.clone()).unwrap())
        .await
        .unwrap();
    keyed.append(&event(&chain, 2)).await.unwrap();
    let pool = raw_pool().await;
    sqlx::query("CREATE EXTENSION IF NOT EXISTS pgcrypto")
        .execute(&pool)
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
    .bind(chain.as_str())
    .bind(&key)
    .fetch_all(&pool)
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
    let mixed = [event(&chain, 0), event(&chain_id("other"), 1)];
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
            assert_eq!(w[1].row_id(), w[0].row_id() + 1);
        }
    }
    let v = s.verify(&chain, []).await.unwrap();
    assert!(matches!(v, Verdict::Ok { checked: 201, .. }), "{v}");
}
