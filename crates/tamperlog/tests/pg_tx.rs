//! Caller-owned transactions (feature `sqlx-08`). They need DATABASE_URL and
//! print SKIPPED without it.
#![cfg(feature = "sqlx-08")]

use serde_json::json;
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;
use tamperlog::{Action, Actor, ChainId, Event, EventType, KeyRing, PgStore, Verdict};

fn ring() -> KeyRing {
    KeyRing::new().with_key(1, vec![0x5a; 32]).unwrap()
}

async fn setup(test: &str) -> Option<(PgPool, PgStore)> {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        println!("SKIPPED {test}: DATABASE_URL is not set");
        return None;
    };
    let pool = PgPool::connect(&url).await.unwrap();
    let store = PgStore::from_pool(pool.clone(), ring()).unwrap();
    store.migrate().await.unwrap();
    Some((pool, store))
}

fn chain_id(test: &str) -> ChainId {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    ChainId::new(format!("{test}-{nanos}")).unwrap()
}

fn event(chain: &ChainId, i: u64) -> Event {
    Event::builder(chain.clone(), EventType::new("invoice.paid").unwrap())
        .actor(Actor::new("service").unwrap())
        .action(Action::new("pay").unwrap())
        .payload(json!({ "invoice": i }))
        .build()
        .unwrap()
}

#[tokio::test]
async fn rollback_leaves_no_row() {
    let Some((pool, store)) = setup("rollback_leaves_no_row").await else {
        return;
    };
    let chain = chain_id("tx-rollback");
    let mut tx = pool.begin().await.unwrap();
    let rec = store.append_in(&mut tx, &event(&chain, 1)).await.unwrap();
    assert_eq!(rec.row_id(), 1);
    tx.rollback().await.unwrap();
    assert!(store.tip(&chain).await.unwrap().is_none());
    // The lock is gone with the transaction: a plain append works.
    assert_eq!(store.append(&event(&chain, 2)).await.unwrap().row_id(), 1);
}

#[tokio::test]
async fn commit_stores_the_rows() {
    let Some((pool, store)) = setup("commit_stores_the_rows").await else {
        return;
    };
    let chain = chain_id("tx-commit");
    let mut tx = pool.begin().await.unwrap();
    store.append_in(&mut tx, &event(&chain, 1)).await.unwrap();
    let batch = [event(&chain, 2), event(&chain, 3)];
    let recs = store.append_batch_in(&mut tx, &batch).await.unwrap();
    assert_eq!(recs.iter().map(|r| r.row_id()).collect::<Vec<_>>(), [2, 3]);
    assert!(
        store.tip(&chain).await.unwrap().is_none(),
        "not visible before commit"
    );
    tx.commit().await.unwrap();
    assert_eq!(store.tip(&chain).await.unwrap().unwrap().row_id(), 3);
    let v = store.verify(&chain, []).await.unwrap();
    assert!(matches!(v, Verdict::Ok { checked: 3, .. }), "{v}");
    let page = store.records(&chain, 1, 10).await.unwrap();
    assert_eq!(page.iter().map(|r| r.row_id()).collect::<Vec<_>>(), [2, 3]);
    assert!(store.records(&chain, 3, 10).await.unwrap().is_empty());
    assert!(store.records(&chain, 0, 0).await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_transactions_do_not_fork() {
    let Some((pool, store)) = setup("concurrent_transactions_do_not_fork").await else {
        return;
    };
    let store = Arc::new(store);
    let chain = chain_id("tx-concurrent");
    let mut handles = Vec::new();
    for i in 0..8 {
        let (pool, store, chain) = (pool.clone(), Arc::clone(&store), chain.clone());
        handles.push(tokio::spawn(async move {
            let mut tx = pool.begin().await.unwrap();
            let rec = store.append_in(&mut tx, &event(&chain, i)).await.unwrap();
            // Hold the lock for a while: others must wait, not fork.
            tokio::time::sleep(Duration::from_millis(30)).await;
            if i % 3 == 0 {
                tx.rollback().await.unwrap();
                None
            } else {
                tx.commit().await.unwrap();
                Some(rec.row_id())
            }
        }));
    }
    let mut ids = Vec::new();
    for h in handles {
        ids.extend(h.await.unwrap());
    }
    ids.sort_unstable();
    assert_eq!(ids, (1..=ids.len() as u64).collect::<Vec<_>>());
    let v = store.verify(&chain, []).await.unwrap();
    assert!(
        matches!(v, Verdict::Ok { checked, .. } if checked == ids.len() as u64),
        "{v}"
    );
}

#[tokio::test]
async fn batch_rules_apply_in_transactions() {
    let Some((pool, store)) = setup("batch_rules_apply_in_transactions").await else {
        return;
    };
    let mut tx = pool.begin().await.unwrap();
    assert!(
        store
            .append_batch_in(&mut tx, &[])
            .await
            .unwrap()
            .is_empty()
    );
    let mixed = [event(&chain_id("a"), 1), event(&chain_id("b"), 2)];
    assert!(store.append_batch_in(&mut tx, &mixed).await.is_err());
    tx.rollback().await.unwrap();
}
