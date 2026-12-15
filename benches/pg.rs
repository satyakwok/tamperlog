//! Postgres benchmarks: append throughput (1 and 8 writers on one chain),
//! batched appends, and paginated verify of a 100k-row chain. Needs
//! DATABASE_URL, else SKIPPED.

#![allow(missing_docs)] // criterion_group! generates undocumented items

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tamperlog::pg::PgStore;
use tamperlog::{Chain, Event, KeyRing, Verifier};

fn keyed() -> KeyRing {
    KeyRing::new().with_key(1, vec![7; 32]).unwrap()
}

fn unique(name: &str) -> String {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("bench-{name}-{n}")
}

fn event(chain: &str, i: u64) -> Event {
    Event::now(
        chain,
        "invoice.paid",
        "user",
        "pay",
        serde_json::json!({ "invoice": i, "amount": 990 }),
    )
}

fn bench_pg(c: &mut Criterion) {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        println!("SKIPPED pg benches: DATABASE_URL is not set");
        return;
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let store = rt.block_on(async {
        let pool = PgPoolOptions::new()
            .max_connections(16)
            .connect(&url)
            .await
            .unwrap();
        let s = PgStore::new(pool, keyed());
        s.migrate().await.unwrap();
        Arc::new(s)
    });

    let mut g = c.benchmark_group("pg_append");
    g.throughput(Throughput::Elements(1));
    g.sample_size(20);
    g.measurement_time(Duration::from_secs(10));
    let chain = unique("seq");
    g.bench_function("1_writer", |b| {
        b.iter_custom(|iters| {
            rt.block_on(async {
                let t = Instant::now();
                for i in 0..iters {
                    store.append(&event(&chain, i)).await.unwrap();
                }
                t.elapsed()
            })
        })
    });
    let chain = unique("par");
    g.bench_function("8_writers_same_chain", |b| {
        b.iter_custom(|iters| {
            rt.block_on(async {
                let t = Instant::now();
                let mut hs = Vec::new();
                for w in 0..8u64 {
                    let (s, c) = (Arc::clone(&store), chain.clone());
                    hs.push(tokio::spawn(async move {
                        for i in (w..iters).step_by(8) {
                            s.append(&event(&c, i)).await.unwrap();
                        }
                    }));
                }
                for h in hs {
                    h.await.unwrap();
                }
                t.elapsed()
            })
        })
    });
    g.finish();

    let mut g = c.benchmark_group("pg_append_batch");
    g.throughput(Throughput::Elements(1_000));
    g.sample_size(10);
    let chain = unique("batch");
    let mut n = 0u64;
    g.bench_function("1000_events_per_call", |b| {
        b.iter(|| {
            let batch: Vec<Event> = (0..1_000).map(|i| event(&chain, n + i)).collect();
            n += 1_000;
            rt.block_on(store.append_batch(&batch)).unwrap();
        })
    });
    g.finish();

    // Prefill 100k rows with bulk inserts (sealed in memory, same format).
    const N: u64 = 100_000;
    let chain = unique("verify");
    let mut mem = Chain::new(chain.clone(), keyed());
    for i in 0..N {
        mem.append(&event(&chain, i)).unwrap();
    }
    rt.block_on(async {
        for batch in mem.records().chunks(10_000) {
            let col = |f: fn(&tamperlog::Record) -> String| batch.iter().map(f).collect::<Vec<_>>();
            sqlx::query(
                "INSERT INTO tamperlog_events (chain_id, row_id, event_time, event_type, actor_type, action, \
                 payload_canonical, payload_hash, prev_hash, event_hash, key_epoch) \
                 SELECT * FROM UNNEST($1::text[], $2::bigint[], $3::text[], $4::text[], $5::text[], $6::text[], \
                 $7::text[], $8::text[], $9::text[], $10::text[], $11::int[])",
            )
            .bind(col(|r| r.chain_id.clone()))
            .bind(batch.iter().map(|r| r.row_id as i64).collect::<Vec<_>>())
            .bind(col(|r| r.event_time.clone()))
            .bind(col(|r| r.event_type.clone()))
            .bind(col(|r| r.actor_type.clone()))
            .bind(col(|r| r.action.clone()))
            .bind(col(|r| r.payload_canonical.clone()))
            .bind(col(|r| r.payload_hash.clone()))
            .bind(batch.iter().map(|r| r.prev_hash.clone()).collect::<Vec<_>>())
            .bind(col(|r| r.event_hash.clone()))
            .bind(batch.iter().map(|r| r.key_epoch as i32).collect::<Vec<_>>())
            .execute(store.pool())
            .await
            .unwrap();
        }
    });
    drop(mem);
    let verifier = Verifier::new(chain.clone(), keyed()).min_epoch(1);
    let mut g = c.benchmark_group("pg_verify");
    g.sample_size(10);
    g.throughput(Throughput::Elements(N));
    g.bench_function("100k_rows_page_1000", |b| {
        b.iter(|| {
            let v = rt
                .block_on(store.verify_with(&chain, &verifier, 1_000))
                .unwrap();
            assert!(v.is_ok(), "{v}");
        })
    });
    g.finish();
}

criterion_group!(benches, bench_pg);
criterion_main!(benches);
