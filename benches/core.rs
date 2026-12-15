//! Core benchmarks: sealing one row, and verifying a 1M-row chain in memory.

#![allow(missing_docs)] // criterion_group! generates undocumented items

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use std::hint::black_box;
use tamperlog::record::seal;
use tamperlog::{Chain, Event, KeyRing, Record, Verifier};

fn event() -> Event {
    Event {
        chain_id: "bench".into(),
        event_type: "invoice.paid".into(),
        actor_type: "user".into(),
        action: "pay".into(),
        event_time: "2026-01-01T00:00:00.000Z".into(),
        payload: serde_json::json!({ "invoice": 42, "amount": 990, "note": "paid by card" }),
    }
}

fn keyed() -> KeyRing {
    KeyRing::new().with_key(1, vec![7; 32]).unwrap()
}

fn bench_seal(c: &mut Criterion) {
    let e = event();
    let prev = "a".repeat(64);
    let mut g = c.benchmark_group("seal");
    g.throughput(Throughput::Elements(1));
    let k = keyed();
    g.bench_function("hmac_epoch1", |b| {
        b.iter(|| seal(black_box(&e), 2, Some(&prev), &k).unwrap())
    });
    let k0 = KeyRing::new();
    g.bench_function("sha256_epoch0", |b| {
        b.iter(|| seal(black_box(&e), 2, Some(&prev), &k0).unwrap())
    });
    g.finish();
}

fn bench_verify(c: &mut Criterion) {
    const N: u64 = 1_000_000;
    let mut chain = Chain::new("bench", keyed());
    let mut e = event();
    for i in 0..N {
        e.payload = serde_json::json!({ "invoice": i, "amount": 990, "note": "paid by card" });
        chain.append(&e).unwrap();
    }
    let rows: &[Record] = chain.records();
    let verifier = Verifier::new("bench", keyed()).min_epoch(1);
    let mut g = c.benchmark_group("verify_in_memory");
    g.sample_size(10);
    g.throughput(Throughput::Elements(N));
    g.bench_function("1m_rows_hmac", |b| {
        b.iter(|| {
            let mut st = verifier.start();
            for r in rows {
                st.push(r);
            }
            let v = st.finish();
            assert!(v.is_ok());
            v
        })
    });
    g.finish();
}

criterion_group!(benches, bench_seal, bench_verify);
criterion_main!(benches);
