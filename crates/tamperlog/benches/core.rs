//! Core benchmarks: sealing one row, and verifying a 1M-row chain in memory.

#![allow(missing_docs)] // the criterion macros generate undocumented items

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use std::hint::black_box;
use tamperlog::{
    Action, Actor, Chain, ChainId, Event, EventTime, EventType, KeyRing, Record, Verifier,
};

fn event(i: u64) -> Event {
    Event::builder(
        ChainId::new("bench").unwrap(),
        EventType::new("invoice.paid").unwrap(),
    )
    .actor(Actor::new("user").unwrap())
    .action(Action::new("pay").unwrap())
    .time(EventTime::new("2026-01-01T00:00:00.000Z").unwrap())
    .payload(serde_json::json!({ "invoice": i, "amount": 990, "note": "paid by card" }))
    .build()
    .unwrap()
}

fn keyed() -> KeyRing {
    KeyRing::new().with_key(1, vec![7; 32]).unwrap()
}

fn bench_seal(c: &mut Criterion) {
    let e = event(42);
    let mut g = c.benchmark_group("seal");
    g.throughput(Throughput::Elements(1));
    for (name, k) in [("hmac_epoch1", keyed()), ("sha256_epoch0", KeyRing::new())] {
        let prev = Record::seal(&e, None, &k).unwrap();
        g.bench_function(name, |b| {
            b.iter(|| Record::seal(black_box(&e), Some(&prev), &k).unwrap())
        });
    }
    g.finish();
}

fn bench_verify(c: &mut Criterion) {
    const N: u64 = 1_000_000;
    let mut chain = Chain::new(ChainId::new("bench").unwrap(), keyed());
    for i in 0..N {
        chain.append(&event(i)).unwrap();
    }
    let rows: &[Record] = chain.records();
    let verifier = Verifier::new(ChainId::new("bench").unwrap(), keyed());
    let mut g = c.benchmark_group("verify_in_memory");
    g.sample_size(10);
    g.throughput(Throughput::Elements(N));
    g.bench_function("1m_rows_hmac", |b| {
        b.iter(|| {
            let v = verifier.verify(rows.iter().cloned());
            assert!(v.is_ok());
            v
        })
    });
    g.finish();
}

criterion_group!(benches, bench_seal, bench_verify);
criterion_main!(benches);
