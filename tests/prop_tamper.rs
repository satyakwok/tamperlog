//! Property tests: a random keyed chain verifies, and any single tampering
//! (edit, delete, reorder, truncate, wrong key) never verifies as Ok.

use proptest::prelude::*;
use std::convert::Infallible;
use tamperlog::{Anchor, Chain, KeyRing, Record, Verdict, Verifier};

const CHAIN: &str = "prop";

fn build(key: &[u8], payloads: &[(i64, String)]) -> Vec<Record> {
    let mut c = Chain::new(CHAIN, KeyRing::new().with_key(1, key.to_vec()).unwrap());
    for (n, s) in payloads {
        c.record(
            "item.changed",
            "user",
            "update",
            serde_json::json!({ "n": n, "s": s }),
        )
        .unwrap();
    }
    c.records().to_vec()
}

fn verify(key: &[u8], rows: &[Record], anchor: &Anchor) -> Verdict {
    Verifier::new(CHAIN, KeyRing::new().with_key(1, key.to_vec()).unwrap())
        .min_epoch(1)
        .with_anchors([anchor.clone()])
        .unwrap()
        .verify(rows.iter().cloned().map(Ok::<_, Infallible>))
        .unwrap()
}

#[derive(Debug, Clone)]
enum Tamper {
    EditField { row: usize, field: u8, salt: String },
    Delete { row: usize },
    Reorder { a: usize, b: usize },
    Truncate { keep: usize },
    WrongKey { byte: u8 },
}

fn tamper() -> impl Strategy<Value = Tamper> {
    prop_oneof![
        (any::<usize>(), 0u8..11, "[a-z]{1,6}").prop_map(|(row, field, salt)| Tamper::EditField {
            row,
            field,
            salt
        }),
        any::<usize>().prop_map(|row| Tamper::Delete { row }),
        (any::<usize>(), any::<usize>()).prop_map(|(a, b)| Tamper::Reorder { a, b }),
        any::<usize>().prop_map(|keep| Tamper::Truncate { keep }),
        any::<u8>().prop_map(|byte| Tamper::WrongKey { byte }),
    ]
}

/// Change one field of `r` to a different value.
fn edit(r: &mut Record, field: u8, salt: &str) {
    let flip = |h: &mut String| {
        let c = if h.starts_with('0') { "1" } else { "0" };
        h.replace_range(0..1, c);
    };
    match field {
        0 => r.payload_canonical.push_str(salt),
        1 => r.event_type.push_str(salt),
        2 => r.actor_type.push_str(salt),
        3 => r.action.push_str(salt),
        4 => r.event_time = "2001-01-01T00:00:00.000Z".into(),
        5 => r.chain_id.push_str(salt),
        6 => flip(&mut r.event_hash),
        7 => flip(&mut r.payload_hash),
        8 => match r.prev_hash.as_mut() {
            Some(h) => flip(h),
            None => r.prev_hash = Some("0".repeat(64)),
        },
        9 => r.row_id += 1,
        _ => r.key_epoch += 1,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn intact_chain_verifies(
        key in prop::collection::vec(any::<u8>(), 32..48),
        payloads in prop::collection::vec((any::<i32>().prop_map(i64::from), "\\PC{0,12}"), 1..25),
    ) {
        let rows = build(&key, &payloads);
        let anchor = Anchor::for_record(rows.last().unwrap());
        let ok = matches!(verify(&key, &rows, &anchor), Verdict::Ok { checked, .. } if checked as usize == rows.len());
        prop_assert!(ok);
    }

    #[test]
    fn single_tampering_never_verifies(
        key in prop::collection::vec(any::<u8>(), 32..48),
        payloads in prop::collection::vec((any::<i32>().prop_map(i64::from), "\\PC{0,12}"), 2..25),
        t in tamper(),
    ) {
        let mut rows = build(&key, &payloads);
        let n = rows.len();
        let anchor = Anchor::for_record(&rows[n - 1]);
        let mut verify_key = key.clone();
        match &t {
            Tamper::EditField { row, field, salt } => {
                let before = rows[row % n].clone();
                edit(&mut rows[row % n], *field, salt);
                prop_assume!(rows[row % n] != before);
            }
            Tamper::Delete { row } => { rows.remove(row % n); }
            Tamper::Reorder { a, b } => {
                let (a, b) = (a % n, b % n);
                prop_assume!(a != b);
                rows.swap(a, b);
            }
            Tamper::Truncate { keep } => rows.truncate(keep % n),
            Tamper::WrongKey { byte } => {
                verify_key[0] ^= byte | 1;
            }
        }
        let v = verify(&verify_key, &rows, &anchor);
        prop_assert!(!v.is_ok(), "{:?} verified as {}", t, v);
    }
}
