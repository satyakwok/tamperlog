//! Property tests: a random keyed chain verifies, and any single tampering
//! of its export (edit, delete, reorder, truncate, wrong key) never verifies
//! as Ok.

use proptest::prelude::*;
use serde_json::Value;
use tamperlog::{
    Action, Actor, Anchor, Chain, ChainId, EventType, ExportReader, KeyRing, Verdict, Verifier,
};

const CHAIN: &str = "prop";

fn ring(key: &[u8]) -> KeyRing {
    KeyRing::new().with_key(1, key.to_vec()).unwrap()
}

/// Build a chain and return its export: the header line and one JSON value
/// per record.
fn build(key: &[u8], payloads: &[(i64, String)]) -> (Chain, String, Vec<Value>) {
    let mut c = Chain::new(ChainId::new(CHAIN).unwrap(), ring(key));
    for (n, s) in payloads {
        let e = c
            .event(EventType::new("item.changed").unwrap())
            .actor(Actor::new("user").unwrap())
            .action(Action::new("update").unwrap())
            .payload(serde_json::json!({ "n": n, "s": s }))
            .build()
            .unwrap();
        c.append(&e).unwrap();
    }
    let mut buf = Vec::new();
    c.export_jsonl(&mut buf).unwrap();
    let text = String::from_utf8(buf).unwrap();
    let mut lines = text.lines();
    let header = lines.next().unwrap().to_string();
    let rows = lines.map(|l| serde_json::from_str(l).unwrap()).collect();
    (c, header, rows)
}

/// Verify an export. A row the reader rejects outright is an `Err`, which
/// also counts as "not Ok".
fn verify(
    key: &[u8],
    header: &str,
    rows: &[Value],
    anchor: &Anchor,
) -> Result<Verdict, tamperlog::Error> {
    let mut file = format!("{header}\n");
    for r in rows {
        file.push_str(&r.to_string());
        file.push('\n');
    }
    let reader = ExportReader::new(file.as_bytes())?;
    Verifier::new(ChainId::new(CHAIN).unwrap(), ring(key))
        .with_anchors([anchor.clone()])?
        .try_verify(reader)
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

/// Change one field of an exported record to a different value.
fn edit(r: &mut Value, field: u8, salt: &str) {
    let flip = |v: &mut Value| {
        let mut h = v.as_str().unwrap().to_string();
        let c = if h.starts_with('0') { "1" } else { "0" };
        h.replace_range(0..1, c);
        *v = Value::String(h);
    };
    let append = |v: &mut Value| *v = Value::String(format!("{}{salt}", v.as_str().unwrap()));
    let bump = |v: &mut Value| *v = Value::from(v.as_u64().unwrap() + 1);
    match field {
        0 => append(&mut r["payload_canonical"]),
        1 => append(&mut r["event_type"]),
        2 => append(&mut r["actor_type"]),
        3 => append(&mut r["action"]),
        4 => r["event_time"] = "2001-01-01T00:00:00.000Z".into(),
        5 => append(&mut r["chain_id"]),
        6 => flip(&mut r["event_hash"]),
        7 => flip(&mut r["payload_hash"]),
        8 => {
            if r["prev_hash"].is_null() {
                r["prev_hash"] = "0".repeat(64).into();
            } else {
                flip(&mut r["prev_hash"]);
            }
        }
        9 => bump(&mut r["row_id"]),
        _ => bump(&mut r["key_epoch"]),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn intact_chain_verifies(
        key in prop::collection::vec(any::<u8>(), 32..48),
        payloads in prop::collection::vec((any::<i32>().prop_map(i64::from), "\\PC{0,12}"), 1..25),
    ) {
        let (chain, header, rows) = build(&key, &payloads);
        let anchor = chain.anchor().unwrap();
        let ok = matches!(verify(&key, &header, &rows, &anchor), Ok(Verdict::Ok { checked, .. }) if checked as usize == rows.len());
        prop_assert!(ok);
    }

    #[test]
    fn single_tampering_never_verifies(
        key in prop::collection::vec(any::<u8>(), 32..48),
        payloads in prop::collection::vec((any::<i32>().prop_map(i64::from), "\\PC{0,12}"), 2..25),
        t in tamper(),
    ) {
        let (chain, header, mut rows) = build(&key, &payloads);
        let n = rows.len();
        let anchor = chain.anchor().unwrap();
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
        let v = verify(&verify_key, &header, &rows, &anchor);
        prop_assert!(!matches!(&v, Ok(v) if v.is_ok()), "{:?} verified as {:?}", t, v);
    }
}
