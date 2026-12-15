//! Shared verification vectors in `tests/vectors/verify/`.
//!
//! Each case is an export, an optional anchors file, a key spec and the
//! expected `tamperlog verify --json` output. Other verifiers (SPEC.md,
//! `tools/verify.py`, the Python and browser bindings) run the same cases.
//!
//! The files are frozen: this test rebuilds every case and fails if a file
//! would change, then runs the CLI on each case and compares its output with
//! `expected`. To write the files for a new case, run with
//! `TAMPERLOG_BLESS=1` and review the diff.

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use tamperlog::{Action, Actor, ChainId, Event, EventTime, EventType, KeyRing, Record};

const K1: &str = "0707070707070707070707070707070707070707070707070707070707070707";
const K2: &str = "0909090909090909090909090909090909090909090909090909090909090909";
const AMOUNTS: [u64; 5] = [120, 450, 990, 75, 300];

fn ring(spec: &str) -> KeyRing {
    KeyRing::parse(spec).unwrap()
}

fn event(chain: &str, i: usize) -> Event {
    Event::builder(
        ChainId::new(chain).unwrap(),
        EventType::new("payment.captured").unwrap(),
    )
    .actor(Actor::new("service:billing").unwrap())
    .action(Action::new("capture").unwrap())
    .time(EventTime::new(format!("2026-05-01T09:00:0{i}.000Z")).unwrap())
    .payload(json!({ "amount": AMOUNTS[(i - 1) % 5], "payment": i }))
    .build()
    .unwrap()
}

/// Rows 1..=n of `chain`; row i is sealed with `rings[i-1]`.
fn rows(chain: &str, rings: &[KeyRing]) -> Vec<Record> {
    let mut out: Vec<Record> = Vec::new();
    for (i, keys) in rings.iter().enumerate() {
        let r = Record::seal(&event(chain, i + 1), out.last(), keys).unwrap();
        out.push(r);
    }
    out
}

fn keyed(n: usize) -> Vec<Record> {
    rows("payments", &vec![ring(&format!("1:{K1}")); n])
}

fn export(chain: &str, lines: &[String]) -> String {
    let mut s =
        format!("{{\"format\":\"tamperlog.export\",\"version\":1,\"chain_id\":\"{chain}\"}}\n");
    for l in lines {
        s.push_str(l);
        s.push('\n');
    }
    s
}

fn lines(rows: &[Record]) -> Vec<String> {
    rows.iter().map(Record::to_json).collect()
}

fn anchor_line(chain: &str, row_id: u64, hash: &str, epoch: u32) -> String {
    json!({
        "v": 1,
        "chain_id": chain,
        "row_id": row_id,
        "event_hash": hash,
        "key_epoch": epoch,
        "anchored_at": "2026-05-01T10:00:00.000Z"
    })
    .to_string()
}

fn anchors(lines: &[String]) -> String {
    let mut s = String::from("{\"format\":\"tamperlog.anchors\",\"version\":1}\n");
    for l in lines {
        s.push_str(l);
        s.push('\n');
    }
    s
}

fn anchor_for(r: &Record) -> String {
    anchor_line(r.chain_id(), r.row_id(), r.event_hash(), r.key_epoch())
}

/// Change one field of a record line, as someone with write access would.
fn set(line: &str, field: &str, value: Value) -> String {
    let mut v: Value = serde_json::from_str(line).unwrap();
    v[field] = value;
    v.to_string()
}

struct Case {
    name: &'static str,
    export: String,
    anchors: Option<String>,
    keys: Option<String>,
    min_epoch: Option<u32>,
    chain: Option<&'static str>,
}

impl Case {
    fn new(name: &'static str, export: String) -> Self {
        Case {
            name,
            export,
            anchors: None,
            keys: Some(format!("1:{K1}")),
            min_epoch: None,
            chain: None,
        }
    }
    fn anchors(mut self, a: String) -> Self {
        self.anchors = Some(a);
        self
    }
    fn keys(mut self, k: Option<String>) -> Self {
        self.keys = k;
        self
    }
    fn min_epoch(mut self, m: u32) -> Self {
        self.min_epoch = Some(m);
        self
    }
    fn chain(mut self, c: &'static str) -> Self {
        self.chain = Some(c);
        self
    }
}

#[allow(clippy::vec_init_then_push)] // each case is built next to the data it needs
fn cases() -> Vec<Case> {
    let five = keyed(5);
    let l5 = lines(&five);
    let tip = anchors(&[anchor_for(&five[4])]);
    let both = format!("1:{K1},2:{K2}");
    let rotated = rows(
        "payments",
        &[
            ring(&format!("1:{K1}")),
            ring(&format!("1:{K1}")),
            ring(&format!("1:{K1}")),
            ring(&both),
            ring(&both),
        ],
    );
    let legacy = rows("legacy", &vec![KeyRing::new(); 3]);
    let regression = rows("payments", &[ring(&both), ring(&format!("1:{K1}"))]);

    let mut c = Vec::new();
    c.push(Case::new("ok_keyed", export("payments", &l5)).anchors(tip.clone()));
    c.push(
        Case::new("ok_key_rotation", export("payments", &lines(&rotated)))
            .anchors(anchors(&[anchor_for(&rotated[4])]))
            .keys(Some(both.clone())),
    );
    c.push(
        Case::new("ok_legacy_epoch0", export("legacy", &lines(&legacy)))
            .anchors(anchors(&[anchor_for(&legacy[2])]))
            .keys(None),
    );
    c.push(Case::new("ok_empty", export("payments", &[])));
    c.push(Case::new(
        "ok_tail_deleted_without_anchors",
        export("payments", &l5[..3]),
    ));
    c.push(
        Case::new("ok_older_anchor", export("payments", &l5))
            .anchors(anchors(&[anchor_for(&five[1]), anchor_for(&five[4])])),
    );

    let mut x = l5.clone();
    x[2] = x[2].replace("\\\"amount\\\":990", "\\\"amount\\\":99");
    c.push(Case::new("broken_payload_edited", export("payments", &x)).anchors(tip.clone()));

    let mut x = l5.clone();
    let payload = "{\"amount\":99,\"payment\":3}";
    x[2] = set(&x[2], "payload_canonical", json!(payload));
    let sha = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(payload.as_bytes()));
    x[2] = set(&x[2], "payload_hash", json!(sha));
    c.push(
        Case::new("broken_payload_and_hash_recomputed", export("payments", &x))
            .anchors(tip.clone()),
    );

    let mut x = l5.clone();
    x[1] = set(&x[1], "actor_type", json!("admin"));
    c.push(Case::new("broken_metadata_edited", export("payments", &x)).anchors(tip.clone()));

    let mut x = l5.clone();
    x.remove(2);
    c.push(Case::new("broken_middle_row_deleted", export("payments", &x)).anchors(tip.clone()));

    c.push(
        Case::new("broken_oldest_row_deleted", export("payments", &l5[1..])).anchors(tip.clone()),
    );

    let mut x = l5.clone();
    x.swap(1, 2);
    c.push(Case::new("broken_rows_reordered", export("payments", &x)).anchors(tip.clone()));

    let mut x = l5.clone();
    x[2] = set(&x[2], "prev_hash", json!("ab".repeat(32)));
    c.push(Case::new("broken_prev_hash", export("payments", &x)).anchors(tip.clone()));

    let mut x = l5.clone();
    x[0] = set(&x[0], "prev_hash", json!("ab".repeat(32)));
    c.push(Case::new("broken_genesis_has_prev", export("payments", &x)).anchors(tip.clone()));

    let mut x = l5.clone();
    x[1] = set(&x[1], "chain_id", json!("other"));
    c.push(Case::new("broken_row_from_other_chain", export("payments", &x)).anchors(tip.clone()));

    c.push(
        Case::new(
            "broken_epoch_regression",
            export("payments", &lines(&regression)),
        )
        .keys(Some(both.clone())),
    );
    c.push(Case::new(
        "broken_unkeyed_rows_with_keys",
        export("legacy", &lines(&legacy)),
    ));
    c.push(
        Case::new(
            "broken_epoch_below_min_epoch",
            export("payments", &lines(&rotated)),
        )
        .keys(Some(both.clone()))
        .min_epoch(2),
    );
    c.push(
        Case::new("broken_wrong_key", export("payments", &l5))
            .anchors(tip.clone())
            .keys(Some(format!("1:{K2}"))),
    );
    c.push(
        Case::new("broken_anchor_mismatch", export("payments", &l5)).anchors(anchors(&[
            anchor_line("payments", 3, &"cd".repeat(32), 1),
            anchor_for(&five[4]),
        ])),
    );

    let mut x = l5.clone();
    x[1] = set(
        &x[1],
        "event_hash",
        json!(five[1].event_hash().to_uppercase()),
    );
    c.push(Case::new("broken_invalid_record", export("payments", &x)).anchors(tip.clone()));

    let mut x = l5.clone();
    x[1] = set(&x[1], "actor_type", json!("admin"));
    x[3] = "{\"v\":1,".to_string();
    c.push(Case::new("broken_stops_before_bad_line", export("payments", &x)).anchors(tip.clone()));

    c.push(Case::new("truncated_tail_deleted", export("payments", &l5[..3])).anchors(tip.clone()));
    c.push(Case::new("truncated_all_rows_deleted", export("payments", &[])).anchors(tip.clone()));

    c.push(
        Case::new("key_epoch_unknown", export("payments", &lines(&rotated)))
            .anchors(anchors(&[anchor_for(&rotated[4])])),
    );

    c.push(
        Case::new("cli_chain_id_mismatch", export("payments", &l5))
            .anchors(tip.clone())
            .chain("orders"),
    );
    c.push(
        Case::new("cli_no_anchor_for_chain", export("payments", &l5))
            .anchors(anchors(&[anchor_line("orders", 1, &"cd".repeat(32), 1)])),
    );
    c.push(
        Case::new("cli_conflicting_anchors", export("payments", &l5)).anchors(anchors(&[
            anchor_for(&five[2]),
            anchor_line("payments", 3, &"cd".repeat(32), 1),
        ])),
    );

    let mut x = l5.clone();
    x[2] = "{\"v\":1,".to_string();
    c.push(Case::new("error_bad_json", export("payments", &x)).anchors(tip.clone()));
    c.push(Case::new(
        "error_unknown_export_version",
        export("payments", &l5).replacen("\"version\":1", "\"version\":2", 1),
    ));
    let mut x = l5.clone();
    x[0] = set(&x[0], "note", json!("hi"));
    c.push(Case::new("error_unknown_field", export("payments", &x)));
    let mut x = l5.clone();
    x[0] = x[0].replacen("\"row_id\":1", "\"row_id\":1.0", 1);
    c.push(Case::new("error_float_row_id", export("payments", &x)));
    c.push(Case::new("error_short_key", export("payments", &l5)).keys(Some("1:0707".into())));
    c.push(Case::new(
        "error_missing_header",
        l5.iter().map(|l| format!("{l}\n")).collect(),
    ));
    c
}

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/verify")
}

fn run_cli(case: &Value, files: &Path) -> Value {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tamperlog"));
    cmd.arg("verify")
        .arg("--json")
        .arg("--input")
        .arg(files.join(case["export"].as_str().unwrap()))
        .env_remove("TAMPERLOG_VECTOR_KEYS");
    if let Some(a) = case["anchors"].as_str() {
        cmd.arg("--anchors").arg(files.join(a));
    }
    if let Some(k) = case["keys"].as_str() {
        cmd.arg("--key-env")
            .arg("TAMPERLOG_VECTOR_KEYS")
            .env("TAMPERLOG_VECTOR_KEYS", k);
    }
    if let Some(m) = case["min_epoch"].as_u64() {
        cmd.arg("--min-epoch").arg(m.to_string());
    }
    if let Some(c) = case["chain"].as_str() {
        cmd.arg("--chain").arg(c);
    }
    let out = cmd.output().unwrap();
    let mut v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        v["exit_code"].as_i64(),
        out.status.code().map(i64::from),
        "exit code in JSON and process agree"
    );
    // File paths in messages depend on where the test runs.
    if let Some(m) = v.get_mut("message") {
        let text = m
            .as_str()
            .unwrap()
            .replace(&format!("{}/", files.display()), "");
        *m = json!(text);
    }
    v
}

#[test]
fn verify_vectors_are_frozen_and_match_the_cli() {
    let bless = std::env::var_os("TAMPERLOG_BLESS").is_some();
    let files = dir().join("files");
    let index_path = dir().join("cases.json");
    let mut wanted: BTreeMap<String, String> = BTreeMap::new();
    let mut index = Vec::new();
    for case in cases() {
        let export = format!("{}.export.jsonl", case.name);
        wanted.insert(export.clone(), case.export.clone());
        let anchors = case.anchors.as_ref().map(|a| {
            let name = format!("{}.anchors.jsonl", case.name);
            wanted.insert(name.clone(), a.clone());
            name
        });
        index.push(json!({
            "name": case.name,
            "export": export,
            "anchors": anchors,
            "keys": case.keys,
            "min_epoch": case.min_epoch,
            "chain": case.chain,
        }));
    }
    let old: Vec<Value> = std::fs::read_to_string(&index_path)
        .ok()
        .map(|s| serde_json::from_str(&s).unwrap())
        .unwrap_or_default();
    if bless {
        std::fs::create_dir_all(&files).unwrap();
        for (name, body) in &wanted {
            std::fs::write(files.join(name), body).unwrap();
        }
    }
    for (name, body) in &wanted {
        let on_disk = std::fs::read_to_string(files.join(name))
            .unwrap_or_else(|_| panic!("{name} is missing; run with TAMPERLOG_BLESS=1"));
        assert_eq!(&on_disk, body, "{name} changed; vectors are frozen");
    }
    for case in &mut index {
        let got = run_cli(case, &files);
        let name = case["name"].as_str().unwrap();
        let prev = old.iter().find(|o| o["name"] == case["name"]);
        match prev {
            Some(p) if !bless => {
                assert_eq!(p["expected"], got, "{name}: CLI output changed");
                let mut p = p.clone();
                p["expected"] = Value::Null;
                let mut c = case.clone();
                c["expected"] = Value::Null;
                assert_eq!(p, c, "{name}: case definition changed");
            }
            None if !bless => panic!("{name} is new; run with TAMPERLOG_BLESS=1"),
            _ => {}
        }
        case["expected"] = got;
    }
    if !bless {
        assert_eq!(old.len(), index.len(), "cases were removed; bless");
    } else {
        let text = serde_json::to_string_pretty(&index).unwrap() + "\n";
        std::fs::write(&index_path, text).unwrap();
    }
}
