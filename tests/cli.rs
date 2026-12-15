//! End-to-end checks of the offline `tamperlog verify` command.

use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Command;
use tamperlog::KeyRing;
use tamperlog::anchor::{Anchor, AnchorSink, FileSink};
use tamperlog::jsonl::write_line;
use tamperlog::record::{Event, Record, seal};

const KEY_HEX: &str = "4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b";

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("tamperlog-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn build(n: u64) -> Vec<Record> {
    let keys = KeyRing::parse(&format!("1:{KEY_HEX}")).unwrap();
    let mut out: Vec<Record> = Vec::new();
    for i in 1..=n {
        let e = Event {
            chain_id: "orders".into(),
            event_type: "order.paid".into(),
            actor_type: "service".into(),
            action: "update".into(),
            event_time: format!("2026-05-01T00:00:{:02}.000Z", i),
            payload: json!({"order": i}),
        };
        let prev = out.last().map(|r| r.event_hash.clone());
        out.push(seal(&e, i, prev.as_deref(), &keys).unwrap());
    }
    out
}

fn write_chain(path: &Path, rows: &[Record]) {
    let mut f = std::fs::File::create(path).unwrap();
    for r in rows {
        write_line(&mut f, r).unwrap();
    }
}

fn verify(chain: &Path, anchors: Option<&Path>, key: Option<&str>) -> (i32, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tamperlog"));
    cmd.arg("verify").arg("--input").arg(chain);
    if let Some(a) = anchors {
        cmd.arg("--anchors").arg(a);
    }
    cmd.env_remove("TL_TEST_KEYS");
    if let Some(k) = key {
        cmd.arg("--key-env")
            .arg("TL_TEST_KEYS")
            .env("TL_TEST_KEYS", k);
    }
    let out = cmd.output().unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn verify_exit_codes() {
    let d = dir("codes");
    let rows = build(5);
    let chain = d.join("chain.jsonl");
    let anchors = d.join("anchors.jsonl");
    FileSink::new(&anchors)
        .write(&Anchor::for_record(&rows[4]))
        .unwrap();
    let good_key = format!("1:{KEY_HEX}");

    write_chain(&chain, &rows);
    let (code, out) = verify(&chain, Some(&anchors), Some(&good_key));
    assert_eq!(code, 0, "{out}");
    assert!(out.starts_with("OK: 5 rows"), "{out}");

    let (code, out) = verify(&chain, Some(&anchors), None);
    assert_eq!(code, 2, "{out}");

    let wrong = format!("1:{}", "11".repeat(32));
    let (code, out) = verify(&chain, Some(&anchors), Some(&wrong));
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("BROKEN at row 1"), "{out}");

    write_chain(&chain, &rows[..3]);
    let (code, out) = verify(&chain, Some(&anchors), Some(&good_key));
    assert_eq!(code, 1, "{out}");
    assert!(out.starts_with("TRUNCATED"), "{out}");

    let (code, out) = verify(&chain, None, Some(&good_key));
    assert_eq!(
        code, 0,
        "tail deletion without an anchor is not detectable: {out}"
    );

    std::fs::write(&chain, "{\"v\":1,").unwrap();
    let (code, _) = verify(&chain, None, Some(&good_key));
    assert_eq!(code, 3);
    std::fs::remove_dir_all(&d).unwrap();
}
