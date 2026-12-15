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

fn run_cli(args: &[&str], keys: &str, stdin: Option<&[u8]>) -> (i32, String) {
    use std::io::Write;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tamperlog"));
    cmd.arg("verify")
        .args(args)
        .arg("--key-env")
        .arg("TL_TEST_KEYS");
    cmd.env("TL_TEST_KEYS", keys);
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let mut pipe = child.stdin.take().unwrap();
    if let Some(data) = stdin {
        pipe.write_all(data).unwrap();
    }
    drop(pipe);
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

/// Regressions from the security review.
#[test]
fn review_regressions() {
    use tamperlog::Chain;
    let d = dir("review");
    let keys = format!("1:{KEY_HEX}");
    let ring = KeyRing::parse(&keys).unwrap();
    let export = |c: &Chain, name: &str| {
        let p = d.join(name);
        let mut f = std::fs::File::create(&p).unwrap();
        c.export_jsonl(&mut f).unwrap();
        p
    };
    let mut billing = Chain::new("billing", ring.clone());
    let mut other = Chain::new("billing-test", ring.clone());
    let mut unkeyed = Chain::new("billing", KeyRing::new());
    for i in 0..3 {
        for c in [&mut billing, &mut other, &mut unkeyed] {
            c.record("invoice.paid", "user", "pay", json!({ "i": i }))
                .unwrap();
        }
    }
    let anchors = d.join("anchors.jsonl");
    FileSink::new(&anchors)
        .write(&billing.anchor().unwrap())
        .unwrap();
    let a = anchors.to_str().unwrap();

    // A different chain handed over in place of the anchored one.
    let p = export(&other, "other.jsonl");
    let (code, out) = run_cli(
        &["--input", p.to_str().unwrap(), "--anchors", a],
        &keys,
        None,
    );
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("none of the 1 anchors"), "{out}");

    // An unkeyed rewrite is rejected by default when keys are given.
    let p = export(&unkeyed, "unkeyed.jsonl");
    let (code, out) = run_cli(&["--input", p.to_str().unwrap()], &keys, None);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("key epoch below"), "{out}");

    // Input from a pipe is read once and verifies.
    let mut buf = Vec::new();
    billing.export_jsonl(&mut buf).unwrap();
    let (code, out) = run_cli(
        &["--input", "/dev/stdin", "--anchors", a],
        &keys,
        Some(&buf),
    );
    assert_eq!(code, 0, "{out}");

    // Conflicting anchors are tampering evidence, not an input error.
    let mut forged = billing.anchor().unwrap();
    forged.event_hash = "0".repeat(64);
    FileSink::new(&anchors).write(&forged).unwrap();
    let p = export(&billing, "billing.jsonl");
    let (code, out) = run_cli(
        &["--input", p.to_str().unwrap(), "--anchors", a],
        &keys,
        None,
    );
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("conflicting anchors"), "{out}");
    std::fs::remove_dir_all(&d).unwrap();
}
