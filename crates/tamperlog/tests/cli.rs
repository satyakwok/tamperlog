//! End-to-end checks of the offline `tamperlog verify` command.

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;
use tamperlog::{
    Action, Actor, Anchor, AnchorSink, Chain, ChainId, EventTime, EventType, FileSink, KeyRing,
};

const KEY_HEX: &str = "4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b";

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("tamperlog-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A deterministic chain: the same `n` and keys always give the same rows.
fn build(id: &str, n: u64, keys: &KeyRing) -> Chain {
    let mut c = Chain::new(ChainId::new(id).unwrap(), keys.clone());
    for i in 1..=n {
        let e = c
            .event(EventType::new("order.paid").unwrap())
            .actor(Actor::new("service").unwrap())
            .action(Action::new("update").unwrap())
            .time(EventTime::new(format!("2026-05-01T00:00:{i:02}.000Z")).unwrap())
            .payload(json!({ "order": i }))
            .build()
            .unwrap();
        c.append(&e).unwrap();
    }
    c
}

fn ring() -> KeyRing {
    KeyRing::parse(&format!("1:{KEY_HEX}")).unwrap()
}

fn export(c: &Chain, path: &Path) {
    let mut f = std::fs::File::create(path).unwrap();
    c.export_jsonl(&mut f).unwrap();
}

/// Run `tamperlog verify` with `args`; keys (if any) go through an env var.
fn run(args: &[&str], keys: Option<&str>, stdin: Option<&[u8]>) -> (i32, String) {
    use std::io::Write;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tamperlog"));
    cmd.arg("verify").args(args).env_remove("TL_TEST_KEYS");
    if let Some(k) = keys {
        cmd.arg("--key-env")
            .arg("TL_TEST_KEYS")
            .env("TL_TEST_KEYS", k);
    }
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

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn verify_exit_codes() {
    let d = dir("codes");
    let full = build("orders", 5, &ring());
    let input = d.join("chain.jsonl");
    let anchors = d.join("anchors.jsonl");
    FileSink::new(&anchors)
        .write(&full.anchor().unwrap())
        .unwrap();
    let good = format!("1:{KEY_HEX}");
    let args = ["--input", s(&input), "--anchors", s(&anchors)];

    export(&full, &input);
    let (code, out) = run(&args, Some(&good), None);
    assert_eq!(code, 0, "{out}");
    assert!(out.starts_with("OK: 5 rows"), "{out}");

    let (code, out) = run(&args, None, None);
    assert_eq!(code, 2, "{out}");

    let wrong = format!("1:{}", "11".repeat(32));
    let (code, out) = run(&args, Some(&wrong), None);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("BROKEN at row 1"), "{out}");

    export(&build("orders", 3, &ring()), &input);
    let (code, out) = run(&args, Some(&good), None);
    assert_eq!(code, 1, "{out}");
    assert!(out.starts_with("TRUNCATED"), "{out}");

    let (code, out) = run(&["--input", s(&input)], Some(&good), None);
    assert_eq!(
        code, 0,
        "tail deletion without an anchor is not detectable: {out}"
    );

    std::fs::write(&input, "{\"v\":1,").unwrap();
    let (code, _) = run(&["--input", s(&input)], Some(&good), None);
    assert_eq!(code, 3);
    let (code, _) = run(&["--bogus"], None, None);
    assert_eq!(code, 3);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn json_output_is_one_object_per_run() {
    let d = dir("json");
    let full = build("orders", 4, &ring());
    let input = d.join("chain.jsonl");
    let anchors = d.join("anchors.jsonl");
    FileSink::new(&anchors)
        .write(&full.anchor().unwrap())
        .unwrap();
    let good = format!("1:{KEY_HEX}");
    let parse = |out: &str| -> Value { serde_json::from_str(out.trim()).expect(out) };
    let args = ["--input", s(&input), "--anchors", s(&anchors), "--json"];

    export(&full, &input);
    let (code, out) = run(&args, Some(&good), None);
    let v = parse(&out);
    assert_eq!(code, 0);
    assert_eq!(v["result"], "ok");
    assert_eq!(v["exit_code"], 0);
    assert_eq!(v["chain_id"], "orders");
    assert_eq!(v["checked"], 4);
    assert_eq!(v["last_hash"], full.tip().unwrap().event_hash());

    let text = std::fs::read_to_string(&input).unwrap();
    std::fs::write(&input, text.replace("\"order\\\":3", "\"order\\\":9")).unwrap();
    let (code, out) = run(&args, Some(&good), None);
    let v = parse(&out);
    assert_eq!(code, 1);
    assert_eq!(v["result"], "broken");
    assert_eq!(v["row_id"], 3);
    assert_eq!(v["reason"], "payload_hash_mismatch");

    export(&build("orders", 2, &ring()), &input);
    let (_, out) = run(&args, Some(&good), None);
    let v = parse(&out);
    assert_eq!(v["result"], "truncated");
    assert_eq!(v["row_id"], 4);

    let (code, out) = run(&args, None, None);
    assert_eq!(code, 2);
    assert_eq!(parse(&out)["result"], "key_epoch_unknown");

    std::fs::write(
        &input,
        "{\"format\":\"tamperlog.export\",\"version\":2,\"chain_id\":\"orders\"}\n",
    )
    .unwrap();
    let (code, out) = run(&args, Some(&good), None);
    let v = parse(&out);
    assert_eq!(code, 3);
    assert_eq!(v["result"], "error");
    assert!(
        v["message"]
            .as_str()
            .unwrap()
            .contains("unsupported tamperlog.export version 2"),
        "{out}"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

/// Regressions from the security review.
#[test]
fn review_regressions() {
    let d = dir("review");
    let keys = format!("1:{KEY_HEX}");
    let billing = build("billing", 3, &ring());
    let other = build("billing-test", 3, &ring());
    let unkeyed = build("billing", 3, &KeyRing::new());
    let anchors = d.join("anchors.jsonl");
    FileSink::new(&anchors)
        .write(&billing.anchor().unwrap())
        .unwrap();
    let a = s(&anchors);
    let file = |c: &Chain, name: &str| {
        let p = d.join(name);
        export(c, &p);
        p
    };

    // A different chain handed over in place of the anchored one.
    let p = file(&other, "other.jsonl");
    let (code, out) = run(&["--input", s(&p), "--anchors", a], Some(&keys), None);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("none of the 1 anchors"), "{out}");

    // --chain names the expected chain.
    let (code, out) = run(&["--input", s(&p), "--chain", "billing"], Some(&keys), None);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("not \"billing\""), "{out}");

    // An unkeyed rewrite is rejected by default when keys are given.
    let p = file(&unkeyed, "unkeyed.jsonl");
    let (code, out) = run(&["--input", s(&p)], Some(&keys), None);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("key epoch below"), "{out}");

    // Input from a pipe is read once and verifies.
    let mut buf = Vec::new();
    billing.export_jsonl(&mut buf).unwrap();
    let (code, out) = run(
        &["--input", "/dev/stdin", "--anchors", a],
        Some(&keys),
        Some(&buf),
    );
    assert_eq!(code, 0, "{out}");

    // Conflicting anchors are tampering evidence, not an input error.
    let real = billing.anchor().unwrap();
    let forged = real.to_json().replace(real.event_hash(), &"0".repeat(64));
    FileSink::new(&anchors)
        .write(&Anchor::from_json(&forged).unwrap())
        .unwrap();
    let p = file(&billing, "billing.jsonl");
    let (code, out) = run(&["--input", s(&p), "--anchors", a], Some(&keys), None);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("conflicting anchors"), "{out}");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn help_and_version_exit_zero() {
    let bin = env!("CARGO_BIN_EXE_tamperlog");
    for args in [
        &["--help"][..],
        &["-h"],
        &["verify", "--help"],
        &["verify", "-h"],
    ] {
        let out = Command::new(bin).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        assert!(String::from_utf8_lossy(&out.stdout).starts_with("usage: tamperlog verify"));
    }
    let out = Command::new(bin).arg("--version").output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        format!("tamperlog {}", env!("CARGO_PKG_VERSION"))
    );
    let out = Command::new(bin).output().unwrap();
    assert_eq!(out.status.code(), Some(3), "no arguments is a usage error");
}
