#!/usr/bin/env python3
"""Compile and run every Rust example in the book and the agent skill.

Each ```rust block in docs/book/src/**/*.md and skills/tamperlog/**/*.md
becomes an example of a throwaway crate under target/doc-examples, which
depends on the workspace crates by path. Lines hidden from the book with a
leading "# " are kept, as rustdoc does. Every block must be a whole program
with a main function. A block marked rust,no_run is built but not run.

Each example runs in its own empty directory with AUDIT_KEYS set to a test
key. DATABASE_URL must be set: most examples use Postgres.

Then the skill's checker, scripts/check_tamperlog.py, runs over the extracted
examples and must report no errors, and over fixtures to show it fires.

Usage: python3 .github/scripts/doc_examples.py
"""

import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
OUT = ROOT / "target" / "doc-examples"
CHECKER = ROOT / "skills" / "tamperlog" / "scripts" / "check_tamperlog.py"
SOURCES = [ROOT / "docs" / "book" / "src", ROOT / "skills" / "tamperlog"]
FENCE = re.compile(r"^```rust([^\n]*)\n(.*?)^```[ \t]*$", re.S | re.M)
HIDDEN = re.compile(r"^(\s*)# ?(.*)$")
TEST_KEYS = "1:" + "07" * 32


def unhide(block):
    """Keep lines hidden with '# ' (but not attributes such as #[tokio::main])."""
    out = []
    for line in block.splitlines():
        stripped = line.lstrip()
        if stripped == "#" or stripped.startswith("# "):
            out.append(HIDDEN.sub(r"\1\2", line, count=1))
        else:
            out.append(line)
    return "\n".join(out) + "\n"


def extract():
    """Write each block as an example. Returns [(name, run)]."""
    examples = []
    (OUT / "examples").mkdir(parents=True)
    for source in SOURCES:
        for md in sorted(source.rglob("*.md")):
            text = md.read_text(encoding="utf-8")
            rel = md.relative_to(ROOT)
            stem = re.sub(r"\W+", "_", str(rel.with_suffix(""))).strip("_").lower()
            for index, (attrs, body) in enumerate(FENCE.findall(text), start=1):
                attrs = {a.strip() for a in attrs.split(",") if a.strip()}
                if "ignore" in attrs:
                    sys.exit(f"error: {rel} block {index}: rust,ignore is not allowed")
                code = unhide(body)
                if not re.search(r"\bfn main\s*\(", code):
                    sys.exit(f"error: {rel} block {index} has no fn main; write a whole program")
                name = f"{stem}_{index}"
                (OUT / "examples" / f"{name}.rs").write_text(
                    f"// From {rel}, block {index}.\n{code}", encoding="utf-8")
                examples.append((name, "no_run" not in attrs))
    return examples


def write_crate():
    tamperlog = ROOT / "crates" / "tamperlog"
    (OUT / "Cargo.toml").write_text(
        "[package]\n"
        'name = "doc-examples"\n'
        'version = "0.0.0"\n'
        'edition = "2024"\n'
        "publish = false\n\n"
        "# Not part of the tamperlog workspace.\n"
        "[workspace]\n\n"
        "[dependencies]\n"
        f'tamperlog = {{ path = "{tamperlog}", features = ["postgres", "sqlx-08", "redact"] }}\n'
        'serde_json = "1"\n'
        'sqlx = { version = "0.8", default-features = false, features = ["postgres", "runtime-tokio"] }\n'
        'tokio = { version = "1", features = ["macros", "rt-multi-thread"] }\n',
        encoding="utf-8",
    )
    (OUT / "src").mkdir()
    (OUT / "src" / "lib.rs").write_text("//! Holds the doc examples.\n", encoding="utf-8")
    # Start from the workspace's resolved versions.
    shutil.copy(ROOT / "Cargo.lock", OUT / "Cargo.lock")


def run(command, **kwargs):
    print("+", " ".join(str(c) for c in command), flush=True)
    return subprocess.run(command, **kwargs)


def build_and_run(examples):
    target = ROOT / "target"
    if run(["cargo", "build", "--examples", "--manifest-path", OUT / "Cargo.toml",
            "--target-dir", target]).returncode != 0:
        return False
    env = dict(os.environ, AUDIT_KEYS=TEST_KEYS)
    ok = True
    for name, should_run in examples:
        if not should_run:
            print(f"built only: {name}")
            continue
        with tempfile.TemporaryDirectory(prefix="tamperlog-doc-") as cwd:
            result = run([target / "debug" / "examples" / name], cwd=cwd, env=env,
                         capture_output=True, text=True, timeout=300)
        if result.returncode != 0:
            print(result.stdout + result.stderr)
            print(f"error: example {name} exited with {result.returncode}")
            ok = False
    return ok


def check_checker():
    ok = True
    result = run([sys.executable, CHECKER, OUT / "examples"], capture_output=True, text=True)
    print(result.stdout, end="")
    if result.returncode != 0 or " 0 error(s)" not in result.stdout:
        print("error: check_tamperlog.py reported errors on the examples")
        ok = False

    fixtures = OUT / "checker-fixtures"
    fixtures.mkdir()
    bad = (
        "use tamperlog::{Chain, ChainId, KeyRing, PgStore, Verdict};\n"
        "async fn f(store: &PgStore, pool: &sqlx::PgPool) -> Result<(), Box<dyn std::error::Error>> {\n"
        "    let spec = std::env::var(\"AUDIT_KEYS\")?;\n"
        "    println!(\"keys: {spec}\");\n"
        "    let chain = Chain::new(ChainId::new(\"c\")?, KeyRing::new());\n"
        "    let e = chain.event(tamperlog::EventType::new(\"a\")?)\n"
        "        .payload(serde_json::json!({ \"amount\": 19.99 }))\n"
        "        .build()?;\n"
        "    store.verify(&ChainId::new(\"c\")?, vec![]).await?;\n"
        "    sqlx::query(\"DELETE FROM tamperlog_events WHERE row_id > 3\").execute(pool).await?;\n"
        "    let v = chain.verify();\n"
        "    if let Verdict::Broken { .. } = v { return Err(\"broken\".into()); }\n"
        "    let mut tx = pool.begin().await?;\n"
        "    store.append(&e).await?;\n"
        "    tx.commit().await?;\n"
        "    for e in [e.clone(), e.clone()] {\n"
        "        store.append(&e).await?;\n"
        "    }\n"
        "    Ok(())\n"
        "}\n"
    )
    good = (
        "use tamperlog::{Anchor, ChainId, KeyRing, PgStore};\n"
        "async fn f(pool: sqlx::PgPool) -> Result<(), Box<dyn std::error::Error>> {\n"
        "    let store = PgStore::from_pool(pool, KeyRing::parse(&std::env::var(\"AUDIT_KEYS\")?)?)?;\n"
        "    let verdict = store.verify(&ChainId::new(\"c\")?, Anchor::read_file(\"a.jsonl\")?).await?;\n"
        "    if !verdict.is_ok() { return Err(verdict.to_string().into()); }\n"
        "    Ok(())\n"
        "}\n"
    )
    expect_bad = {"E001", "E002", "E003", "E004", "E005", "W002", "W004", "W005", "W006"}
    for name, source, expected in (("bad.rs", bad, expect_bad), ("good.rs", good, set())):
        path = fixtures / name
        path.write_text(source, encoding="utf-8")
        result = run([sys.executable, CHECKER, path], capture_output=True, text=True)
        found = set(re.findall(r"\[([EW]\d{3})\]", result.stdout))
        if found != expected:
            print(result.stdout)
            print(f"error: checker on {name}: expected {sorted(expected)}, got {sorted(found)}")
            ok = False
        else:
            print(f"checker on {name}: {sorted(found) or 'clean'}")
    return ok


def main():
    if not os.environ.get("DATABASE_URL"):
        sys.exit("error: set DATABASE_URL; the examples use Postgres")
    if OUT.exists():
        shutil.rmtree(OUT)
    examples = extract()
    print(f"{len(examples)} examples")
    write_crate()
    ok = build_and_run(examples)
    ok = check_checker() and ok
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
