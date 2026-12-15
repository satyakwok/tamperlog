#!/usr/bin/env python3
"""Flag tamperlog misuse in Rust source files.

Usage:
    python3 check_tamperlog.py <file-or-dir> [more paths]

Heuristic, line-based checks for the tamperlog usage rules. Errors are almost
always real bugs; warnings need a look. Standard library only.

Exit code: 1 if any error was found, else 0.
"""

import os
import re
import sys

LOG_MACRO = re.compile(
    r"\b(println|print|eprintln|eprint|format|format_args|write|writeln|panic|info|debug|warn"
    r"|error|trace|log|event|dbg)!"
)
KEY_ENV_NAMES = re.compile(r"\b(AUDIT_KEYS|TAMPERLOG_KEYS)\b")
KEY_BINDING = re.compile(r"let\s+(?:mut\s+)?(\w+)\s*(?::\s*[^=]+)?=\s*(?:std::)?env::var\(\s*\"[^\"]*KEY")
UNKEYED_RING = re.compile(r"\bKeyRing::(new|default)\(\)")
KEYED = re.compile(r"\.with_key\(|\.insert\(\s*[1-9]|\.rotate_key\(")
MUTATION = re.compile(
    r"\b(UPDATE\s+tamperlog_events|DELETE\s+FROM\s+tamperlog_events|TRUNCATE\s+(TABLE\s+)?tamperlog_events"
    r"|ALTER\s+TABLE\s+tamperlog_events|DROP\s+TRIGGER\s+(IF\s+EXISTS\s+)?tamperlog_no_mutation"
    r"|DISABLE\s+TRIGGER)",
    re.I,
)
FLOAT = re.compile(r"(?<![\w.])-?\d+\.\d+(?:[eE][+-]?\d+)?(?![\w.])|(?<![\w.])\d+[eE][+-]?\d+(?![\w.])")
PAYLOAD_START = re.compile(r"\.payload\(|\bjson!\s*\(")
SECRET_KEY = re.compile(
    r"\"(?:[\w-]*?)(api[_-]?key|secret|token|password|authorization|bearer|cookie|private[_-]?key)[\w-]*\"\s*:",
    re.I,
)
VERIFY_NO_ANCHORS = re.compile(
    r"\.verify\(\s*&?[\w.()]+\s*,\s*(\[\s*\]|vec!\[\s*\]|Vec::new\(\)|std::iter::empty\(\)|None)\s*\)"
)
CHAIN_VERIFY = re.compile(r"\.verify\(\s*\)")
IGNORED_VERDICT = re.compile(r"^\s*[\w.&*]+\.verify(_with|_with_anchors)?\([^;]*\)(\.await)?\??\s*;\s*$")
ONLY_BROKEN = re.compile(r"\bif\s+(let\s+Verdict::Broken\b|matches!\([^,]+,\s*Verdict::Broken\b)")
MIN_EPOCH_ZERO = re.compile(r"\.min_epoch\(\s*0\s*\)|--min-epoch\s+0\b")
HARDCODED_KEY = re.compile(r"\.with_key\(\s*\d+\s*,\s*vec!\[|KeyRing::parse\(\s*\"\s*\d+\s*:\s*[0-9a-fA-F]{16,}")
APPEND_AWAIT = re.compile(r"\.append\(\s*&[^;]*\.await")
TX_BEGIN = re.compile(r"\.begin\(\)\s*\.await")
TX_END = re.compile(r"\.(commit|rollback)\(\)\s*\.await")
UNTRUSTED_READ = re.compile(r"\bRecord::from_json\b|\bExportReader::(new|open)\b|\.records\(\s*&")
VERIFIES = re.compile(r"\bVerifier::new\b|\bExportCheck::new\b|\.verify(_with|_with_anchors)?\(")


def strip_strings_and_comments(line):
    """Blank out string contents and // comments, keeping column positions."""
    out = []
    in_string = False
    i = 0
    while i < len(line):
        ch = line[i]
        if not in_string and line.startswith("//", i):
            out.append(" " * (len(line) - i))
            break
        if ch == '"' and (i == 0 or line[i - 1] != "\\"):
            in_string = not in_string
            out.append(ch)
        elif in_string:
            out.append(" ")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def call_span(lines, row, col):
    """Lines from (row, col) until the parenthesis opened there closes."""
    depth = 0
    text = []
    for r in range(row, min(row + 60, len(lines))):
        code = strip_strings_and_comments(lines[r])
        start = col if r == row else 0
        for i in range(start, len(code)):
            if code[i] == "(":
                depth += 1
            elif code[i] == ")":
                depth -= 1
                if depth == 0:
                    text.append((r, lines[r][start : i + 1]))
                    return text
        text.append((r, lines[r][start:]))
    return text


def statement(lines, row):
    """The statement starting at row: lines until one ends with ';' or '{'."""
    out = []
    for r in range(row, min(row + 30, len(lines))):
        out.append(lines[r])
        if re.search(r"[;{]\s*(//.*)?$", lines[r]):
            break
    return "\n".join(out)


def is_test_file(path, text):
    parts = path.replace("\\", "/").split("/")
    return "tests" in parts or "benches" in parts or "#[cfg(test)]" in text or "#[test]" in text


def check_file(path):
    with open(path, encoding="utf-8", errors="replace") as handle:
        text = handle.read()
    if "tamperlog" not in text and "tamperlog_events" not in text:
        return []
    lines = text.splitlines()
    findings = []
    test_file = is_test_file(path, text)

    def add(row, level, code, message):
        findings.append((path, row + 1, level, code, message))

    key_vars = set(KEY_BINDING.findall(text))
    file_keyed = bool(KEYED.search(text))
    tx_open = False
    loop_indents = []

    for row, raw in enumerate(lines):
        code = strip_strings_and_comments(raw)
        indent = len(raw) - len(raw.lstrip())

        # Rule 1: keyed rings.
        if UNKEYED_RING.search(code) and not KEYED.search(statement(lines, row)) and not file_keyed:
            add(row, "error", "E001",
                "KeyRing without a key writes unkeyed epoch-0 rows anyone can recompute; "
                "use KeyRing::parse(&std::env::var(\"AUDIT_KEYS\")?)?")
        if HARDCODED_KEY.search(raw) and not test_file:
            add(row, "warning", "W001",
                "key bytes in source code; load keys from the environment or a secret manager")

        # Rule 2: never log keys.
        if LOG_MACRO.search(code):
            span = "".join(t for _, t in call_span(lines, row, LOG_MACRO.search(code).end()))
            names = [n for n in key_vars if re.search(r"\b" + re.escape(n) + r"\b", span)]
            if KEY_ENV_NAMES.search(span) and "env::var" in span or names:
                add(row, "error", "E002", "key material in a log or format macro; never log keys")

        # Rule 3: verify with anchors.
        if VERIFY_NO_ANCHORS.search(code) or (CHAIN_VERIFY.search(code) and not test_file):
            add(row, "warning", "W002",
                "verification without anchors cannot see deleted newest rows; pass the anchors")
        if IGNORED_VERDICT.search(code):
            add(row, "error", "E003", "the verdict is discarded; check it with is_ok() or a match")

        # Rule 4: payload values.
        for match in PAYLOAD_START.finditer(code):
            span = call_span(lines, row, match.end() - 1)
            for r, chunk in span:
                if FLOAT.search(strip_strings_and_comments(chunk)):
                    add(r, "error", "E004",
                        "float in a payload is rejected; use integer minor units or a string")
                    break
            joined = "\n".join(t for _, t in span)
            if SECRET_KEY.search(joined) and ".redact_secrets()" not in statement(lines, row):
                add(row, "warning", "W003",
                    "secret-looking key in a payload; payloads are stored as given. Keep secrets "
                    "out, or call redact_secrets() (feature redact)")

        # Rule 5: every verdict except Ok is a failure.
        if ONLY_BROKEN.search(code):
            add(row, "warning", "W004",
                "checking only for Broken misses TruncatedSinceAnchor and KeyEpochUnknown; "
                "use !verdict.is_ok()")

        # Rule 6: batches and transactions.
        while loop_indents and indent <= loop_indents[-1] and code.strip().startswith("}"):
            loop_indents.pop()
        if re.match(r"\s*(for|while)\b.*\{\s*$", code):
            loop_indents.append(indent)
        if TX_BEGIN.search(code):
            tx_open = True
        if APPEND_AWAIT.search(code):
            if loop_indents:
                add(row, "warning", "W005",
                    "append in a loop commits once per event; use append_batch")
            if tx_open:
                add(row, "warning", "W006",
                    "append while a transaction is open commits separately; use append_in(&mut tx, ..)")
        if TX_END.search(code):
            tx_open = False

        # Rule 7: append-only table.
        if MUTATION.search(raw):
            add(row, "error", "E005",
                "tamperlog_events is append-only; never UPDATE, DELETE, TRUNCATE or disable its trigger")

        # Rule 9 and legacy epochs.
        if MIN_EPOCH_ZERO.search(raw):
            add(row, "warning", "W007",
                "min_epoch 0 accepts unkeyed rows; use it only for legacy chains that start with epoch 0")

    # Rule 8: records read back must be verified.
    if UNTRUSTED_READ.search(text) and not VERIFIES.search(text):
        row = next(i for i, l in enumerate(lines) if UNTRUSTED_READ.search(l))
        add(row, "warning", "W008", "records read from storage are untrusted until verified")

    return findings


def rust_files(paths):
    for path in paths:
        if os.path.isfile(path):
            yield path
            continue
        for root, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if d not in ("target", ".git", "node_modules")]
            for name in sorted(files):
                if name.endswith(".rs"):
                    yield os.path.join(root, name)


def main(argv):
    paths = [a for a in argv[1:] if not a.startswith("--")]
    if not paths:
        print(__doc__.strip())
        return 2
    findings = []
    count = 0
    for path in rust_files(paths):
        count += 1
        findings.extend(check_file(path))
    for path, line, level, code, message in findings:
        print(f"{path}:{line}: {level}[{code}]: {message}")
    errors = sum(1 for f in findings if f[2] == "error")
    warnings = len(findings) - errors
    print(f"{count} file(s) checked, {errors} error(s), {warnings} warning(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
