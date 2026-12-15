#!/usr/bin/env python3
"""Verify a tamperlog export with the Python standard library only.

Written from SPEC.md. Same arguments, exit codes and --json output as
`tamperlog verify`:

    python3 tools/verify.py verify --input chain.jsonl --anchors anchors.jsonl \\
        --key-env AUDIT_KEYS --json

Check this file against the shared test vectors:

    python3 tools/verify.py vectors crates/tamperlog/tests/vectors \\
        [--cli target/debug/tamperlog]

With --cli, every verification case is also run through that binary and the
two outputs must match.
"""

import hashlib
import hmac
import json
import os
import re
import subprocess
import sys

MAX_LINE_BYTES = 4194304
MAX_DEPTH = 4
MAX_STRING_BYTES = 3145728
MAX_KEY_BYTES = 64
MAX_MEMBERS = 64
MAX_ITEMS = 64
MAX_NODES = 256
U32 = 4294967295
U64 = 18446744073709551615
MAX_SAFE_INTEGER = 9007199254740991
MAX_PAYLOAD_DEPTH = 128
MAX_CANONICAL_BYTES = 1048576

EXIT_OK, EXIT_EVIDENCE, EXIT_UNKNOWN_EPOCH, EXIT_INPUT = 0, 1, 2, 3

RECORD_FIELDS = [
    "v", "chain_id", "row_id", "event_time", "event_type", "actor_type",
    "action", "payload_canonical", "payload_hash", "prev_hash", "event_hash",
    "key_epoch",
]
ANCHOR_FIELDS = ["v", "chain_id", "row_id", "event_hash", "key_epoch", "anchored_at"]

MESSAGES = {
    "chain_id_mismatch": "row belongs to another chain",
    "genesis_has_prev": "row 1 has a previous hash",
    "prev_hash_mismatch": "previous hash does not link",
    "payload_hash_mismatch": "payload hash mismatch",
    "event_hash_mismatch": "event hash mismatch (edited row or wrong key)",
    "epoch_regression": "key epoch went backwards",
    "epoch_below_minimum": "key epoch below the required minimum",
    "anchor_mismatch": "anchored row has a different hash",
}


class InputError(Exception):
    """A usage or input problem: exit code 3."""


class Float:
    """A JSON number written with a fraction or exponent."""

    def __init__(self, text):
        self.text = text


# ---------------------------------------------------------------- JSON lines


def _reject_constant(name):
    raise ValueError(f"{name} is not JSON")


def _pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key {k!r}")
        out[k] = v
    return out


def _nesting_ok(text):
    """Check nesting depth before parsing, so deep input cannot recurse."""
    depth, in_string, escaped = 0, False, False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                return False
        elif ch in "]}":
            depth -= 1
    return True


def _check_limits(value):
    """SPEC 6.1 limits, and no lone surrogates."""
    nodes = 0
    stack = [value]
    while stack:
        v = stack.pop()
        nodes += 1
        if nodes > MAX_NODES:
            raise ValueError(f"more than {MAX_NODES} values")
        if isinstance(v, str):
            try:
                size = len(v.encode("utf-8"))
            except UnicodeEncodeError:
                raise ValueError("lone surrogate in string") from None
            if size > MAX_STRING_BYTES:
                raise ValueError("string too long")
        elif isinstance(v, list):
            if len(v) > MAX_ITEMS:
                raise ValueError("array too long")
            stack.extend(v)
        elif isinstance(v, dict):
            if len(v) > MAX_MEMBERS:
                raise ValueError("object too large")
            for k in v:
                try:
                    size = len(k.encode("utf-8"))
                except UnicodeEncodeError:
                    raise ValueError("lone surrogate in key") from None
                if size > MAX_KEY_BYTES:
                    raise ValueError("key too long")
            stack.extend(v.values())


def parse_line(raw, line_no):
    """One bounded JSON line (SPEC 6.1). Returns None for a blank line."""
    if len(raw.rstrip(b"\n")) > MAX_LINE_BYTES:
        raise InputError(f"line {line_no} exceeds {MAX_LINE_BYTES} bytes")
    text = raw.strip(b" \t\r\n\x0c")
    if not text:
        return None
    try:
        text = text.decode("utf-8")
        if not _nesting_ok(text):
            raise ValueError("nesting too deep")
        value = json.loads(
            text,
            object_pairs_hook=_pairs,
            parse_constant=_reject_constant,
            parse_float=Float,
        )
        _check_limits(value)
    except (ValueError, UnicodeDecodeError) as e:
        raise InputError(f"line {line_no}: {e}") from None
    return value


class Lines:
    """Non-blank JSON lines of a file, read one at a time."""

    def __init__(self, path):
        self.path = path
        self.f = open(path, "rb")
        self.line_no = 0

    def next(self):
        while True:
            raw = self.f.readline(MAX_LINE_BYTES + 2)
            if not raw:
                return None
            if len(raw) > MAX_LINE_BYTES + 1 or (
                len(raw) == MAX_LINE_BYTES + 1 and not raw.endswith(b"\n")
            ):
                raise InputError(f"line {self.line_no + 1} exceeds {MAX_LINE_BYTES} bytes")
            self.line_no += 1
            value = parse_line(raw, self.line_no)
            if value is not None:
                return value

    def header(self, fmt):
        missing = f"missing {fmt} header line"
        value = self.next()
        if not isinstance(value, dict) or "format" not in value:
            raise InputError(missing)
        extra = set(value) - {"format", "version", "chain_id"}
        if extra:
            raise InputError(f"bad {fmt} header: unknown field {sorted(extra)[0]}")
        if not isinstance(value["format"], str) or not is_uint(value.get("version"), U32):
            raise InputError(f"bad {fmt} header")
        chain_id = value.get("chain_id")
        if chain_id is not None and not isinstance(chain_id, str):
            raise InputError(f"bad {fmt} header")
        if value["format"] != fmt:
            raise InputError(f"expected a {fmt} file, found {value['format']}")
        if value["version"] != 1:
            raise InputError(f"unsupported {fmt} version {value['version']}")
        return value


def is_uint(v, top):
    return type(v) is int and 0 <= v <= top


def _fields(value, names, line_no, optional=()):
    if not isinstance(value, dict):
        raise InputError(f"line {line_no}: expected an object")
    for k in value:
        if k not in names:
            raise InputError(f"line {line_no}: unknown field `{k}`")
    for k in names:
        if k not in value and k not in optional:
            raise InputError(f"line {line_no}: missing field `{k}`")


def read_record(value, line_no):
    """SPEC 6.3: types only. Values are checked during verification."""
    _fields(value, RECORD_FIELDS, line_no, optional=("prev_hash",))
    r = dict(value)
    r.setdefault("prev_hash", None)
    for k in ("v", "key_epoch"):
        if not is_uint(r[k], U32):
            raise InputError(f"line {line_no}: `{k}` must be an integer")
    if not is_uint(r["row_id"], U64):
        raise InputError(f"line {line_no}: `row_id` must be an integer")
    for k in RECORD_FIELDS:
        if k in ("v", "row_id", "key_epoch"):
            continue
        if k == "prev_hash" and r[k] is None:
            continue
        if not isinstance(r[k], str):
            raise InputError(f"line {line_no}: `{k}` must be a string")
    if r["v"] != 1:
        raise InputError(f"line {line_no}: record format version {r['v']} is not supported")
    return r


def read_anchors(path):
    lines = Lines(path)
    lines.header("tamperlog.anchors")
    out = []
    while True:
        value = lines.next()
        if value is None:
            return out
        _fields(value, ANCHOR_FIELDS, lines.line_no)
        for k in ("v", "key_epoch"):
            if not is_uint(value[k], U32):
                raise InputError(f"line {lines.line_no}: `{k}` must be an integer")
        if not is_uint(value["row_id"], U64):
            raise InputError(f"line {lines.line_no}: `row_id` must be an integer")
        for k in ("chain_id", "event_hash", "anchored_at"):
            if not isinstance(value[k], str):
                raise InputError(f"line {lines.line_no}: `{k}` must be a string")
        if value["v"] != 1:
            raise InputError(f"anchor version {value['v']} is not supported")
        out.append(value)


# ---------------------------------------------------------------- fields


def valid_chain_id(s):
    return len(s) <= 128 and re.fullmatch(r"[A-Za-z0-9._:-]*", s) is not None


def valid_event_type(s):
    return len(s) <= 128 and re.fullmatch(r"[a-z][a-z0-9._-]*", s) is not None


def valid_actor(s):
    return len(s) <= 128 and re.fullmatch(r"[A-Za-z0-9._:@-]+", s) is not None


def valid_action(s):
    return len(s) <= 64 and re.fullmatch(r"[a-z0-9_-]+", s) is not None


def valid_event_time(s):
    m = re.fullmatch(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})\.[0-9]{3}Z", s)
    if not m:
        return False
    y, mo, d, h, mi, se = (int(x) for x in m.groups())
    leap = y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)
    days = [31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    return 1 <= mo <= 12 and 1 <= d <= days[mo - 1] and h < 24 and mi < 60 and se < 60


def is_hex64(s):
    return isinstance(s, str) and re.fullmatch(r"[0-9a-f]{64}", s) is not None


def invalid_fields(r):
    bad = []
    if not valid_chain_id(r["chain_id"]):
        bad.append("chain_id: invalid")
    if not valid_event_type(r["event_type"]):
        bad.append("event_type: invalid")
    if not valid_actor(r["actor_type"]):
        bad.append("actor_type: invalid")
    if not valid_action(r["action"]):
        bad.append("action: invalid")
    if not valid_event_time(r["event_time"]):
        bad.append("event_time: invalid")
    if r["row_id"] < 1:
        bad.append("row_id: must be 1 or higher")
    if not is_hex64(r["payload_hash"]):
        bad.append("payload_hash: must be 64 lowercase hex chars")
    if not is_hex64(r["event_hash"]):
        bad.append("event_hash: must be 64 lowercase hex chars")
    if r["prev_hash"] is not None and not is_hex64(r["prev_hash"]):
        bad.append("prev_hash: must be 64 lowercase hex chars or null")
    return bad


# ---------------------------------------------------------------- hashing


def parse_keys(spec):
    """SPEC 5."""
    keys = {}
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if ":" not in part:
            raise InputError("expected <epoch>:<hex key>")
        epoch_text, key_text = part.split(":", 1)
        epoch_text, key_text = epoch_text.strip(), key_text.strip()
        if not re.fullmatch(r"\+?[0-9]+", epoch_text):
            raise InputError("epoch is not a number")
        epoch = int(epoch_text)
        if epoch > U32:
            raise InputError("epoch is not a number")
        if not re.fullmatch(r"(?:[0-9A-Fa-f]{2})*", key_text):
            raise InputError(f"key for epoch {epoch} is not valid hex")
        key = bytes.fromhex(key_text)
        if epoch > 2147483647:
            raise InputError(f"epoch {epoch} is too large (max 2147483647)")
        if epoch == 0:
            raise InputError("epoch 0 is unkeyed; keyed epochs start at 1")
        if len(key) < 32:
            raise InputError(f"key for epoch {epoch} is {len(key)} bytes, minimum is 32")
        keys[epoch] = key
    return keys


def hash_input(r):
    return "|".join([
        r["prev_hash"] or "", r["payload_hash"], r["event_type"],
        r["actor_type"], r["action"], r["event_time"], r["chain_id"],
    ])


def event_hash(keys, epoch, text):
    """SPEC 4. None when the epoch has no key."""
    data = text.encode("utf-8")
    if epoch == 0:
        return hashlib.sha256(data).hexdigest()
    if epoch not in keys:
        return None
    return hmac.new(keys[epoch], data, hashlib.sha256).hexdigest()


def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------- verify


def index_anchors(chain_id, anchors):
    """SPEC 7.1. Raises ValueError on conflicting anchors."""
    table = {}
    for a in anchors:
        if a["chain_id"] != chain_id:
            continue
        prev = table.get(a["row_id"])
        if prev is not None:
            if prev["event_hash"] != a["event_hash"] or prev["key_epoch"] != a["key_epoch"]:
                raise ValueError(f"conflicting anchors for row {a['row_id']}")
            continue
        table[a["row_id"]] = a
    return table


def verify_rows(chain_id, keys, min_epoch, table, rows):
    """SPEC 7.3 and 7.4. `rows` yields records; stops at the first failure."""
    if min_epoch is None:
        min_epoch = 1 if keys else 0
    prev = None
    checked = 0

    def broken(r, reason, message=None):
        return {"result": "broken", "row_id": r["row_id"], "reason": reason,
                "message": message or MESSAGES[reason]}

    for r in rows:
        bad = invalid_fields(r)
        if bad:
            return broken(r, "invalid_record", "invalid record: " + "; ".join(bad))
        if r["chain_id"] != chain_id:
            return broken(r, "chain_id_mismatch")
        if prev is not None:
            if r["row_id"] != prev["row_id"] + 1:
                return broken(r, "seq_gap", f"expected row {prev['row_id'] + 1} next")
            if r["prev_hash"] is None or not hmac.compare_digest(r["prev_hash"], prev["event_hash"]):
                return broken(r, "prev_hash_mismatch")
            if r["key_epoch"] < prev["key_epoch"]:
                return broken(r, "epoch_regression")
        else:
            if r["row_id"] != 1:
                return broken(r, "seq_gap", "expected row 1 next")
            if r["prev_hash"] is not None:
                return broken(r, "genesis_has_prev")
        if r["key_epoch"] < min_epoch:
            return broken(r, "epoch_below_minimum")
        if not hmac.compare_digest(sha256_hex(r["payload_canonical"]), r["payload_hash"]):
            return broken(r, "payload_hash_mismatch")
        computed = event_hash(keys, r["key_epoch"], hash_input(r))
        if computed is None:
            return {"result": "key_epoch_unknown", "row_id": r["row_id"], "epoch": r["key_epoch"]}
        if not hmac.compare_digest(computed, r["event_hash"]):
            return broken(r, "event_hash_mismatch")
        a = table.get(r["row_id"])
        if a is not None and (
            not hmac.compare_digest(a["event_hash"], r["event_hash"])
            or a["key_epoch"] != r["key_epoch"]
        ):
            return broken(r, "anchor_mismatch")
        prev = r
        checked += 1
    last = prev["row_id"] if prev else 0
    beyond = [row_id for row_id in table if row_id > last]
    if beyond:
        a = table[max(beyond)]
        return {"result": "truncated", "row_id": a["row_id"], "event_hash": a["event_hash"]}
    return {"result": "ok", "checked": checked, "last_hash": prev["event_hash"] if prev else None}


EXIT_FOR = {"ok": EXIT_OK, "broken": EXIT_EVIDENCE, "truncated": EXIT_EVIDENCE,
            "key_epoch_unknown": EXIT_UNKNOWN_EPOCH, "error": EXIT_INPUT}


def run(args, env):
    """SPEC 8. Returns the --json object."""
    chain = None

    def out(fields):
        result = fields.pop("result")
        return {"result": result, "exit_code": EXIT_FOR[result], "chain_id": chain, **fields}

    try:
        keys = {}
        if args.get("key_env") is not None:
            spec = env.get(args["key_env"])
            if spec is None:
                raise InputError(f"environment variable {args['key_env']} is not set")
            keys = parse_keys(spec)
        anchors = []
        if args.get("anchors") is not None:
            try:
                anchors = read_anchors(args["anchors"])
            except (InputError, OSError) as e:
                raise InputError(f"{args['anchors']}: {e}") from None
        try:
            lines = Lines(args["input"])
            header = lines.header("tamperlog.export")
            if header.get("chain_id") is None:
                raise InputError("export header has no chain_id")
            if not valid_chain_id(header["chain_id"]):
                raise InputError("export header: invalid chain_id")
        except (InputError, OSError) as e:
            raise InputError(f"{args['input']}: {e}") from None
        chain = header["chain_id"]
        if args.get("chain") is not None and args["chain"] != chain:
            return out({"result": "broken", "reason": "chain_id_mismatch",
                        "message": f"the export is for chain {chain!r}, not {args['chain']!r}"})
        if anchors and not any(a["chain_id"] == chain for a in anchors):
            return out({"result": "broken", "reason": "no_anchor_for_chain",
                        "message": f"none of the {len(anchors)} anchors names chain {chain!r}"})
        try:
            table = index_anchors(chain, anchors)
        except ValueError as e:
            return out({"result": "broken", "reason": "conflicting_anchors",
                        "message": f"anchors file: {e}"})

        def rows():
            while True:
                try:
                    value = lines.next()
                    if value is None:
                        return
                    yield read_record(value, lines.line_no)
                except InputError as e:
                    raise InputError(f"{args['input']}: {e}") from None

        return out(verify_rows(chain, keys, args.get("min_epoch"), table, rows()))
    except InputError as e:
        return out({"result": "error", "message": str(e)})


def text_of(v):
    r = v["result"]
    if r == "ok":
        n = v["checked"]
        return f"OK: {n} row{'' if n == 1 else 's'}, last hash {v['last_hash'] or '(none)'}"
    if r == "broken" and "row_id" in v:
        return f"BROKEN at row {v['row_id']}: {v['message']}"
    if r == "broken":
        return f"BROKEN: {v['message']}"
    if r == "truncated":
        return f"TRUNCATED: anchored row {v['row_id']} (hash {v['event_hash']}) is missing"
    if r == "key_epoch_unknown":
        return f"KEY EPOCH UNKNOWN: row {v['row_id']} uses epoch {v['epoch']}"
    return f"error: {v['message']}"


# ---------------------------------------------------------------- writer side


def canonical(value, depth=0):
    """SPEC 3 step 2, for checking the hash format vectors."""
    if depth > MAX_PAYLOAD_DEPTH:
        raise ValueError("payload nesting too deep")
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, Float):
        raise ValueError("floating-point numbers are not allowed")
    if isinstance(value, int):
        if not -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER:
            raise ValueError("integer outside +-(2^53 - 1)")
        return str(value)
    if isinstance(value, str):
        out = ['"']
        short = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n",
                 "\r": "\\r", "\t": "\\t"}
        for ch in value:
            if ch in short:
                out.append(short[ch])
            elif ord(ch) < 0x20:
                out.append(f"\\u{ord(ch):04x}")
            else:
                out.append(ch)
        out.append('"')
        return "".join(out)
    if isinstance(value, list):
        return "[" + ",".join(canonical(v, depth + 1) for v in value) + "]"
    if isinstance(value, dict):
        if not all(k.isascii() for k in value):
            raise ValueError("object keys must be ASCII")
        items = sorted(value.items(), key=lambda kv: kv[0].encode("utf-8"))
        return "{" + ",".join(canonical(k) + ":" + canonical(v, depth + 1) for k, v in items) + "}"
    raise ValueError(f"not a JSON value: {value!r}")


SECRET_KEY = re.compile(
    r"(api[_-]?key|secret|token|password|authorization|bearer|cookie|private[_-]?key|mnemonic|seed[_-]?phrase)",
    re.IGNORECASE,
)
SECRET_VALUE = re.compile(r"(sk-[A-Za-z0-9]{8,}|[0-9]{6,}:AA[0-9A-Za-z_-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY)")


def redact(value):
    """SPEC 3.1."""
    if isinstance(value, str):
        return "[REDACTED]" if SECRET_VALUE.search(value) else value
    if isinstance(value, list):
        return [redact(v) for v in value]
    if isinstance(value, dict):
        return {k: "[REDACTED]" if SECRET_KEY.search(k) else redact(v) for k, v in value.items()}
    return value


def payload_text(payload, redacted):
    if payload is None:
        payload = {}
    if redacted:
        payload = redact(payload)
    text = canonical(payload)
    if len(text.encode("utf-8")) > MAX_CANONICAL_BYTES:
        raise ValueError("canonical payload too large")
    return text


# ---------------------------------------------------------------- vectors


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.loads(f.read(), parse_float=Float)


def check_hash_vectors(root):
    failures = 0
    count = 0
    inputs = load_json(os.path.join(root, "v1_inputs.json"))
    expected = load_json(os.path.join(root, "v1_expected.json"))
    for vec, want in zip(inputs, expected, strict=True):
        count += 1
        text = payload_text(vec["payload"], vec.get("redact", False))
        r = {"prev_hash": vec["prev_hash"], "payload_hash": sha256_hex(text),
             "event_type": vec["event_type"], "actor_type": vec["actor"],
             "action": vec["action"], "event_time": vec["event_time"],
             "chain_id": vec["chain_id"]}
        keys = {vec["key_epoch"]: bytes.fromhex(vec["key_hex"])} if vec["key_epoch"] else {}
        got = {"name": vec["name"], "payload_json": text, "payload_hash": r["payload_hash"],
               "hash_input": hash_input(r),
               "event_hash": event_hash(keys, vec["key_epoch"], hash_input(r)),
               "key_epoch": vec["key_epoch"]}
        if got != want:
            failures += 1
            print(f"FAIL hash vector {vec['name']}: {got} != {want}")
    inputs = load_json(os.path.join(root, "parity_ts_inputs.json"))
    expected = load_json(os.path.join(root, "parity_ts_expected.json"))
    for vec, want in zip(inputs, expected, strict=True):
        count += 1
        meta = vec["meta"]
        text = payload_text(vec["payload"], True)
        r = {"prev_hash": vec["previousHash"], "payload_hash": sha256_hex(text),
             "event_type": meta["eventType"], "actor_type": meta["actorType"],
             "action": meta["action"], "event_time": meta["eventTime"],
             "chain_id": meta.get("workspaceId") or ""}
        got = {"name": vec["name"], "canonical": text, "payload_hash": r["payload_hash"],
               "event_hash": event_hash({}, 0, hash_input(r))}
        if got != want:
            failures += 1
            print(f"FAIL parity vector {vec['name']}: {got} != {want}")
    return count, failures


def case_args(case, files):
    args = {"input": os.path.join(files, case["export"]), "json": True}
    if case["anchors"]:
        args["anchors"] = os.path.join(files, case["anchors"])
    if case["keys"] is not None:
        args["key_env"] = "TAMPERLOG_VECTOR_KEYS"
    args["chain"] = case["chain"]
    args["min_epoch"] = case["min_epoch"]
    return args


def run_cli(cli, case, files):
    cmd = [cli, "verify", "--json", "--input", os.path.join(files, case["export"])]
    if case["anchors"]:
        cmd += ["--anchors", os.path.join(files, case["anchors"])]
    env = {k: v for k, v in os.environ.items() if k != "TAMPERLOG_VECTOR_KEYS"}
    if case["keys"] is not None:
        cmd += ["--key-env", "TAMPERLOG_VECTOR_KEYS"]
        env["TAMPERLOG_VECTOR_KEYS"] = case["keys"]
    if case["min_epoch"] is not None:
        cmd += ["--min-epoch", str(case["min_epoch"])]
    if case["chain"] is not None:
        cmd += ["--chain", case["chain"]]
    p = subprocess.run(cmd, capture_output=True, env=env, check=False)
    out = json.loads(p.stdout)
    if out["exit_code"] != p.returncode:
        raise AssertionError(f"{case['name']}: CLI exit code {p.returncode} != {out['exit_code']}")
    return out


def without_message(v):
    return {k: x for k, x in v.items() if k != "message"}


def check_verify_vectors(root, cli):
    files = os.path.join(root, "verify", "files")
    cases = load_json(os.path.join(root, "verify", "cases.json"))
    failures = 0
    for case in cases:
        env = {}
        if case["keys"] is not None:
            env["TAMPERLOG_VECTOR_KEYS"] = case["keys"]
        got = run(case_args(case, files), env)
        if without_message(got) != without_message(case["expected"]):
            failures += 1
            print(f"FAIL verify case {case['name']}:\n  got      {got}\n  expected {case['expected']}")
        if cli:
            live = run_cli(cli, case, files)
            if without_message(live) != without_message(got):
                failures += 1
                print(f"FAIL CLI differs on {case['name']}:\n  cli    {live}\n  python {got}")
    return len(cases), failures


# ---------------------------------------------------------------- main

USAGE = """usage: verify.py verify --input <export.jsonl> [--anchors <anchors.jsonl>]
                 [--key-env <VAR>] [--chain <id>] [--min-epoch <n>] [--json]
       verify.py vectors <vectors-dir> [--cli <tamperlog binary>]"""


def parse_verify_args(argv):
    args = {"json": False}
    it = iter(argv)
    for flag in it:
        if flag == "--json":
            args["json"] = True
            continue
        if flag in ("-h", "--help"):
            print(USAGE)
            sys.exit(EXIT_OK)
        names = {"--input": "input", "--anchors": "anchors", "--key-env": "key_env",
                 "--chain": "chain", "--min-epoch": "min_epoch"}
        if flag not in names:
            raise InputError(f"unknown flag {flag!r}")
        value = next(it, None)
        if value is None:
            raise InputError(f"{flag} needs a value")
        if flag == "--min-epoch":
            if not re.fullmatch(r"\+?[0-9]+", value) or int(value) > U32:
                raise InputError("--min-epoch must be a number")
            value = int(value)
        args[names[flag]] = value
    if not args.get("input"):
        raise InputError("--input is required")
    return args


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(USAGE, file=sys.stdout if argv else sys.stderr)
        return EXIT_OK if argv else EXIT_INPUT
    if argv[0] == "vectors":
        if len(argv) not in (2, 4) or (len(argv) == 4 and argv[2] != "--cli"):
            print(USAGE, file=sys.stderr)
            return EXIT_INPUT
        root = argv[1]
        cli = argv[3] if len(argv) == 4 else None
        n_hash, f_hash = check_hash_vectors(root)
        n_cases, f_cases = check_verify_vectors(root, cli)
        print(f"hash vectors: {n_hash - f_hash}/{n_hash} pass")
        print(f"verify cases: {n_cases - f_cases}/{n_cases} pass" + (" (CLI matches)" if cli and not f_cases else ""))
        return 0 if f_hash + f_cases == 0 else 1
    if argv[0] != "verify":
        print(USAGE, file=sys.stderr)
        return EXIT_INPUT
    as_json = "--json" in argv[1:]
    try:
        args = parse_verify_args(argv[1:])
    except InputError as e:
        result = {"result": "error", "exit_code": EXIT_INPUT, "chain_id": None, "message": str(e)}
        if as_json:
            print(json.dumps(result))
        else:
            print(USAGE, file=sys.stderr)
            print(f"error: {e}", file=sys.stderr)
        return EXIT_INPUT
    result = run(args, os.environ)
    if args["json"]:
        print(json.dumps(result, separators=(",", ":")))
    elif result["result"] == "error":
        print(text_of(result), file=sys.stderr)
    else:
        print(text_of(result))
    return result["exit_code"]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
