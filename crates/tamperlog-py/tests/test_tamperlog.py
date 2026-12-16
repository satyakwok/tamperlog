"""Tests of the Python package against the shared vectors."""

import json
import os
import pathlib

import pytest

import tamperlog

VECTORS = pathlib.Path(__file__).resolve().parents[2] / "tamperlog" / "tests" / "vectors"
CASES = json.loads((VECTORS / "verify" / "cases.json").read_text(encoding="utf-8"))
KEY = "1:" + "07" * 32


def without_message(report):
    return {k: v for k, v in report.items() if k != "message"}


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_verify_vectors(case):
    files = VECTORS / "verify" / "files"
    export = (files / case["export"]).read_bytes().decode("utf-8")
    anchors = (files / case["anchors"]).read_text(encoding="utf-8") if case["anchors"] else None
    report = tamperlog.verify_export(
        export, anchors=anchors, keys=case["keys"], min_epoch=case["min_epoch"], chain=case["chain"]
    )
    assert without_message(report) == without_message(case["expected"])


def hash_vectors():
    inputs = json.loads((VECTORS / "v1_inputs.json").read_text(encoding="utf-8"))
    expected = json.loads((VECTORS / "v1_expected.json").read_text(encoding="utf-8"))
    # A Chain starts at row 1, so only first-row vectors without redaction apply.
    return [(i, e) for i, e in zip(inputs, expected) if i["prev_hash"] is None and not i.get("redact")]


@pytest.mark.parametrize("vector", hash_vectors(), ids=[i["name"] for i, _ in hash_vectors()])
def test_hash_vectors(vector):
    inp, want = vector
    keys = tamperlog.KeyRing()
    if inp["key_epoch"]:
        keys.add(inp["key_epoch"], bytes.fromhex(inp["key_hex"]))
    chain = tamperlog.Chain(inp["chain_id"], keys)
    rec = chain.append(inp["event_type"], actor=inp["actor"], action=inp["action"],
                       payload=inp["payload"], time=inp["event_time"])
    assert rec["payload_canonical"] == want["payload_json"]
    assert rec["payload_hash"] == want["payload_hash"]
    assert rec["event_hash"] == want["event_hash"]
    assert rec["key_epoch"] == want["key_epoch"]


def test_chain_round_trip_and_tamper():
    keys = tamperlog.KeyRing.parse(KEY)
    chain = tamperlog.Chain("payments", keys)
    for amount in (120, 450, 990):
        chain.append("payment.captured", actor="service:billing", action="capture",
                     payload={"amount": amount})
    assert len(chain) == 3
    assert chain.verify()["result"] == "ok"
    anchors = '{"format":"tamperlog.anchors","version":1}\n' + chain.anchor() + "\n"
    export = chain.export_jsonl()
    assert tamperlog.verify_export(export, anchors=anchors, keys=keys)["result"] == "ok"

    edited = export.replace('\\"amount\\":990', '\\"amount\\":99')
    report = tamperlog.verify_export(edited, anchors=anchors, keys=KEY)
    assert report["result"] == "broken"
    assert report["row_id"] == 3
    assert report["reason"] == "payload_hash_mismatch"

    shortened = "".join(export.splitlines(keepends=True)[:3])
    report = tamperlog.verify_export(shortened, anchors=anchors, keys=keys)
    assert report["result"] == "truncated"
    assert report["exit_code"] == 1


def test_payload_rules_and_errors():
    chain = tamperlog.Chain("c", tamperlog.KeyRing.parse(KEY))
    with pytest.raises(tamperlog.TamperlogError):
        chain.append("a.b", actor="u", action="x", payload={"f": 1.5})
    with pytest.raises(tamperlog.TamperlogError):
        chain.append("a.b", actor="u", action="x", payload={"n": 2**60})
    with pytest.raises(tamperlog.TamperlogError):
        chain.append("a.b", actor="u", action="x", payload={"x": float("nan")})
    with pytest.raises(tamperlog.TamperlogError):
        chain.append("Bad", actor="u", action="x")
    with pytest.raises(tamperlog.TamperlogError):
        tamperlog.KeyRing.parse("1:0707")
    with pytest.raises(tamperlog.TamperlogError):
        tamperlog.KeyRing().add(0, b"k" * 32)
    assert len(chain) == 0
    assert tamperlog.verify_export("nope", keys="1:00")["result"] == "error"


def test_keys_are_not_shown():
    keys = tamperlog.KeyRing()
    keys.add(1, b"\xab" * 32)
    assert keys.current_epoch == 1
    assert "ab" not in repr(keys).lower()
