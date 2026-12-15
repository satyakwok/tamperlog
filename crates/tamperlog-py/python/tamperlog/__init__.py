"""Tamper-evident audit log: keyed hash chains and offline verification.

    import tamperlog

    keys = tamperlog.KeyRing.parse(os.environ["AUDIT_KEYS"])  # "1:<64 hex chars>"
    chain = tamperlog.Chain("billing", keys)
    chain.append("invoice.paid", actor="user:7", action="pay",
                 payload={"invoice": 42, "amount_cents": 1999})
    assert chain.verify()["result"] == "ok"

    report = tamperlog.verify_export(open("chain.jsonl").read(),
                                     anchors=open("anchors.jsonl").read(),
                                     keys=keys)
    if report["result"] != "ok":
        raise SystemExit(report)
"""

import json as _json

from tamperlog._tamperlog import KeyRing, TamperlogError
from tamperlog._tamperlog import Chain as _Chain
from tamperlog._tamperlog import verify_export as _verify_export

__all__ = ["Chain", "KeyRing", "TamperlogError", "verify_export"]


def _payload_json(payload):
    if payload is None:
        payload = {}
    try:
        return _json.dumps(payload, allow_nan=False, separators=(",", ":"))
    except (TypeError, ValueError) as e:
        raise TamperlogError(f"payload: {e}") from None


class Chain:
    """An in-memory chain. Records are returned as dicts in the export line
    format; store them anywhere and check them later with `verify_export`."""

    def __init__(self, chain_id, keys):
        self._inner = _Chain(chain_id, keys)

    @property
    def chain_id(self):
        return self._inner.chain_id

    def append(self, event_type, *, actor, action, payload=None, time=None):
        """Append one event and return the stored record.

        Payload rules: no floats (store money in minor units), integers
        within +-(2**53 - 1), ASCII object keys."""
        line = self._inner.append(event_type, actor, action, _payload_json(payload), time)
        return _json.loads(line)

    def records(self):
        """Every record, oldest first."""
        return [_json.loads(line) for line in self._inner.records()]

    def anchor(self):
        """An anchor line (str) naming the current tip, or None when empty.
        Write it to storage the database owner cannot rewrite, after the
        line '{"format":"tamperlog.anchors","version":1}'."""
        return self._inner.anchor()

    def export_jsonl(self):
        """The chain as a tamperlog.export file (str)."""
        return self._inner.export_jsonl()

    def verify(self, anchors=None):
        """Verify; returns the `tamperlog verify --json` dict. Anything but
        result == "ok" is a failure."""
        return _json.loads(self._inner.verify(anchors))

    def __len__(self):
        return len(self._inner)

    def __repr__(self):
        return repr(self._inner)


def verify_export(export, anchors=None, keys=None, min_epoch=None, chain=None):
    """Verify an export's text the way `tamperlog verify --json` does.

    `anchors` is the anchors file's text, `keys` a KeyRing or a key spec
    string such as "1:<hex>". Returns a dict with `result` (ok, broken,
    truncated, key_epoch_unknown or error) and `exit_code` (0 only for ok).
    """
    if isinstance(keys, str):
        try:
            keys = KeyRing.parse(keys)
        except TamperlogError as e:
            return {"result": "error", "exit_code": 3, "chain_id": None, "message": str(e)}
    return _json.loads(_verify_export(export, anchors, keys, min_epoch, chain))
