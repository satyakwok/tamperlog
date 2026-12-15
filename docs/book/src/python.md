<!-- llms: The Python package: KeyRing, Chain and verify_export, with the same JSON as the CLI. -->

# Python

The Python package keeps keyed chains in memory and verifies exports from any tamperlog writer. No database needed.
Its distribution name is `tamperlog-py`; you import it as `tamperlog`.
This project is not related to the PyPI package "tamperlog", which belongs to someone else.

```sh
pip install maturin
maturin build --release -m crates/tamperlog-py/Cargo.toml
pip install target/wheels/tamperlog_py-*.whl
```

```python
import os
import tamperlog

keys = tamperlog.KeyRing.parse(os.environ["AUDIT_KEYS"])  # "1:<64 hex chars>"
chain = tamperlog.Chain("billing", keys)
chain.append("invoice.paid", actor="user:7", action="pay",
             payload={"invoice": 42, "amount_cents": 1999})
print(chain.verify())  # {'result': 'ok', 'exit_code': 0, ...}
```

Verify an export from Postgres, the HTTP server or another writer:

```python
report = tamperlog.verify_export(
    open("chain.jsonl").read(), anchors=open("anchors.jsonl").read(), keys=keys
)
if report["result"] != "ok":
    raise SystemExit(f"audit log failed verification: {report}")
```

`verify_export` returns the same object as `tamperlog verify --json`. Treat every `result` except `"ok"` as a failure.

| Name | Does |
|---|---|
| `KeyRing.parse(spec)`, `KeyRing().add(epoch, key_bytes)` | keys; `repr` never shows them |
| `Chain(chain_id, keys)` | an in-memory chain |
| `chain.append(event_type, actor, action, payload=None, time=None)` | returns the stored record as a dict |
| `chain.records()`, `chain.anchor()`, `chain.export_jsonl()` | rows, the tip anchor line, the export text |
| `chain.verify(anchors=None)` | the report dict |
| `verify_export(export, anchors=None, keys=None, min_epoch=None, chain=None)` | the report dict |

Errors raise `tamperlog.TamperlogError`, a `ValueError`.
Payloads follow the [payload rules](payload-rules.md): `1.5` raises; store money in minor units.

To post events to a server from Python instead, see the [HTTP server](server.md) client.
