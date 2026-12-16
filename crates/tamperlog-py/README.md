# tamperlog-py: tamperlog for Python

The distribution is named `tamperlog-py`; the import name is `tamperlog`.
This project is not related to the PyPI package "tamperlog", which belongs to someone else.

Python bindings for [tamperlog](https://tamperlog.satyakwok.dev) ([source](https://github.com/satyakwok/tamperlog/tree/main/crates/tamperlog-py), [docs](https://tamperlog.satyakwok.dev/python.html)):
keyed hash chains in memory, and offline verification of exports from any
tamperlog writer. No database needed.

```python
import os
import tamperlog

keys = tamperlog.KeyRing.parse(os.environ["AUDIT_KEYS"])  # "1:<64 hex chars>"
chain = tamperlog.Chain("billing", keys)
chain.append("invoice.paid", actor="user:7", action="pay",
             payload={"invoice": 42, "amount_cents": 1999})
print(chain.verify())  # {'result': 'ok', 'exit_code': 0, ...}

report = tamperlog.verify_export(
    open("chain.jsonl").read(), anchors=open("anchors.jsonl").read(), keys=keys
)
if report["result"] != "ok":
    raise SystemExit(f"audit log tampered with: {report}")
```

`verify_export` returns the same object as `tamperlog verify --json`. Treat
every `result` except `"ok"` as a failure.

Payloads: no floats (store money in minor units), integers within
+-(2**53 - 1), ASCII object keys.

## Build

```sh
pip install maturin
maturin build --release -m crates/tamperlog-py/Cargo.toml
pip install target/wheels/tamperlog_py-*.whl
```
