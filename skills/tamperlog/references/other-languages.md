# Other languages

## HTTP: tamperlog-server

Run it with `TAMPERLOG_TOKEN` (32+ characters), `TAMPERLOG_KEYS` and `DATABASE_URL` in the environment. It binds to `127.0.0.1:8080` and has no TLS; put a reverse proxy in front.

```sh
curl -X POST http://127.0.0.1:8080/v1/chains/billing/events \
  -H "Authorization: Bearer $TAMPERLOG_TOKEN" -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: invoice-42-paid' \
  -d '{"event_type":"invoice.paid","actor":"user:7","action":"pay","payload":{"invoice":42,"amount_cents":1999}}'
curl http://127.0.0.1:8080/v1/chains/billing/verify -H "Authorization: Bearer $TAMPERLOG_TOKEN"
```

- Batches: `{"events":[...]}`, up to 1000 per request, one transaction.
- Always send `Idempotency-Key` on writes that may be retried. Same key and body: the first response is replayed. Different body: 422.
- `GET .../verify` returns the `tamperlog verify --json` object plus `anchors` (how many anchors it used); check `result == "ok"` and `anchors > 0`.
- `POST .../anchor` on a schedule; copy the anchors file off the database host.

```python
import json, os, urllib.request

def post_event(chain, event, key):
    req = urllib.request.Request(
        f"http://127.0.0.1:8080/v1/chains/{chain}/events",
        data=json.dumps(event).encode(),
        headers={"Authorization": f"Bearer {os.environ['TAMPERLOG_TOKEN']}",
                 "Content-Type": "application/json", "Idempotency-Key": key},
        method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.load(resp)

post_event("billing", {"event_type": "invoice.paid", "actor": "user:7", "action": "pay",
                       "payload": {"invoice": 42, "amount_cents": 1999}}, "invoice-42-paid")
```

## Python package

Distribution name `tamperlog-py`, import name `tamperlog`. The PyPI package named "tamperlog" is an unrelated project; do not install it.

```python
import os
import tamperlog

keys = tamperlog.KeyRing.parse(os.environ["AUDIT_KEYS"])
report = tamperlog.verify_export(open("chain.jsonl").read(),
                                 anchors=open("anchors.jsonl").read(), keys=keys)
if report["result"] != "ok":
    raise SystemExit(f"audit log failed verification: {report}")
```

Payloads: no floats (`1999` cents, not `19.99`), integers within +-(2**53 - 1), ASCII keys.

## No build step

`tools/verify.py` in the repository verifies exports with only the Python standard library, with the same flags, exit codes and JSON as the CLI.

## Browser

https://tamperlog.satyakwok.dev/verify/ verifies an export and anchors file locally; nothing is uploaded.
