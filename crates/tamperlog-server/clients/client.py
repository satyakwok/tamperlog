"""Append events and verify a chain over HTTP, with the standard library.

    TAMPERLOG_TOKEN=... python3 client.py
"""

import json
import os
import urllib.request

URL = os.environ.get("TAMPERLOG_URL", "http://127.0.0.1:8080")
TOKEN = os.environ["TAMPERLOG_TOKEN"]


def call(method, path, body=None, idempotency_key=None):
    headers = {"Authorization": f"Bearer {TOKEN}"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if idempotency_key:
        headers["Idempotency-Key"] = idempotency_key
    req = urllib.request.Request(URL + path, data=data, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=15) as res:
        return json.loads(res.read())


record = call(
    "POST",
    "/v1/chains/billing/events",
    {"event_type": "invoice.paid", "actor": "user:7", "action": "pay",
     "payload": {"invoice": 42, "amount_cents": 1999}},
    idempotency_key="invoice-42-paid",
)
print("stored row", record["row_id"])

report = call("GET", "/v1/chains/billing/verify")
print(report)
if report["result"] != "ok":
    raise SystemExit(f"chain is not intact: {report}")
