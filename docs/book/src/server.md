<!-- llms: tamperlog-server: run it, routes, auth, limits, idempotent retries, TLS and anchors. -->

# HTTP server

`tamperlog-server` puts a Postgres chain behind HTTP, so any language can append, read, anchor, verify and export.

## Run it

```sh
export TAMPERLOG_TOKEN=$(openssl rand -hex 32)
export TAMPERLOG_KEYS=1:$(openssl rand -hex 32)
cd crates/tamperlog-server && docker compose up --build
```

Or build it: `cargo build --release -p tamperlog-server`, then:

```sh
DATABASE_URL=postgres://... TAMPERLOG_TOKEN=... TAMPERLOG_KEYS=1:... \
TAMPERLOG_ANCHOR_FILE=/mnt/offsite/anchors.jsonl ./target/release/tamperlog-server
```

| Setting | Default |
|---|---|
| `DATABASE_URL` | required |
| `TAMPERLOG_KEYS` | required: `1:<64 hex chars>`, add `,2:<hex>` to rotate |
| `TAMPERLOG_TOKEN` | required, 32 characters or more |
| `TAMPERLOG_ANCHOR_FILE` | none: `POST .../anchor` answers 409 |
| `--bind` or `TAMPERLOG_BIND` | `127.0.0.1:8080` |
| `--max-body-bytes` | 8 MiB |
| `--max-batch` | 1000 events per request |
| `--request-timeout-secs` | 10 |

The server refuses to start without a token. `--insecure-no-auth` turns authentication off, and only on a loopback address.
Keys and the token come from the environment only and are never logged. The token is compared in constant time.

## Use it

```sh
curl -X POST http://127.0.0.1:8080/v1/chains/billing/events \
  -H "Authorization: Bearer $TAMPERLOG_TOKEN" -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: invoice-42-paid' \
  -d '{"event_type":"invoice.paid","actor":"user:7","action":"pay","payload":{"invoice":42,"amount_cents":1999}}'
curl http://127.0.0.1:8080/v1/chains/billing/verify -H "Authorization: Bearer $TAMPERLOG_TOKEN"
```

```text
{"result":"ok","exit_code":0,"chain_id":"billing","checked":1,"last_hash":"...","anchors":0}
```

`anchors` counts the anchors for this chain that verification used. 0 means none: no `TAMPERLOG_ANCHOR_FILE`, no file yet, or no anchor for this chain in it. Then deleted newest rows cannot be detected, so alert on it as well as on `result`.

| Route | Does |
|---|---|
| `POST /v1/chains/{chain}/events` | append one event, or `{"events":[...]}` in one transaction |
| `GET /v1/chains/{chain}/records?after=&limit=` | a page of rows, untrusted until verified |
| `GET /v1/chains/{chain}/tip` | the newest row |
| `POST /v1/chains/{chain}/anchor` | write the tip to the anchors file |
| `GET /v1/chains/{chain}/verify` | the `tamperlog verify --json` report, plus `anchors`: how many anchors it used |
| `GET /v1/chains/{chain}/export` | the chain as an export file |
| `GET /healthz` | database reachable; no token needed |

Errors are `{"error":{"code":"...","message":"..."}}` with codes `invalid_request`, `invalid_event`, `unauthorized`, `batch_too_large`, `idempotency_key_reused`, `no_anchor_sink`, `anchors_unreadable`, `not_found` and `unavailable`.
The full reference is [openapi.yaml](https://github.com/satyakwok/tamperlog/blob/main/crates/tamperlog-server/openapi.yaml).
Clients: [curl](https://github.com/satyakwok/tamperlog/blob/main/crates/tamperlog-server/clients/curl.sh), [Python](https://github.com/satyakwok/tamperlog/blob/main/crates/tamperlog-server/clients/client.py), [Node](https://github.com/satyakwok/tamperlog/blob/main/crates/tamperlog-server/clients/client.mjs).

## Retries

Send `Idempotency-Key` on `POST .../events` and a retry is safe.
The same key with the same JSON returns the first response, marked `Idempotent-Replayed: true`, and stores nothing.
The same key with a different body gets 422.

## TLS

There is none inside. Put a reverse proxy in front that terminates TLS, such as Caddy:

```text
audit.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

For the database connection, add `?sslmode=verify-full` to `DATABASE_URL`.

## Anchors

Call `POST .../anchor` on a schedule and copy `TAMPERLOG_ANCHOR_FILE` to storage the database owner cannot rewrite.
`GET .../verify` checks against the local file. If that file exists but cannot be read or parsed, it answers 500 with code `anchors_unreadable` and does not verify; for an independent check, run `tamperlog verify` on an export with your own copy of the anchors.
