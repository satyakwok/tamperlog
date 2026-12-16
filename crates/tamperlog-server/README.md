# tamperlog-server

An HTTP front for [tamperlog](https://tamperlog.satyakwok.dev) chains in Postgres, so any
language can append, read, anchor, verify and export them.

## Run it

```sh
export TAMPERLOG_TOKEN=$(openssl rand -hex 32)
export TAMPERLOG_KEYS=1:$(openssl rand -hex 32)
cargo install tamperlog-server
DATABASE_URL=postgres://... TAMPERLOG_ANCHOR_FILE=/mnt/offsite/anchors.jsonl tamperlog-server
```

Or with Docker and a Postgres, from a clone of the
[repository](https://github.com/satyakwok/tamperlog):

```sh
docker compose -f crates/tamperlog-server/docker-compose.yml up --build
```

| Setting | Default |
|---|---|
| `DATABASE_URL` | required |
| `TAMPERLOG_KEYS` | required: `1:<64 hex chars>`, add `,2:<hex>` to rotate |
| `TAMPERLOG_TOKEN` | required, 32 characters or more |
| `TAMPERLOG_ANCHOR_FILE` | none: `POST .../anchor` answers 409 |
| `--bind` or `TAMPERLOG_BIND` | `127.0.0.1:8080` |
| `--max-body-bytes` | 8388608 |
| `--max-batch` | 1000 events per request |
| `--request-timeout-secs` | 10 |

The server refuses to start without a token. `--insecure-no-auth` turns
authentication off, and only on a loopback address. Keys and the token are
read from the environment only and are never logged.

## Use it

```sh
curl -X POST http://127.0.0.1:8080/v1/chains/billing/events \
  -H "Authorization: Bearer $TAMPERLOG_TOKEN" -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: invoice-42-paid' \
  -d '{"event_type":"invoice.paid","actor":"user:7","action":"pay","payload":{"invoice":42,"amount_cents":1999}}'
curl http://127.0.0.1:8080/v1/chains/billing/verify -H "Authorization: Bearer $TAMPERLOG_TOKEN"
# {"result":"ok","exit_code":0,"chain_id":"billing","checked":1,"last_hash":"...","anchors":0}
```

| Route | Does |
|---|---|
| `POST /v1/chains/{chain}/events` | append one event, or `{"events":[...]}` in one transaction |
| `GET /v1/chains/{chain}/records?after=&limit=` | a page of rows (untrusted until verified) |
| `GET /v1/chains/{chain}/tip` | the last row |
| `POST /v1/chains/{chain}/anchor` | write the tip to the anchors file |
| `GET /v1/chains/{chain}/verify` | the `tamperlog verify --json` report, plus `anchors`: how many anchors it used |
| `GET /v1/chains/{chain}/export` | the chain as an export file, for `tamperlog verify` |
| `GET /healthz` | database reachable; no token needed |

Full reference: [openapi.yaml](https://github.com/satyakwok/tamperlog/blob/main/crates/tamperlog-server/openapi.yaml). Clients:
[curl](https://github.com/satyakwok/tamperlog/blob/main/crates/tamperlog-server/clients/curl.sh), [Python](https://github.com/satyakwok/tamperlog/blob/main/crates/tamperlog-server/clients/client.py), [Node](https://github.com/satyakwok/tamperlog/blob/main/crates/tamperlog-server/clients/client.mjs).

## Idempotency

Send `Idempotency-Key` on `POST .../events` and a retry is safe: the same key
with the same JSON body returns the first response, marked
`Idempotent-Replayed: true`, and stores nothing. The same key with a
different body is refused with 422. The key and the events commit in one
transaction. Keys stay in `tamperlog_server_idempotency` until you delete
them, for example `DELETE FROM tamperlog_server_idempotency WHERE created_at < now() - interval '30 days'`.

## TLS

There is none inside. Put the server behind a reverse proxy that terminates
TLS and forwards to `127.0.0.1:8080`, such as Caddy:

```text
audit.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

The database connection supports TLS: add `?sslmode=require` (or
`verify-full`) to `DATABASE_URL`.

## Anchors

`POST .../anchor` writes to `TAMPERLOG_ANCHOR_FILE`, and `GET .../verify`
checks against it. If the file exists but cannot be read or parsed, verify
answers 500 with code `anchors_unreadable` and a message saying what is
wrong, instead of a verdict. Call the anchor route on a schedule, and copy the file to
storage the database owner cannot rewrite. A file on the database host does
not protect against its administrator.
