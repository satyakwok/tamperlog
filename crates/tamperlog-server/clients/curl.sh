#!/bin/sh
# Append, read, anchor, verify and export with curl.
# Needs TAMPERLOG_URL (default http://127.0.0.1:8080) and TAMPERLOG_TOKEN.
set -eu
URL=${TAMPERLOG_URL:-http://127.0.0.1:8080}
AUTH="Authorization: Bearer $TAMPERLOG_TOKEN"
CHAIN=${CHAIN:-billing}

# One event. The Idempotency-Key makes a retry safe: it returns the first
# response instead of storing the event twice.
curl -fsS -X POST "$URL/v1/chains/$CHAIN/events" -H "$AUTH" \
  -H 'Content-Type: application/json' -H 'Idempotency-Key: invoice-42-paid' \
  -d '{"event_type":"invoice.paid","actor":"user:7","action":"pay","payload":{"invoice":42,"amount_cents":1999}}'
echo

# Several events in one transaction.
curl -fsS -X POST "$URL/v1/chains/$CHAIN/events" -H "$AUTH" \
  -H 'Content-Type: application/json' \
  -d '{"events":[{"event_type":"invoice.sent","actor":"service:mailer","action":"send","payload":{"invoice":43}},
                 {"event_type":"invoice.sent","actor":"service:mailer","action":"send","payload":{"invoice":44}}]}'
echo

curl -fsS "$URL/v1/chains/$CHAIN/records?after=0&limit=10" -H "$AUTH"; echo
curl -fsS "$URL/v1/chains/$CHAIN/tip" -H "$AUTH"; echo
curl -fsS -X POST "$URL/v1/chains/$CHAIN/anchor" -H "$AUTH"; echo
curl -fsS "$URL/v1/chains/$CHAIN/verify" -H "$AUTH"; echo
curl -fsS "$URL/v1/chains/$CHAIN/export" -H "$AUTH" -o "$CHAIN.export.jsonl"
echo "export written to $CHAIN.export.jsonl"
