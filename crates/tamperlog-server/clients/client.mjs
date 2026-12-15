// Append events and verify a chain over HTTP. Node 18 or newer.
//   TAMPERLOG_TOKEN=... node client.mjs
const url = process.env.TAMPERLOG_URL ?? "http://127.0.0.1:8080";
const token = process.env.TAMPERLOG_TOKEN;

async function call(method, path, body, idempotencyKey) {
  const headers = { Authorization: `Bearer ${token}` };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (idempotencyKey) headers["Idempotency-Key"] = idempotencyKey;
  const res = await fetch(url + path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(15000),
  });
  const json = await res.json();
  if (!res.ok) throw new Error(`${res.status}: ${JSON.stringify(json)}`);
  return json;
}

// Integers only: amounts in minor units, never floats.
const record = await call(
  "POST",
  "/v1/chains/billing/events",
  { event_type: "invoice.paid", actor: "user:7", action: "pay", payload: { invoice: 42, amount_cents: 1999 } },
  "invoice-42-paid",
);
console.log("stored row", record.row_id);

const report = await call("GET", "/v1/chains/billing/verify");
console.log(report);
if (report.result !== "ok") process.exit(1);
