<!-- llms: Payload and name rules: no floats, safe integers, ASCII keys, limits and opt-in redaction. -->

# Payload rules

A payload is any JSON value. Before hashing it is turned into canonical JSON: sorted keys, no spaces, one fixed escaping.
The rules below keep that text the same in every language that reads it.

- **No floats.** `19.99` is rejected. Store money as integer minor units (`1999`) or as a string (`"19.99"`).
- **Integers within +-(2^53 - 1).** Larger integers lose precision in JavaScript. Store them as strings.
- **ASCII object keys.** Values may be any Unicode.
- **At most 128 levels of nesting and 1 MiB of canonical JSON.**
- `null` is stored as `{}`.

```rust
use tamperlog::{Action, Actor, Chain, ChainId, EventType, KeyRing};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut chain = Chain::new(ChainId::new("billing")?, KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?);
    let ok = chain
        .event(EventType::new("invoice.paid")?)
        .actor(Actor::new("user:7")?)
        .action(Action::new("pay")?)
        .payload(serde_json::json!({ "amount_cents": 1999, "amount": "19.99", "currency": "EUR" }))
        .build();
    assert!(ok.is_ok());
    Ok(())
}
```

## Names

| Field | Rule | Example |
|---|---|---|
| `chain_id` | up to 128 of `A-Z a-z 0-9 . _ : -` | `billing`, `tenant:42` |
| `event_type` | 1 to 128 of `a-z 0-9 . _ -`, starts with a letter | `invoice.paid` |
| `actor` | 1 to 128 of `A-Z a-z 0-9 . _ : @ -` | `user:7`, `agent:support-bot` |
| `action` | 1 to 64 of `a-z 0-9 _ -` | `pay` |
| `event_time` | `YYYY-MM-DDTHH:MM:SS.mmmZ`, UTC, set to now unless you pass one | `2026-12-16T09:30:00.000Z` |

## Secrets

Payloads are stored exactly as given. Keep secrets out of them.

Redaction is opt-in. With feature `redact`, `EventBuilder::redact_secrets()` replaces values under keys such as `password`, `token`, `api_key` and `authorization`, and values that look like API keys or private keys, with `"[REDACTED]"` before hashing.
It is a safety net for known patterns, not a guarantee.
