<!-- llms: Record an AI agent's tool calls: request, approver and outcome, with redaction. -->

# Audit an AI agent action

An agent that can act (refund, delete, send) needs a record of what it asked to do, who approved it, and what happened.
Write two events per tool call: one before it runs, one after.

- One chain per agent, so its actions have one order.
- The actor is the agent; the approver goes in the payload.
- Record the arguments the tool actually received, not the model's text.
- With feature `redact`, `redact_secrets()` replaces values under keys such as `token` or `password` before hashing. It is a safety net; still keep secrets out.

```sh
cargo add tamperlog --features postgres,redact
cargo add tokio --features macros,rt-multi-thread
cargo add serde_json
```

```rust
use serde_json::{json, Value};
use tamperlog::{Action, Actor, ChainId, Event, EventType, KeyRing, PgStore, Record};

struct ToolCall<'a> {
    run_id: &'a str,
    tool: &'a str,
    arguments: Value,
    approved_by: Option<&'a str>,
}

fn event(chain: &ChainId, kind: &str, action: &str, payload: Value) -> Result<Event, tamperlog::Error> {
    Event::builder(chain.clone(), EventType::new(kind)?)
        .actor(Actor::new("agent:support-bot")?)
        .action(Action::new(action)?)
        .payload(payload)
        .redact_secrets()
        .build()
}

async fn run_tool(
    audit: &PgStore,
    chain: &ChainId,
    call: &ToolCall<'_>,
) -> Result<(Record, Record), Box<dyn std::error::Error>> {
    // Before: what the agent is about to do, and who allowed it.
    let requested = audit
        .append(&event(chain, "agent.tool.requested", "request", json!({
            "run_id": call.run_id,
            "tool": call.tool,
            "arguments": call.arguments,
            "approved_by": call.approved_by,
        }))?)
        .await?;

    let outcome = match call.tool {
        "refund" => Ok(json!({ "refund_id": "rf_1001" })),
        other => Err(format!("unknown tool {other}")),
    };

    // After: what happened, success or not.
    let (action, result) = match &outcome {
        Ok(value) => ("complete", json!({ "ok": true, "result": value })),
        Err(message) => ("fail", json!({ "ok": false, "error": message })),
    };
    let done = audit
        .append(&event(chain, "agent.tool.finished", action, json!({
            "run_id": call.run_id,
            "tool": call.tool,
            "outcome": result,
        }))?)
        .await?;
    Ok((requested, done))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let audit = PgStore::connect(&std::env::var("DATABASE_URL")?, KeyRing::parse(&std::env::var("AUDIT_KEYS")?)?).await?;
    audit.migrate().await?;
    let chain = ChainId::new("agent:support-bot")?;

    let call = ToolCall {
        run_id: "run_8c1e",
        tool: "refund",
        arguments: json!({ "order": 5512, "amount_cents": 2500, "api_token": "sk-live-abcdefgh12345678" }),
        approved_by: Some("user:7"),
    };
    let (requested, done) = run_tool(&audit, &chain, &call).await?;
    println!("row {}: {}", requested.row_id(), requested.payload_json());
    println!("row {}: {}", done.row_id(), done.payload_json());
    assert!(requested.payload_json().contains(r#""api_token":"[REDACTED]""#));

    let verdict = audit.verify(&chain, []).await?;
    assert!(verdict.is_ok(), "{verdict}");
    Ok(())
}
```

The stored request shows `"api_token":"[REDACTED]"`.

When something goes wrong, the chain answers: which tool ran, with which arguments, approved by whom, in what order, and that none of it was changed afterwards.
