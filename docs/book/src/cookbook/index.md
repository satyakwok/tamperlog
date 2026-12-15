<!-- llms: Complete, tested programs for common audit jobs. -->

# Cookbook

Complete programs for common jobs. Each one compiles and runs in CI against a real Postgres.

- [Audit a payment](audit-a-payment.md): the payment and its audit row in one transaction.
- [Audit an AI agent action](audit-an-ai-agent-action.md): what the agent asked to do, who approved it, what happened.
- [Nightly verify with an alert](nightly-verify.md): check every chain and alert on any failure.
- [Export for an auditor](export-for-an-auditor.md): hand over files someone can check without your database.

They read `DATABASE_URL` and `AUDIT_KEYS` (`"1:<64 hex chars>"`) from the environment.
