<!-- llms: Rules for coding assistants, the agent skill, and machine-readable entry points. -->

# AI agents

This page is for coding assistants and other tools that write code against tamperlog.
The rules below are the same ones published in the repository's [`context7.json`](https://github.com/satyakwok/tamperlog/blob/main/context7.json), word for word.

## Rules

1. Always use a keyed KeyRing with epoch 1 or higher and a key of at least 32 bytes, for example KeyRing::parse("1:KEY_HEX") with 64 hex characters. Epoch 0 (an empty KeyRing) is unkeyed SHA-256 and is for legacy chains only.
2. Keep keys off the database host and never log them: load them from the environment or a secret manager, and never print the key spec string.
3. Anchor on a schedule (PgStore::anchor) to storage the database owner cannot rewrite, and always verify with anchors: without them, rows deleted from the end of a chain go unnoticed.
4. Payloads must have no floats (store money as integer minor units or strings), integers within +-(2^53-1), and ASCII object keys.
5. Treat every verdict except Verdict::Ok as a failure, and match Verdict and BreakReason with a wildcard arm: both are non_exhaustive.
6. Use PgStore::append_batch for bulk writes, and PgStore::append_in (feature sqlx-08) to commit the audit row in the same transaction as the business change.
7. Never UPDATE or DELETE rows of tamperlog_events, and never edit a released tamperlog migration.
8. Records read from files or the database (Record::from_json, ExportReader, PgStore::records) are untrusted until a Verifier returns Verdict::Ok for them.
9. Rotate keys by adding a higher epoch ("1:OLD_HEX,2:NEW_HEX"); never reuse an epoch number for a different key, and never drop an epoch that rows still use.
10. Redaction is opt-in: payloads are stored exactly as given unless feature redact is on and EventBuilder::redact_secrets is called, so keep secrets out of payloads.

## Agent skill

The repository ships an agent skill in [`skills/tamperlog`](https://github.com/satyakwok/tamperlog/tree/main/skills/tamperlog): when to use tamperlog and when not, which API to pick, complete examples, and a checker that flags rule violations in Rust code.

```sh
npx skills add satyakwok/tamperlog
python3 skills/tamperlog/scripts/check_tamperlog.py src/
```

## Machine-readable entry points

- [`llms.txt`](llms.txt): an index of this site, one line per page, with the rules.
- [`llms-full.txt`](llms-full.txt): every page of this site as one Markdown file.
- [Specification](spec.md): the hash format, file formats and verification algorithm, precise enough to implement.
- API reference: `cargo doc -p tamperlog --all-features --open`.

## Picking the API

| Task | Use |
|---|---|
| Rows in Postgres | `PgStore::append`, `append_batch` |
| Audit row in the same transaction as a change | `PgStore::append_in` (feature `sqlx-08`) |
| Rows in memory or in a test | `Chain` |
| Rows in another store | `Record::seal`, `Record::to_json`, `Record::from_json`, `Verifier` |
| Check an export file | `ExportCheck`, or `tamperlog verify --json` |
| Any language over HTTP | `tamperlog-server` |
| Python | the `tamperlog-py` Python package (`import tamperlog`) |
