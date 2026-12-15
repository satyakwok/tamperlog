# Changelog

All notable changes are listed here. The format follows Keep a Changelog and
the project uses Semantic Versioning.

## [0.1.0] - unreleased

### Added

- Record type, canonical encoding v1 (documented, byte-compatible with the
  original TypeScript writer) and parity fixtures.
- Event hashes: SHA-256 at key epoch 0, HMAC-SHA256 at epochs 1 and up, with
  the epoch stored per row so keys can rotate.
- Streaming, constant-memory verification with the verdicts `Ok`, `Broken`,
  `TruncatedSinceAnchor` and `KeyEpochUnknown`, plus a minimum-epoch setting
  that blocks downgrades to unkeyed rows.
- Tip anchors that name one committed row, the `AnchorSink` trait and an
  append-only, fsynced `FileSink`.
- Feature `anchorer`: per-sink time budget and circuit breaker, health report.
- Feature `postgres`: migration, per-chain advisory-lock append with bounded
  retry, paginated verification, JSONL export, `anchor()`.
- Bounded JSONL reader and the offline `tamperlog verify` command.
