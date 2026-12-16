# Changelog

All notable changes are listed here. The format follows Keep a Changelog and
the project uses Semantic Versioning.

This file covers the `tamperlog` crate. tamperlog-server has its own
[changelog](https://github.com/satyakwok/tamperlog/blob/main/crates/tamperlog-server/CHANGELOG.md).

## [0.1.0] - 2026-12-16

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
- Feature `postgres`: `PgStore::connect` and `PgStore::builder`, migration,
  per-chain advisory-lock append with bounded retry, `append_batch`,
  paginated verification, export, `anchor()` with a per-sink time budget and
  circuit breaker, health report.
- Versioned file formats with header lines (`tamperlog.export`,
  `tamperlog.anchors`, version 1); unknown versions are rejected.
- `ExportReader` and the offline `tamperlog verify` command, with stable exit
  codes and `--json` output.
- A small, flat public API: validated `ChainId`, `EventType`, `Actor`,
  `Action`, `EventTime`; `Event::builder`; `Record` with getters; `Error`
  with `ErrorKind`, wrapping database and I/O errors; no third-party types.
- In-memory `Chain` API.
- `Record::to_json` and `Record::from_json`: one export line per record, for
  storage tamperlog does not ship (example `custom_store`).
- Feature `sqlx-08`: `PgStore::append_in` and `append_batch_in` write inside
  the caller's transaction; `PgStore::from_pool` and
  `PgStoreBuilder::build_with_pool` reuse an existing pool.
- `PgStore::records` reads a page of rows after a row id.
- `tamperlog --help` and `-h` exit 0; `tamperlog --version`.
- `SPEC.md`: hash format, file formats and the verification algorithm with
  every verdict. `tools/verify.py` implements it in Python (standard library
  only) and is checked against every vector and the CLI.
- `ExportCheck` and `VerifyReport`: the checks of `tamperlog verify` as a
  library, with the same exit codes and `--json` output; `Anchor::read`
  reads anchors from any reader.
- `tamperlog-server`: HTTP API for appending (one event or a batch, with
  `Idempotency-Key`), paging, tip, anchoring, verifying and exporting
  chains. Bearer token required, limits on body size, batch size and
  request time; OpenAPI description, Dockerfile and compose file.
- Python package `tamperlog-py` (`crates/tamperlog-py`, imported as `tamperlog`, PyO3 and maturin, one abi3 wheel
  for Python 3.9 and newer): `KeyRing`, `Chain` and `verify_export`, tested
  with the shared vectors.
- Features `tls-rustls` and `tls-native-tls` for TLS connections to Postgres.
- `tamperlog-server`: `GET .../verify` answers 500 `anchors_unreadable` when
  the anchors file cannot be read or parsed, instead of 503 `unavailable`.
- `tamperlog-server`: the `GET .../verify` report has `anchors`, the number
  of anchors for the chain that verification used.
- Documentation site at https://tamperlog.satyakwok.dev with guides, a
  cookbook, the specification, `llms.txt` and `llms-full.txt`. Every Rust
  example in it runs in CI.
- Agent skill (`skills/tamperlog`) with a checker for rule violations, and
  `context7.json` with the same usage rules.
- Browser verifier (`crates/tamperlog-wasm`, wasm-bindgen): `verify` returns
  the `tamperlog verify --json` object, and a static page verifies an export
  and its anchors by drag and drop, without uploading anything. The core
  crate builds for `wasm32-unknown-unknown`.
- Shared verification vectors (`tests/vectors/verify/`): exports, anchors and
  the expected `verify --json` output for every verdict and reason.
- Payloads are stored exactly as given. Secret redaction (the rules of the
  original TypeScript writer) is opt-in: `EventBuilder::redact_secrets`,
  feature `redact`.
- `Actor` accepts 1 to 128 chars of `[A-Za-z0-9._:@-]`, such as `user:42` or
  an email address.
- Frozen hash format v1 test vectors, cross-checked with an independent
  implementation.
- `STABILITY.md` and a public API snapshot checked in CI.
- `Verifier::resume_from` to verify after a trusted checkpoint.
- Key material is zeroized on drop.
- Fuzz targets (JSONL, canonical encoding, verify), property tests and
  criterion benchmarks.

### Security

- Event hashes and anchor hashes are compared in constant time (HMAC
  `verify_slice`, `subtle`).
- An append retried after a lost commit finds the earlier attempt by its row
  id and hash, so a concurrent writer in between cannot cause a duplicate.
- Deleting the oldest rows is detected: a stream must start at row 1 unless
  the caller resumes from a checkpoint.
- A verifier with keys rejects unkeyed (epoch 0) rows by default, so a chain
  rewritten without the key does not verify.
- Postgres append retries cannot append the same event twice after a lost
  commit reply; appends use a lock timeout.
- The CLI fails when no anchor names the verified chain, reads its input
  once (pipes work) and treats conflicting anchors as tampering.
- Payload depth is capped without recursion; leap-second timestamps and key
  epochs above `i32::MAX` are rejected; a hung anchor sink holds at most one
  thread.
