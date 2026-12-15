# Stability

tamperlog follows [semver](https://semver.org). Before 1.0, a breaking change
bumps the minor version (0.1 to 0.2); after 1.0, the major version.

## Stable

[SPEC.md](https://github.com/satyakwok/tamperlog/blob/main/SPEC.md) is the reference for everything in this section.

These never change within a format version. A new version is added next to
the old one, and readers keep accepting the old one.

- **Hash format v1.** Canonical payload encoding, `payload_hash`, the
  `event_hash` input and its SHA-256 (epoch 0) and HMAC-SHA256 (epoch 1 and up)
  hashing. Frozen by the test vectors in `crates/tamperlog/tests/vectors/`, which must never
  change. Redaction is not part of the format: it is an opt-in writer policy
  (feature `redact`) applied before encoding, and verification never
  re-applies it, so chains written with or without it verify the same way.
- **Export format** `tamperlog.export` version 1: a header line
  `{"format":"tamperlog.export","version":1,"chain_id":"..."}`, then one record
  per line with the fields `v, chain_id, row_id, event_time, event_type,
  actor_type, action, payload_canonical, payload_hash, prev_hash, event_hash,
  key_epoch`.
- **Anchors format** `tamperlog.anchors` version 1: a header line
  `{"format":"tamperlog.anchors","version":1}`, then one anchor per line
  (`Anchor::to_json`).
- Files with an unknown format name or version are rejected with an error that
  names the version, never guessed at.
- **Database schema.** Migrations in `crates/tamperlog/migrations/` are append-only: a released
  file never changes; changes come as new files.
- **CLI exit codes:** 0 intact, 1 tampering evidence, 2 unknown key epoch,
  3 usage or input error.
- **CLI `--json` output:** the keys `result`, `exit_code`, `chain_id` and the
  per-result keys documented in `tamperlog verify --help`. New keys may be
  added; existing ones keep their meaning. `reason` codes come from
  `BreakReason::code`.

## Third-party types

The default API exposes no third-party types. Feature `sqlx-08` is the
exception: `PgStore::append_in`, `append_batch_in`, `from_pool` and
`PgStoreBuilder::build_with_pool` take sqlx 0.8 types. Support for another
sqlx release comes as a new feature next to it, such as `sqlx-09`.

## Not stable

- CLI text output and all error and `Display` messages: for humans, may change.
- Anything not reachable from the crate root, and items marked `#[doc(hidden)]`.
- Benchmark numbers.

Public enums and error kinds are `#[non_exhaustive]`: new variants are not
breaking changes, so match them with a wildcard arm.

## API changes

CI keeps a snapshot of the public API (`public-api.txt`, from
`cargo public-api`). Any change to it shows up in the diff of the pull request
that makes it.

## MSRV

Rust 1.85. Raising it is not a breaking change but happens only in a minor
release, never a patch release, and only to a toolchain at least six months
old. PostgreSQL 14 or newer.
