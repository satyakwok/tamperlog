# Changelog

All notable changes to tamperlog-server are listed here. The format follows
Keep a Changelog and the project uses Semantic Versioning.

## [0.1.0] - 2026-12-16

### Added

- HTTP routes for one chain: `POST /v1/chains/{chain}/events` (one event, or
  `{"events":[...]}` in one transaction), `GET .../records?after=&limit=`,
  `GET .../tip`, `POST .../anchor`, `GET .../verify`, `GET .../export`, and
  `GET /healthz`.
- Bearer token from `TAMPERLOG_TOKEN`, compared in constant time. The server
  refuses to start without one; `--insecure-no-auth` works only on a loopback
  address. Default bind `127.0.0.1:8080`.
- Keys from `TAMPERLOG_KEYS` only, never logged.
- Limits on body size, events per request and request time.
- `Idempotency-Key` on `POST .../events`: a retry with the same body replays
  the first response; a different body gets 422.
- `GET .../verify` returns the `tamperlog verify --json` object plus
  `anchors`, the number of anchors it used. An unreadable anchors file is
  reported as 500 `anchors_unreadable`.
- `openapi.yaml`, a Dockerfile (static, non-root), a compose file with
  Postgres, and curl, Python and Node clients.
