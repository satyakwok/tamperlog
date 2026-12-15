//! HTTP server for tamperlog chains stored in Postgres.
//!
//! Routes (all but `/healthz` need `Authorization: Bearer <token>`):
//!
//! | Method and path | Does |
//! |---|---|
//! | `POST /v1/chains/{chain}/events` | append one event, or `{"events":[...]}` |
//! | `GET /v1/chains/{chain}/records?after=&limit=` | a page of rows |
//! | `GET /v1/chains/{chain}/tip` | the last row |
//! | `POST /v1/chains/{chain}/anchor` | write the tip to the anchors file |
//! | `GET /v1/chains/{chain}/verify` | verify, as `tamperlog verify --json` |
//! | `GET /v1/chains/{chain}/export` | the chain as a `tamperlog.export` file |
//! | `GET /healthz` | database reachable |
//!
//! The server uses the public API of the `tamperlog` crate only. It has no
//! TLS: run it behind a reverse proxy that terminates TLS.

#![forbid(unsafe_code)]

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tamperlog::{
    Action, Actor, Anchor, ChainId, ErrorKind, Event, EventTime, EventType, FileSink, KeyRing,
    PgStore, Record, SinkOutcome, VerifyReport,
};
use tower_http::timeout::TimeoutLayer;
use zeroize::Zeroizing;

/// The schema of the server's own table, applied by [`migrate`].
pub const MIGRATION_SQL: &str = include_str!("../migrations/0001_idempotency.sql");

/// Largest `limit` accepted by `GET .../records`.
pub const MAX_PAGE: u32 = 1000;

/// Server settings. `Config::default()` gives the defaults listed on each field.
pub struct Config {
    /// Address to listen on (default `127.0.0.1:8080`).
    pub bind: SocketAddr,
    /// Bearer token clients must send. `None` only with `insecure_no_auth`.
    pub token: Option<Zeroizing<String>>,
    /// Serve without authentication. Only allowed on a loopback address.
    pub insecure_no_auth: bool,
    /// Largest request body, in bytes (default 8 MiB).
    pub max_body_bytes: usize,
    /// Largest number of events in one POST (default 1000).
    pub max_batch: usize,
    /// Time budget for one request (default 10 s).
    pub request_timeout: Duration,
    /// Anchors file: `POST .../anchor` writes to it, `GET .../verify` reads it.
    pub anchor_file: Option<std::path::PathBuf>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("bind", &self.bind)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("insecure_no_auth", &self.insecure_no_auth)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_batch", &self.max_batch)
            .field("request_timeout", &self.request_timeout)
            .field("anchor_file", &self.anchor_file)
            .finish()
    }
}

/// Shortest bearer token accepted, in characters.
pub const MIN_TOKEN_CHARS: usize = 32;

impl Default for Config {
    fn default() -> Self {
        Config {
            bind: SocketAddr::from(([127, 0, 0, 1], 8080)),
            token: None,
            insecure_no_auth: false,
            max_body_bytes: 8 << 20,
            max_batch: 1000,
            request_timeout: Duration::from_secs(10),
            anchor_file: None,
        }
    }
}

impl Config {
    /// Refuse settings that would expose the server: no token unless
    /// `insecure_no_auth` on a loopback address, a short token, or limits of
    /// zero.
    pub fn check(&self) -> Result<(), String> {
        match &self.token {
            Some(t) if t.chars().count() < MIN_TOKEN_CHARS => {
                return Err(format!(
                    "TAMPERLOG_TOKEN must be at least {MIN_TOKEN_CHARS} characters (try: openssl rand -hex 32)"
                ));
            }
            Some(_) => {}
            None if self.insecure_no_auth && self.bind.ip().is_loopback() => {}
            None if self.insecure_no_auth => {
                return Err(format!(
                    "--insecure-no-auth is only allowed on a loopback address, not {}",
                    self.bind.ip()
                ));
            }
            None => {
                return Err(
                    "TAMPERLOG_TOKEN is not set; set it, or pass --insecure-no-auth on a loopback address"
                        .into(),
                );
            }
        }
        if self.max_body_bytes == 0 || self.max_batch == 0 || self.request_timeout.is_zero() {
            return Err("limits must be above zero".into());
        }
        if self.max_batch > PgStore::MAX_BATCH {
            return Err(format!("--max-batch is at most {}", PgStore::MAX_BATCH));
        }
        Ok(())
    }
}

struct AppState {
    store: PgStore,
    pool: PgPool,
    token_digest: Option<[u8; 32]>,
    max_batch: usize,
    anchor_file: Option<std::path::PathBuf>,
}

/// Create the server's table if missing (the `tamperlog` schema is applied
/// by `PgStore::migrate`). Concurrent calls are serialized.
pub async fn migrate(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('tamperlog_server_migrate'))")
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(MIGRATION_SQL).execute(&mut *tx).await?;
    tx.commit().await
}

/// Build the router. `keys` must hold at least one key: the server never
/// writes unkeyed rows.
pub fn app(config: &Config, pool: PgPool, keys: KeyRing) -> Result<Router, String> {
    config.check()?;
    if keys.current_epoch() == 0 {
        return Err("TAMPERLOG_KEYS must hold at least one key, such as 1:<64 hex chars>".into());
    }
    let mut builder = PgStore::builder(String::new()).keys(keys);
    if let Some(path) = &config.anchor_file {
        builder = builder.sink(FileSink::new(path));
    }
    let store = builder
        .build_with_pool(pool.clone())
        .map_err(|e| e.to_string())?;
    let state = Arc::new(AppState {
        store,
        pool,
        token_digest: config.token.as_ref().map(|t| digest(t.as_bytes())),
        max_batch: config.max_batch,
        anchor_file: config.anchor_file.clone(),
    });
    let v1 = Router::new()
        .route("/v1/chains/{chain}/events", post(post_events))
        .route("/v1/chains/{chain}/records", get(get_records))
        .route("/v1/chains/{chain}/tip", get(get_tip))
        .route("/v1/chains/{chain}/anchor", post(post_anchor))
        .route("/v1/chains/{chain}/verify", get(get_verify))
        .route("/v1/chains/{chain}/export", get(get_export))
        .route_layer(middleware::from_fn_with_state(state.clone(), auth));
    Ok(Router::new()
        .route("/healthz", get(healthz))
        .merge(v1)
        .fallback(|| async { ApiError::new(StatusCode::NOT_FOUND, "not_found", "no such route") })
        .layer(DefaultBodyLimit::max(config.max_body_bytes))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            config.request_timeout,
        ))
        .with_state(state))
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Bearer token check. Both sides are hashed first, so the comparison takes
/// the same time whatever the length or content of the presented token.
async fn auth(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let Some(expected) = &state.token_digest else {
        return next.run(req).await;
    };
    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|t| digest(t.as_bytes()));
    let ok =
        presented.is_some_and(|p| bool::from(subtle::ConstantTimeEq::ct_eq(&p[..], &expected[..])));
    if !ok {
        let mut r = ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "missing or wrong bearer token",
        )
        .into_response();
        r.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return r;
    }
    next.run(req).await
}

/// An error response: `{"error":{"code":"...","message":"..."}}`.
#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        ApiError {
            status,
            code,
            message: message.into(),
        }
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_request", message)
    }

    fn internal(e: impl std::fmt::Display) -> Self {
        // Database errors carry no key material; keys never reach this path.
        eprintln!("request failed: {e}");
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "storage is unavailable",
        )
    }
}

impl From<tamperlog::Error> for ApiError {
    fn from(e: tamperlog::Error) -> Self {
        match e.kind() {
            ErrorKind::Invalid | ErrorKind::Encoding | ErrorKind::Format => {
                Self::new(StatusCode::BAD_REQUEST, "invalid_event", e.to_string())
            }
            _ => Self::internal(e),
        }
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        Self::internal(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = json!({ "error": { "code": self.code, "message": self.message } });
        (self.status, Json(body)).into_response()
    }
}

fn chain(raw: &str) -> Result<ChainId, ApiError> {
    ChainId::new(raw).map_err(|e| ApiError::bad_request(e.to_string()))
}

fn record_value(r: &Record) -> Value {
    serde_json::from_str(&r.to_json()).expect("a record line is JSON")
}

async fn healthz(State(state): State<Arc<AppState>>) -> Response {
    match sqlx::query("SELECT 1").execute(&state.pool).await {
        Ok(_) => Json(json!({ "status": "ok" })).into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "unavailable" })),
        )
            .into_response(),
    }
}

/// One event in a POST body.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EventIn {
    event_type: String,
    actor: String,
    action: String,
    #[serde(default)]
    payload: Option<Value>,
    #[serde(default)]
    time: Option<String>,
}

fn to_event(chain: &ChainId, e: EventIn) -> Result<Event, ApiError> {
    let bad = |e: tamperlog::Error| {
        ApiError::new(StatusCode::BAD_REQUEST, "invalid_event", e.to_string())
    };
    let mut b = Event::builder(chain.clone(), EventType::new(e.event_type).map_err(bad)?)
        .actor(Actor::new(e.actor).map_err(bad)?)
        .action(Action::new(e.action).map_err(bad)?)
        .payload(e.payload.unwrap_or_else(|| json!({})));
    if let Some(t) = e.time {
        b = b.time(EventTime::new(t).map_err(bad)?);
    }
    b.build().map_err(bad)
}

/// Parse the body: one event object, or `{"events":[...]}`. Also returns
/// the SHA-256 of the body re-encoded with sorted keys and no whitespace, so
/// two clients that send the same JSON differently match on replay.
fn parse_events(
    chain: &ChainId,
    body: &[u8],
    max: usize,
) -> Result<(Vec<Event>, bool, String), ApiError> {
    let value: Value =
        serde_json::from_slice(body).map_err(|e| ApiError::bad_request(format!("body: {e}")))?;
    let request = hex(&digest(value.to_string().as_bytes()));
    let (items, batch) = match value {
        Value::Object(mut o) if o.len() == 1 && o.contains_key("events") => {
            match o.remove("events") {
                Some(Value::Array(a)) => (a, true),
                _ => return Err(ApiError::bad_request("events must be an array")),
            }
        }
        v @ Value::Object(_) => (vec![v], false),
        _ => {
            return Err(ApiError::bad_request(
                "body must be an event object or {\"events\":[...]}",
            ));
        }
    };
    if items.is_empty() {
        return Err(ApiError::bad_request("events is empty"));
    }
    if items.len() > max {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "batch_too_large",
            format!("{} events in one request; the limit is {max}", items.len()),
        ));
    }
    let events = items
        .into_iter()
        .map(|v| {
            serde_json::from_value::<EventIn>(v)
                .map_err(|e| ApiError::bad_request(format!("event: {e}")))
                .and_then(|e| to_event(chain, e))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((events, batch, request))
}

fn events_response(records: &[Record], batch: bool) -> Value {
    if batch {
        json!({ "records": records.iter().map(record_value).collect::<Vec<_>>() })
    } else {
        record_value(&records[0])
    }
}

async fn post_events(
    State(state): State<Arc<AppState>>,
    Path(raw): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    let chain = chain(&raw)?;
    let (events, batch, request) = parse_events(&chain, &body, state.max_batch)?;
    let Some(key) = headers.get("idempotency-key") else {
        let records = state.store.append_batch(&events).await?;
        return Ok((StatusCode::CREATED, Json(events_response(&records, batch))).into_response());
    };
    let key = key
        .to_str()
        .ok()
        .filter(|k| !k.is_empty() && k.len() <= 255)
        .ok_or_else(|| {
            ApiError::bad_request("Idempotency-Key must be 1 to 255 visible ASCII characters")
        })?;
    let mut tx = state.pool.begin().await?;
    let inserted = sqlx::query(
        "INSERT INTO tamperlog_server_idempotency (chain_id, key, request_sha256) \
         VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(chain.as_str())
    .bind(key)
    .bind(&request)
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    if !inserted {
        // Another request with this key committed first (the INSERT waited
        // for it). Replay its response.
        let (stored, response): (String, Option<String>) = sqlx::query_as(
            "SELECT request_sha256, response FROM tamperlog_server_idempotency \
             WHERE chain_id = $1 AND key = $2",
        )
        .bind(chain.as_str())
        .bind(key)
        .fetch_one(&mut *tx)
        .await?;
        tx.rollback().await?;
        if stored != request {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "idempotency_key_reused",
                "this Idempotency-Key was used with a different body",
            ));
        }
        let body = response.unwrap_or_else(|| "null".into());
        let mut r = (
            StatusCode::CREATED,
            [(header::CONTENT_TYPE, "application/json")],
            body,
        )
            .into_response();
        r.headers_mut()
            .insert("idempotent-replayed", HeaderValue::from_static("true"));
        return Ok(r);
    }
    let records = state.store.append_batch_in(&mut tx, &events).await?;
    let response = events_response(&records, batch);
    sqlx::query(
        "UPDATE tamperlog_server_idempotency SET response = $3 WHERE chain_id = $1 AND key = $2",
    )
    .bind(chain.as_str())
    .bind(key)
    .bind(response.to_string())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(response)).into_response())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PageQuery {
    #[serde(default)]
    after: u64,
    #[serde(default = "default_limit")]
    limit: u32,
}

fn default_limit() -> u32 {
    100
}

async fn get_records(
    State(state): State<Arc<AppState>>,
    Path(raw): Path<String>,
    Query(q): Query<PageQuery>,
) -> Result<Json<Value>, ApiError> {
    let chain = chain(&raw)?;
    if q.limit == 0 || q.limit > MAX_PAGE {
        return Err(ApiError::bad_request(format!(
            "limit must be 1 to {MAX_PAGE}"
        )));
    }
    let records = state.store.records(&chain, q.after, q.limit).await?;
    let next = (records.len() == q.limit as usize)
        .then(|| records.last().map(Record::row_id))
        .flatten();
    Ok(Json(json!({
        "records": records.iter().map(record_value).collect::<Vec<_>>(),
        "next_after": next,
    })))
}

async fn get_tip(
    State(state): State<Arc<AppState>>,
    Path(raw): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let chain = chain(&raw)?;
    let tip = state.store.tip(&chain).await?;
    Ok(Json(json!({ "record": tip.as_ref().map(record_value) })))
}

async fn post_anchor(
    State(state): State<Arc<AppState>>,
    Path(raw): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let chain = chain(&raw)?;
    if state.anchor_file.is_none() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "no_anchor_sink",
            "no anchors file is configured (TAMPERLOG_ANCHOR_FILE)",
        ));
    }
    let Some(report) = state.store.anchor(&chain).await? else {
        return Ok(Json(json!({ "anchor": null, "written": 0, "sinks": [] })));
    };
    let sinks = report
        .outcomes()
        .map(|(name, o)| {
            let outcome = match o {
                SinkOutcome::Written => "written".to_string(),
                SinkOutcome::Failed(m) => format!("failed: {m}"),
                SinkOutcome::TimedOut => "timed_out".to_string(),
                SinkOutcome::Skipped => "skipped".to_string(),
                SinkOutcome::Busy => "busy".to_string(),
                _ => "unknown".to_string(),
            };
            json!({ "name": name, "outcome": outcome })
        })
        .collect::<Vec<_>>();
    let anchor: Value =
        serde_json::from_str(&report.anchor().to_json()).expect("an anchor line is JSON");
    Ok(Json(json!({
        "anchor": anchor,
        "written": report.written(),
        "sinks": sinks,
    })))
}

async fn get_verify(
    State(state): State<Arc<AppState>>,
    Path(raw): Path<String>,
) -> Result<Response, ApiError> {
    let chain = chain(&raw)?;
    let anchors = match &state.anchor_file {
        Some(p) if p.exists() => Anchor::read_file(p).map_err(|e| {
            eprintln!("anchors file cannot be read: {e}");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "anchors_unreadable",
                format!("the anchors file cannot be read or parsed: {e}"),
            )
        })?,
        _ => Vec::new(),
    };
    // Anchors for other chains in the file are not used for this chain.
    let used = anchors
        .iter()
        .filter(|a| a.chain_id() == chain.as_str())
        .count();
    let report = match state.store.verify(&chain, anchors).await {
        Ok(v) => VerifyReport::for_verdict(&chain, &v),
        Err(e) if e.kind() == ErrorKind::Invalid => {
            // Conflicting anchors are evidence, as in `tamperlog verify`.
            return Ok((
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                json!({
                    "result": "broken",
                    "exit_code": 1,
                    "chain_id": chain.as_str(),
                    "reason": "conflicting_anchors",
                    "message": format!("anchors file: {e}"),
                    "anchors": used,
                })
                .to_string(),
            )
                .into_response());
        }
        Err(e) => return Err(e.into()),
    };
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        with_anchor_count(report.to_json(), used),
    )
        .into_response())
}

/// Add `"anchors": <count>` as the last member of a `--json` report, keeping
/// the order of the members before it.
fn with_anchor_count(report: String, anchors: usize) -> String {
    let body = report
        .strip_suffix('}')
        .expect("a --json report is one JSON object");
    format!("{body},\"anchors\":{anchors}}}")
}

/// Stream the chain page by page, so memory does not grow with its length.
async fn get_export(
    State(state): State<Arc<AppState>>,
    Path(raw): Path<String>,
) -> Result<Response, ApiError> {
    let chain = chain(&raw)?;
    let header_line = format!(
        "{}\n",
        json!({ "format": "tamperlog.export", "version": 1, "chain_id": chain.as_str() })
    );
    // Read the first page before answering, so a database error becomes a
    // status code instead of a cut-off body.
    let first = state.store.records(&chain, 0, MAX_PAGE).await?;
    let stream = futures_util::stream::unfold(
        (Some(header_line), Some(first), 0_u64, state, chain),
        |(header_line, page, after, state, chain)| async move {
            if let Some(h) = header_line {
                return Some((
                    Ok::<_, std::io::Error>(h),
                    (None, page, after, state, chain),
                ));
            }
            let page = match page {
                Some(p) => p,
                None => match state.store.records(&chain, after, MAX_PAGE).await {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("export of {} failed: {e}", chain.as_str());
                        return Some((
                            Err(std::io::Error::other("export failed")),
                            (None, Some(Vec::new()), u64::MAX, state, chain),
                        ));
                    }
                },
            };
            let last = page.last()?.row_id();
            let full = page.len() == MAX_PAGE as usize;
            let mut text = String::new();
            for r in &page {
                text.push_str(&r.to_json());
                text.push('\n');
            }
            let next = if full { None } else { Some(Vec::new()) };
            Some((Ok(text), (None, next, last, state, chain)))
        },
    );
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/x-ndjson")],
        Body::from_stream(stream),
    )
        .into_response())
}
