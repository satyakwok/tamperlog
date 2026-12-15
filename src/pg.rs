//! Postgres storage (feature `postgres`).
//!
//! - [`PgStore::migrate`] creates the table (see `migrations/0001_tamperlog.sql`).
//! - [`PgStore::append`] takes a per-chain transaction-scoped advisory lock,
//!   reads the tip, and inserts the next row in one transaction. Two writers
//!   on the same chain are serialized, so the chain cannot fork; the
//!   `(chain_id, row_id)` primary key is a second line of defence. Transient
//!   failures (serialization failure, deadlock, lock timeout, connection
//!   loss) are retried with exponential backoff and jitter.
//! - `PgStore::append_in` (feature `sqlx-08`) does the same inside the
//!   caller's transaction, without retry.
//! - [`PgStore::verify`] streams the chain in pages of `row_id`, so memory
//!   does not grow with the chain.
//! - [`PgStore::anchor`] writes the current tip to the configured sinks.

use crate::anchor::{Anchor, AnchorSink};
use crate::anchorer::{AnchorReport, Anchorer, AnchorerConfig, verdict_health};
use crate::error::{DbResultExt, Error, ErrorKind};
use crate::health::{HealthReport, HealthStatus};
use crate::ids::ChainId;
use crate::jsonl;
use crate::keys::KeyRing;
use crate::record::{Event, Record, seal_at};
use crate::verify::{Verdict, Verifier};
use reliakit_backoff::{Backoff, equal_jitter};
use reliakit_retry::{RetryError, RetryPolicy, retry_async};
use sqlx::postgres::{PgPool, PgPoolOptions, PgRow};
use sqlx::{PgConnection, Row};
use std::hash::BuildHasher;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

const MIGRATION: &str = include_str!("../migrations/0001_tamperlog.sql");

/// Lock wait limit inside an append transaction. A stuck holder makes the
/// append fail with a lock timeout (retried) instead of waiting forever.
const APPEND_LOCK_TIMEOUT: &str = "5s";

const COLUMNS: &str = "chain_id, row_id, event_time, event_type, actor_type, action, \
    payload_canonical, payload_hash, prev_hash, event_hash, key_epoch";

/// A Postgres-backed tamper-evident log.
///
/// ```no_run
/// # async fn demo() -> Result<(), tamperlog::Error> {
/// use tamperlog::{FileSink, KeyRing, PgStore};
///
/// let store = PgStore::builder("postgres://localhost/app")
///     .keys(KeyRing::parse("1:<64 hex chars>")?)
///     .sink(FileSink::new("/mnt/offsite/anchors.jsonl"))
///     .connect()
///     .await?;
/// store.migrate().await?;
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct PgStore {
    pool: PgPool,
    keys: KeyRing,
    retry: RetryPolicy,
    anchorer: Option<Anchorer>,
    min_epoch: Option<u32>,
    page_size: i64,
}

impl PgStore {
    /// Largest number of events accepted by [`append_batch`](Self::append_batch).
    pub const MAX_BATCH: usize = 10_000;

    /// Largest number of rows returned by one [`records`](Self::records) call.
    pub const MAX_PAGE: u32 = 10_000;

    /// The schema [`migrate`](Self::migrate) applies, for use with your own
    /// migration tool. Migrations are append-only: released files never change.
    pub const MIGRATION_SQL: &str = MIGRATION;

    /// Connect with defaults and no anchor sinks. Rows are written with the
    /// ring's current key epoch.
    pub async fn connect(url: &str, keys: KeyRing) -> Result<Self, Error> {
        Self::builder(url).keys(keys).connect().await
    }

    /// Configure a store before connecting.
    pub fn builder(url: impl Into<String>) -> PgStoreBuilder {
        PgStoreBuilder {
            url: url.into(),
            keys: KeyRing::new(),
            sinks: Vec::new(),
            anchors: AnchorerConfig::default(),
            min_epoch: None,
            max_connections: 10,
            append_attempts: 6,
            page_size: 1_000,
        }
    }

    /// Create the schema if missing. Concurrent calls are serialized.
    pub async fn migrate(&self) -> Result<(), Error> {
        let mut tx = self.pool.begin().await.db()?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('tamperlog_migrate'))")
            .execute(&mut *tx)
            .await
            .db()?;
        sqlx::raw_sql(MIGRATION).execute(&mut *tx).await.db()?;
        tx.commit().await.db()?;
        Ok(())
    }

    /// Append `event` to its chain and return the stored record.
    ///
    /// Each call is one committed transaction, so throughput is bound by
    /// commit latency. Use [`append_batch`](Self::append_batch) for bulk writes.
    pub async fn append(&self, event: &Event) -> Result<Record, Error> {
        let mut rows = self.append_batch(std::slice::from_ref(event)).await?;
        Ok(rows.pop().expect("one event in, one record out"))
    }

    /// Append several events of one chain, in order, in a single transaction
    /// (one lock, one INSERT, one commit). All or none are stored. At most
    /// [`MAX_BATCH`](Self::MAX_BATCH) events per call; an empty slice returns
    /// an empty vector.
    pub async fn append_batch(&self, events: &[Event]) -> Result<Vec<Record>, Error> {
        if events.is_empty() {
            return Ok(Vec::new());
        }
        check_batch(events)?;
        // Remembers what the last attempt tried to insert. If its COMMIT
        // reached the server but the reply was lost, the next attempt finds
        // that batch at the tip and returns it instead of appending it twice.
        let attempted = std::sync::Mutex::new(None);
        let result = retry_async(
            &self.retry,
            || self.append_once(events, &attempted),
            is_transient,
            |d| tokio::time::sleep(equal_jitter(d, random_u32())),
        )
        .await;
        match result {
            Ok(r) => Ok(r),
            Err(RetryError::Exhausted {
                attempts,
                last_error: AppendError::Db(last),
            }) if attempts > 1 => Err(Error::with_source(
                ErrorKind::Database,
                format!("append gave up after {attempts} attempts: {last}"),
                last,
            )),
            Err(e) => Err(e.into_last_error().into()),
        }
    }

    async fn append_once(
        &self,
        events: &[Event],
        attempted: &std::sync::Mutex<Option<Vec<Record>>>,
    ) -> Result<Vec<Record>, AppendError> {
        let chain_id = events[0].chain_id.as_str();
        let mut tx = self.pool.begin().await?;
        sqlx::query(&format!("SET LOCAL lock_timeout = '{APPEND_LOCK_TIMEOUT}'"))
            .execute(&mut *tx)
            .await?;
        lock_chain(&mut tx, chain_id).await?;
        // If an earlier attempt's COMMIT reached the server but its reply was
        // lost, its last row is stored under the row id it was given, even if
        // other writers have appended since. A batch commits atomically, so
        // finding that row with the same hash means the whole batch is in.
        let earlier = attempted.lock().unwrap_or_else(|p| p.into_inner()).clone();
        if let Some(done) = earlier {
            if let Some(last) = done.last() {
                let stored: Option<String> = sqlx::query_scalar(
                    "SELECT event_hash FROM tamperlog_events WHERE chain_id = $1 AND row_id = $2",
                )
                .bind(chain_id)
                .bind(to_i64(last.row_id))
                .fetch_optional(&mut *tx)
                .await?;
                if stored.as_deref() == Some(last.event_hash.as_str()) {
                    return Ok(done);
                }
            }
        }
        let recs = seal_insert(&mut tx, events, &self.keys, |recs| {
            *attempted.lock().unwrap_or_else(|p| p.into_inner()) = Some(recs.to_vec());
        })
        .await?;
        tx.commit().await?;
        Ok(recs)
    }

    /// Append `event` inside the caller's transaction, so the audit row
    /// commits or rolls back together with the business change (feature
    /// `sqlx-08`, tied to sqlx 0.8).
    ///
    /// Takes the same per-chain advisory lock as [`append`](Self::append).
    /// The lock is held until the caller commits or rolls back, so keep the
    /// transaction short: other writers to this chain wait for it. There is
    /// no internal retry; on an error, roll back and retry the whole
    /// transaction. The caller's `lock_timeout` applies. Under `REPEATABLE
    /// READ` or `SERIALIZABLE`, a transaction whose snapshot predates another
    /// writer's commit fails with a unique violation instead of forking the
    /// chain.
    ///
    /// ```no_run
    /// # async fn demo(store: &tamperlog::PgStore, event: &tamperlog::Event,
    /// #     pool: &sqlx::PgPool) -> Result<(), Box<dyn std::error::Error>> {
    /// let mut tx = pool.begin().await?;
    /// sqlx::query("UPDATE invoices SET paid = true WHERE id = 42")
    ///     .execute(&mut *tx)
    ///     .await?;
    /// store.append_in(&mut tx, event).await?;
    /// tx.commit().await?; // the chain lock is released here
    /// # Ok(()) }
    /// ```
    #[cfg(feature = "sqlx-08")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sqlx-08")))]
    pub async fn append_in(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        event: &Event,
    ) -> Result<Record, Error> {
        let mut rows = self
            .append_batch_in(tx, std::slice::from_ref(event))
            .await?;
        Ok(rows.pop().expect("one event in, one record out"))
    }

    /// [`append_batch`](Self::append_batch) inside the caller's transaction
    /// (feature `sqlx-08`). The rules of [`append_in`](Self::append_in)
    /// apply.
    #[cfg(feature = "sqlx-08")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sqlx-08")))]
    pub async fn append_batch_in(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        events: &[Event],
    ) -> Result<Vec<Record>, Error> {
        if events.is_empty() {
            return Ok(Vec::new());
        }
        check_batch(events)?;
        let conn: &mut PgConnection = tx;
        lock_chain(&mut *conn, events[0].chain_id.as_str())
            .await
            .map_err(Error::database)?;
        Ok(seal_insert(conn, events, &self.keys, |_| {}).await?)
    }

    /// Use an existing sqlx 0.8 pool (feature `sqlx-08`), with defaults and
    /// no anchor sinks. [`PgStoreBuilder::build_with_pool`] takes the other
    /// settings.
    #[cfg(feature = "sqlx-08")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sqlx-08")))]
    pub fn from_pool(pool: sqlx::PgPool, keys: KeyRing) -> Result<Self, Error> {
        Self::builder(String::new())
            .keys(keys)
            .build_with_pool(pool)
    }

    /// The last committed row of `chain`.
    pub async fn tip(&self, chain: &ChainId) -> Result<Option<Record>, Error> {
        let row = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM tamperlog_events WHERE chain_id = $1 \
             ORDER BY row_id DESC LIMIT 1"
        ))
        .bind(chain.as_str())
        .fetch_optional(&self.pool)
        .await
        .db()?;
        row.as_ref().map(decode).transpose().db()
    }

    /// Verify `chain` against `anchors` with this store's keys and minimum
    /// epoch. Anchors for other chains are ignored; conflicting anchors are
    /// an error.
    pub async fn verify(
        &self,
        chain: &ChainId,
        anchors: impl IntoIterator<Item = Anchor>,
    ) -> Result<Verdict, Error> {
        let mut verifier = Verifier::new(chain.clone(), self.keys.clone()).with_anchors(anchors)?;
        if let Some(m) = self.min_epoch {
            verifier = verifier.min_epoch(m);
        }
        self.verify_with(&verifier).await
    }

    /// Verify with a custom [`Verifier`] (its chain, keys, anchors, minimum
    /// epoch and checkpoint).
    pub async fn verify_with(&self, verifier: &Verifier) -> Result<Verdict, Error> {
        let chain_id = verifier.chain_id().as_str();
        let mut st = verifier.start();
        let mut after = to_i64(verifier.starts_after());
        loop {
            let page = self.page(chain_id, after).await?;
            let Some(last) = page.last() else { break };
            after = to_i64(last.row_id);
            let full = page.len() as i64 == self.page_size;
            for r in &page {
                if !st.push(r) {
                    return Ok(st.finish());
                }
            }
            if !full {
                break;
            }
        }
        Ok(st.finish())
    }

    async fn page(&self, chain_id: &str, after: i64) -> Result<Vec<Record>, Error> {
        self.page_of(chain_id, after, self.page_size).await
    }

    async fn page_of(&self, chain_id: &str, after: i64, limit: i64) -> Result<Vec<Record>, Error> {
        if limit <= 0 {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM tamperlog_events WHERE chain_id = $1 AND row_id > $2 \
             ORDER BY row_id ASC LIMIT $3"
        ))
        .bind(chain_id)
        .bind(after)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .db()?;
        rows.iter().map(decode).collect::<Result<_, _>>().db()
    }

    /// Up to `limit` rows of `chain` with a row id above `after_row_id`, in
    /// row id order. `limit` is capped at [`MAX_PAGE`](Self::MAX_PAGE); an
    /// empty vector means there are no more rows.
    ///
    /// The rows are untrusted until verified: they are what the database
    /// holds now, and anyone with write access to it may have changed them.
    /// Use [`verify`](Self::verify) before relying on them.
    pub async fn records(
        &self,
        chain: &ChainId,
        after_row_id: u64,
        limit: u32,
    ) -> Result<Vec<Record>, Error> {
        let limit = i64::from(limit.min(Self::MAX_PAGE));
        self.page_of(chain.as_str(), to_i64(after_row_id), limit)
            .await
    }

    /// Write `chain` to `out` as an export (format `tamperlog.export`
    /// version 1), page by page. Returns the number of rows written.
    pub async fn export_jsonl(&self, chain: &ChainId, out: &mut impl Write) -> Result<u64, Error> {
        jsonl::write_export_header(out, chain.as_str())?;
        let mut after = 0_i64;
        let mut n = 0_u64;
        loop {
            let page = self.page(chain.as_str(), after).await?;
            let Some(last) = page.last() else { break };
            after = to_i64(last.row_id);
            for r in &page {
                jsonl::write_record(out, r)?;
                n += 1;
            }
        }
        out.flush()?;
        Ok(n)
    }

    /// Anchor the current tip of `chain` to every sink. Returns `None` for an
    /// empty chain. Errors only if no sink is configured or the tip cannot be
    /// read; sink failures are in the report.
    pub async fn anchor(&self, chain: &ChainId) -> Result<Option<AnchorReport>, Error> {
        let anchorer = self
            .anchorer
            .as_ref()
            .ok_or_else(|| Error::invalid("no anchor sinks configured"))?;
        let Some(tip) = self.tip(chain).await? else {
            return Ok(None);
        };
        Ok(Some(anchorer.anchor(Anchor::for_record(&tip)).await))
    }

    /// Verify `chain` against `anchors` and report chain plus anchor-sink
    /// health.
    pub async fn health(
        &self,
        chain: &ChainId,
        anchors: impl IntoIterator<Item = Anchor>,
    ) -> HealthReport {
        let (status, detail) = match self.verify(chain, anchors).await {
            Ok(v) => (verdict_health(&v), v.to_string()),
            Err(e) => (HealthStatus::Unhealthy, e.to_string()),
        };
        let mut report = reliakit_health::HealthReport::new()
            .critical("chain", status.to_inner())
            .detail(detail);
        if let Some(a) = &self.anchorer {
            report = a.add_health(report);
        }
        HealthReport::new(report)
    }
}

/// Builder for [`PgStore`], from [`PgStore::builder`].
#[must_use]
pub struct PgStoreBuilder {
    url: String,
    keys: KeyRing,
    sinks: Vec<Arc<dyn AnchorSink>>,
    anchors: AnchorerConfig,
    min_epoch: Option<u32>,
    max_connections: u32,
    append_attempts: u32,
    page_size: i64,
}

impl std::fmt::Debug for PgStoreBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgStoreBuilder")
            .field(
                "sinks",
                &self.sinks.iter().map(|s| s.name()).collect::<Vec<_>>(),
            )
            .field("min_epoch", &self.min_epoch)
            .field("max_connections", &self.max_connections)
            .finish_non_exhaustive()
    }
}

impl PgStoreBuilder {
    /// Key ring for new rows and verification (default: empty, legacy
    /// unkeyed rows).
    pub fn keys(mut self, keys: KeyRing) -> Self {
        self.keys = keys;
        self
    }

    /// Add an anchor sink. May be called several times.
    pub fn sink(mut self, sink: impl AnchorSink + 'static) -> Self {
        self.sinks.push(Arc::new(sink));
        self
    }

    /// Minimum key epoch accepted by [`PgStore::verify`]. The default (see
    /// [`Verifier::new`]) rejects unkeyed rows when the ring has keys; pass 0
    /// for chains that start with legacy epoch-0 rows.
    pub fn min_epoch(mut self, epoch: u32) -> Self {
        self.min_epoch = Some(epoch);
        self
    }

    /// Connection pool size (default 10).
    pub fn max_connections(mut self, n: u32) -> Self {
        self.max_connections = n.max(1);
        self
    }

    /// Attempts per append, including the first (default 6, at least 1).
    /// Backoff is exponential from 20 ms to at most 1 s, with jitter, within
    /// a 10 s budget.
    pub fn append_attempts(mut self, n: u32) -> Self {
        self.append_attempts = n.max(1);
        self
    }

    /// Rows fetched per query when verifying or exporting (default 1000, at
    /// least 1).
    pub fn page_size(mut self, rows: u32) -> Self {
        self.page_size = i64::from(rows.max(1));
        self
    }

    /// Time budget for one anchor sink write (default 2 s).
    pub fn anchor_write_timeout(mut self, timeout: Duration) -> Self {
        self.anchors.write_timeout = timeout;
        self
    }

    /// Consecutive failures that open a sink's circuit (default 3).
    pub fn anchor_failure_threshold(mut self, n: u32) -> Self {
        self.anchors.failure_threshold = n.max(1);
        self
    }

    /// How long an open circuit waits before a trial write (default 30 s).
    pub fn anchor_cooldown(mut self, cooldown: Duration) -> Self {
        self.anchors.cooldown = cooldown;
        self
    }

    /// Connect.
    pub async fn connect(self) -> Result<PgStore, Error> {
        let pool = PgPoolOptions::new()
            .max_connections(self.max_connections)
            .connect(&self.url)
            .await
            .db()?;
        self.finish(pool)
    }

    /// Build the store on an existing sqlx 0.8 pool (feature `sqlx-08`).
    /// The URL and `max_connections` are ignored; the pool's own settings
    /// apply.
    #[cfg(feature = "sqlx-08")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sqlx-08")))]
    pub fn build_with_pool(self, pool: sqlx::PgPool) -> Result<PgStore, Error> {
        self.finish(pool)
    }

    fn finish(self, pool: PgPool) -> Result<PgStore, Error> {
        let backoff = Backoff::exponential(Duration::from_millis(20), 2)
            .with_max_delay(Duration::from_secs(1));
        let retry = RetryPolicy::new(self.append_attempts, backoff)
            .ok_or_else(|| Error::invalid("invalid retry policy"))?
            .with_budget(Duration::from_secs(10));
        let anchorer = (!self.sinks.is_empty()).then(|| Anchorer::new(self.sinks, self.anchors));
        Ok(PgStore {
            pool,
            keys: self.keys,
            retry,
            anchorer,
            min_epoch: self.min_epoch,
            page_size: self.page_size,
        })
    }
}

/// Errors inside one append attempt.
#[derive(Debug)]
enum AppendError {
    Db(sqlx::Error),
    Core(Error),
}

impl From<sqlx::Error> for AppendError {
    fn from(e: sqlx::Error) -> Self {
        AppendError::Db(e)
    }
}

impl From<AppendError> for Error {
    fn from(e: AppendError) -> Self {
        match e {
            AppendError::Db(e) => Error::database(e),
            AppendError::Core(e) => e,
        }
    }
}

/// Serialization failure, deadlock, lock timeout, unique violation (a racing
/// writer without the lock), connection problems.
fn is_transient(e: &AppendError) -> bool {
    let AppendError::Db(e) = e else { return false };
    match e {
        sqlx::Error::Database(db) => {
            matches!(
                db.code().as_deref(),
                Some("40001" | "40P01" | "55P03" | "23505" | "57P01" | "57P03")
            ) || db.code().is_some_and(|c| c.starts_with("08"))
        }
        sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut | sqlx::Error::WorkerCrashed => true,
        _ => false,
    }
}

fn check_batch(events: &[Event]) -> Result<(), Error> {
    if events.len() > PgStore::MAX_BATCH {
        return Err(Error::invalid(format!(
            "batch of {} events exceeds {}",
            events.len(),
            PgStore::MAX_BATCH
        )));
    }
    if events.windows(2).any(|w| w[0].chain_id != w[1].chain_id) {
        return Err(Error::invalid("a batch must belong to one chain"));
    }
    Ok(())
}

/// Take the per-chain advisory lock, held until the transaction ends.
async fn lock_chain(conn: &mut PgConnection, chain_id: &str) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('tamperlog'), hashtext($1))")
        .bind(chain_id)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Read the tip, seal `events` after it and insert them with one statement.
/// The caller holds the chain lock. `on_sealed` sees the records before the
/// INSERT runs.
async fn seal_insert(
    conn: &mut PgConnection,
    events: &[Event],
    keys: &KeyRing,
    on_sealed: impl FnOnce(&[Record]),
) -> Result<Vec<Record>, AppendError> {
    let chain_id = events[0].chain_id.as_str();
    let tip = tip_in(&mut *conn, chain_id).await?;
    let (mut row_id, mut prev) = match tip {
        Some(t) => (t.row_id + 1, Some(t.event_hash)),
        None => (1, None),
    };
    let mut recs = Vec::with_capacity(events.len());
    for e in events {
        let rec = seal_at(e, row_id, prev.as_deref(), keys).map_err(AppendError::Core)?;
        row_id += 1;
        prev = Some(rec.event_hash.clone());
        recs.push(rec);
    }
    on_sealed(&recs);
    let col = |f: fn(&Record) -> String| recs.iter().map(f).collect::<Vec<_>>();
    sqlx::query(&format!(
        "INSERT INTO tamperlog_events ({COLUMNS}) \
         SELECT * FROM UNNEST($1::text[], $2::bigint[], $3::text[], $4::text[], $5::text[], \
         $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::int[])"
    ))
    .bind(col(|r| r.chain_id.clone()))
    .bind(recs.iter().map(|r| to_i64(r.row_id)).collect::<Vec<_>>())
    .bind(col(|r| r.event_time.clone()))
    .bind(col(|r| r.event_type.clone()))
    .bind(col(|r| r.actor_type.clone()))
    .bind(col(|r| r.action.clone()))
    .bind(col(|r| r.payload_canonical.clone()))
    .bind(col(|r| r.payload_hash.clone()))
    .bind(recs.iter().map(|r| r.prev_hash.clone()).collect::<Vec<_>>())
    .bind(col(|r| r.event_hash.clone()))
    .bind(
        recs.iter()
            .map(|r| i32::try_from(r.key_epoch).unwrap_or(i32::MAX))
            .collect::<Vec<_>>(),
    )
    .execute(&mut *conn)
    .await?;
    Ok(recs)
}

async fn tip_in(conn: &mut PgConnection, chain_id: &str) -> Result<Option<Record>, sqlx::Error> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM tamperlog_events WHERE chain_id = $1 ORDER BY row_id DESC LIMIT 1"
    ))
    .bind(chain_id)
    .fetch_optional(&mut *conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

fn decode(row: &PgRow) -> Result<Record, sqlx::Error> {
    let row_id: i64 = row.try_get("row_id")?;
    let key_epoch: i32 = row.try_get("key_epoch")?;
    Ok(Record {
        chain_id: row.try_get("chain_id")?,
        row_id: u64::try_from(row_id).unwrap_or(0),
        event_time: row.try_get("event_time")?,
        event_type: row.try_get("event_type")?,
        actor_type: row.try_get("actor_type")?,
        action: row.try_get("action")?,
        payload_canonical: row.try_get("payload_canonical")?,
        payload_hash: row.try_get("payload_hash")?,
        prev_hash: row.try_get("prev_hash")?,
        event_hash: row.try_get("event_hash")?,
        key_epoch: u32::try_from(key_epoch).unwrap_or(u32::MAX),
    })
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// Jitter randomness. Not cryptographic and does not need to be: it only
/// spreads retries apart. `RandomState` is seeded randomly per instance.
fn random_u32() -> u32 {
    let h = std::collections::hash_map::RandomState::new().hash_one(std::time::Instant::now());
    (h >> 32) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn retry_after_lost_commit_does_not_append_twice() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            println!(
                "SKIPPED retry_after_lost_commit_does_not_append_twice: DATABASE_URL is not set"
            );
            return;
        };
        let store = PgStore::connect(&url, KeyRing::new()).await.unwrap();
        store.migrate().await.unwrap();
        let chain = format!("lost-commit-{}", std::process::id());
        let e = crate::record::tests::event(&chain, 1);
        let attempted = std::sync::Mutex::new(None);
        // First attempt commits; pretend its reply was lost and run it again.
        let first = store
            .append_once(std::slice::from_ref(&e), &attempted)
            .await
            .unwrap();
        let second = store
            .append_once(std::slice::from_ref(&e), &attempted)
            .await
            .unwrap();
        assert_eq!(first, second);
        let id = ChainId::new(chain).unwrap();
        assert_eq!(store.tip(&id).await.unwrap().unwrap().row_id, 1);
        // A fresh append of the same event is a new row, as intended.
        assert_eq!(store.append(&e).await.unwrap().row_id, 2);
    }

    #[tokio::test]
    async fn retry_after_lost_commit_with_a_writer_in_between() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            println!(
                "SKIPPED retry_after_lost_commit_with_a_writer_in_between: DATABASE_URL is not set"
            );
            return;
        };
        let store = PgStore::connect(&url, KeyRing::new()).await.unwrap();
        store.migrate().await.unwrap();
        let chain = format!("lost-commit-race-{}", std::process::id());
        let ours = [
            crate::record::tests::event(&chain, 1),
            crate::record::tests::event(&chain, 2),
        ];
        let attempted = std::sync::Mutex::new(None);
        // Our attempt commits rows 1-2, but the reply is lost.
        let first = store.append_once(&ours, &attempted).await.unwrap();
        // Another writer appends row 3 before our retry runs.
        let other = crate::record::tests::event(&chain, 3);
        assert_eq!(store.append(&other).await.unwrap().row_id, 3);
        // The retry must find rows 1-2 and not append them again as 4-5.
        let retried = store.append_once(&ours, &attempted).await.unwrap();
        assert_eq!(first, retried);
        let id = ChainId::new(chain).unwrap();
        assert_eq!(store.tip(&id).await.unwrap().unwrap().row_id, 3);
        assert!(store.verify(&id, []).await.unwrap().is_ok());
    }
}
