//! Postgres storage (feature `postgres`).
//!
//! - [`PgStore::migrate`] creates the table (see `migrations/0001_tamperlog.sql`).
//! - [`PgStore::append`] takes a per-chain transaction-scoped advisory lock,
//!   reads the tip, and inserts the next row in one transaction. Two writers
//!   on the same chain are serialized, so the chain cannot fork; the
//!   `(chain_id, row_id)` primary key is a second line of defence. Transient
//!   failures (serialization failure, deadlock, lock timeout, connection
//!   loss) are retried with exponential backoff and jitter.
//! - [`PgStore::verify`] streams the chain in pages of `row_id`, so memory
//!   does not grow with the chain.
//! - [`PgStore::anchor`] writes the current tip to the configured sinks.

use crate::anchor::Anchor;
use crate::anchorer::{AnchorReport, Anchorer};
use crate::error::Error;
use crate::jsonl;
use crate::keys::KeyRing;
use crate::record::{Event, Record, seal};
use crate::verify::{Verdict, Verifier};
use reliakit_backoff::{Backoff, equal_jitter};
use reliakit_health::HealthReport;
use reliakit_retry::{RetryError, RetryPolicy, retry_async};
pub use sqlx::postgres::PgPool;
use sqlx::postgres::PgRow;
use sqlx::{Postgres, Row, Transaction};
use std::hash::BuildHasher;
use std::io::Write;
use std::time::Duration;

/// The schema, applied by [`PgStore::migrate`].
pub const MIGRATION: &str = include_str!("../migrations/0001_tamperlog.sql");

/// Default number of rows fetched per page when verifying or exporting.
pub const DEFAULT_PAGE_SIZE: i64 = 1_000;

const COLUMNS: &str = "chain_id, row_id, event_time, event_type, actor_type, action, \
    payload_canonical, payload_hash, prev_hash, event_hash, key_epoch";

/// A Postgres-backed tamper-evident log.
#[derive(Debug)]
pub struct PgStore {
    pool: PgPool,
    keys: KeyRing,
    retry: RetryPolicy,
    anchorer: Option<Anchorer>,
    min_epoch: Option<u32>,
}

/// Lock wait limit inside an append transaction. A stuck holder makes the
/// append fail with a lock timeout (retried) instead of waiting forever.
pub const APPEND_LOCK_TIMEOUT: &str = "5s";

impl PgStore {
    /// A store writing with the ring's current epoch. Appends are retried up
    /// to 6 attempts, 20 ms base backoff doubling to at most 1 s, with jitter.
    pub fn new(pool: PgPool, keys: KeyRing) -> Self {
        let backoff = Backoff::exponential(Duration::from_millis(20), 2)
            .with_max_delay(Duration::from_secs(1));
        let retry = RetryPolicy::new(6, backoff)
            .expect("6 attempts is a valid policy")
            .with_budget(Duration::from_secs(10));
        PgStore {
            pool,
            keys,
            retry,
            anchorer: None,
            min_epoch: None,
        }
    }

    /// Replace the retry policy for appends.
    pub fn with_retry(mut self, policy: RetryPolicy) -> Self {
        self.retry = policy;
        self
    }

    /// Override the minimum key epoch used by [`verify`](Self::verify). The
    /// default (see [`Verifier::new`]) rejects unkeyed rows when the store has
    /// keys; pass 0 for chains that start with legacy epoch-0 rows.
    pub fn with_min_epoch(mut self, epoch: u32) -> Self {
        self.min_epoch = Some(epoch);
        self
    }

    /// Attach anchor sinks with the default [`AnchorerConfig`](crate::anchorer::AnchorerConfig).
    pub fn with_sinks(self, sinks: Vec<std::sync::Arc<dyn crate::AnchorSink>>) -> Self {
        self.with_anchorer(Anchorer::new(
            sinks,
            crate::anchorer::AnchorerConfig::default(),
        ))
    }

    /// Attach anchor sinks.
    pub fn with_anchorer(mut self, anchorer: Anchorer) -> Self {
        self.anchorer = Some(anchorer);
        self
    }

    /// The pool.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Create the schema if missing. Concurrent calls are serialized.
    pub async fn migrate(&self) -> Result<(), Error> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('tamperlog_migrate'))")
            .execute(&mut *tx)
            .await?;
        sqlx::raw_sql(MIGRATION).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Append `event` to its chain and return the stored record.
    pub async fn append(&self, event: &Event) -> Result<Record, Error> {
        // Remembers what the last attempt tried to insert. If its COMMIT
        // reached the server but the reply was lost, the next attempt finds
        // that row at the tip and returns it instead of appending it twice.
        let attempted = std::sync::Mutex::new(None);
        let result = retry_async(
            &self.retry,
            || self.append_once(event, &attempted),
            is_transient,
            |d| tokio::time::sleep(equal_jitter(d, random_u32())),
        )
        .await;
        match result {
            Ok(r) => Ok(r),
            Err(RetryError::Exhausted {
                attempts,
                last_error: AppendError::Db(last),
            }) if attempts > 1 => Err(Error::RetryExhausted { attempts, last }),
            Err(e) => Err(e.into_last_error().into()),
        }
    }

    async fn append_once(
        &self,
        event: &Event,
        attempted: &std::sync::Mutex<Option<(u64, String)>>,
    ) -> Result<Record, AppendError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(&format!("SET LOCAL lock_timeout = '{APPEND_LOCK_TIMEOUT}'"))
            .execute(&mut *tx)
            .await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('tamperlog'), hashtext($1))")
            .bind(&event.chain_id)
            .execute(&mut *tx)
            .await?;
        let tip = tip_in(&mut tx, &event.chain_id).await?;
        let earlier = attempted.lock().unwrap_or_else(|p| p.into_inner()).clone();
        if let (Some(t), Some((row_id, hash))) = (&tip, earlier) {
            if t.row_id == row_id && t.event_hash == hash {
                return Ok(t.clone());
            }
        }
        let (row_id, prev) = match &tip {
            Some(t) => (t.row_id + 1, Some(t.event_hash.as_str())),
            None => (1, None),
        };
        let rec = seal(event, row_id, prev, &self.keys).map_err(AppendError::Core)?;
        *attempted.lock().unwrap_or_else(|p| p.into_inner()) =
            Some((rec.row_id, rec.event_hash.clone()));
        sqlx::query(&format!(
            "INSERT INTO tamperlog_events ({COLUMNS}) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)"
        ))
        .bind(&rec.chain_id)
        .bind(to_i64(rec.row_id))
        .bind(&rec.event_time)
        .bind(&rec.event_type)
        .bind(&rec.actor_type)
        .bind(&rec.action)
        .bind(&rec.payload_canonical)
        .bind(&rec.payload_hash)
        .bind(&rec.prev_hash)
        .bind(&rec.event_hash)
        .bind(i32::try_from(rec.key_epoch).unwrap_or(i32::MAX))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rec)
    }

    /// Append an event stamped with the current UTC time.
    pub async fn record(
        &self,
        chain_id: &str,
        event_type: &str,
        actor_type: &str,
        action: &str,
        payload: serde_json::Value,
    ) -> Result<Record, Error> {
        self.append(&Event::now(
            chain_id, event_type, actor_type, action, payload,
        ))
        .await
    }

    /// The last committed row of `chain_id`.
    pub async fn tip(&self, chain_id: &str) -> Result<Option<Record>, Error> {
        let row = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM tamperlog_events WHERE chain_id = $1 \
             ORDER BY row_id DESC LIMIT 1"
        ))
        .bind(chain_id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode).transpose().map_err(Error::from)
    }

    /// Verify `chain_id` against `anchors` with this store's keys.
    pub async fn verify(&self, chain_id: &str, anchors: Vec<Anchor>) -> Result<Verdict, Error> {
        let mut verifier = Verifier::new(chain_id, self.keys.clone()).with_anchors(anchors)?;
        if let Some(m) = self.min_epoch {
            verifier = verifier.min_epoch(m);
        }
        self.verify_with(chain_id, &verifier, DEFAULT_PAGE_SIZE)
            .await
    }

    /// Verify with a custom verifier, fetching `page_size` rows at a time.
    pub async fn verify_with(
        &self,
        chain_id: &str,
        verifier: &Verifier,
        page_size: i64,
    ) -> Result<Verdict, Error> {
        let page_size = page_size.max(1);
        let mut st = verifier.start();
        let mut after = to_i64(verifier.starts_after());
        loop {
            let page = self.page(chain_id, after, page_size).await?;
            let Some(last) = page.last() else { break };
            after = to_i64(last.row_id);
            let full = page.len() as i64 == page_size;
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

    async fn page(&self, chain_id: &str, after: i64, limit: i64) -> Result<Vec<Record>, Error> {
        let rows = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM tamperlog_events WHERE chain_id = $1 AND row_id > $2 \
             ORDER BY row_id ASC LIMIT $3"
        ))
        .bind(chain_id)
        .bind(after)
        .bind(limit.max(1))
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(decode)
            .collect::<Result<_, _>>()
            .map_err(Error::from)
    }

    /// Write `chain_id` to `out` as JSONL, one record per line, page by page.
    /// Returns the number of rows written.
    pub async fn export_jsonl<W: Write>(&self, chain_id: &str, out: &mut W) -> Result<u64, Error> {
        let mut after = 0_i64;
        let mut n = 0_u64;
        loop {
            let page = self.page(chain_id, after, DEFAULT_PAGE_SIZE).await?;
            let Some(last) = page.last() else { break };
            after = to_i64(last.row_id);
            for r in &page {
                jsonl::write_line(out, r)?;
                n += 1;
            }
        }
        out.flush()?;
        Ok(n)
    }

    /// Anchor the current tip of `chain_id` to every sink. Returns `None` for
    /// an empty chain. Errors only if no anchorer is configured or the tip
    /// cannot be read; sink failures are in the report.
    pub async fn anchor(&self, chain_id: &str) -> Result<Option<AnchorReport>, Error> {
        let anchorer = self
            .anchorer
            .as_ref()
            .ok_or_else(|| Error::Invalid("no anchor sinks configured".into()))?;
        let Some(tip) = self.tip(chain_id).await? else {
            return Ok(None);
        };
        Ok(Some(anchorer.anchor(Anchor::for_record(&tip)).await))
    }

    /// Verify `chain_id` and report chain plus anchor-sink health.
    pub async fn health(&self, chain_id: &str, anchors: Vec<Anchor>) -> HealthReport {
        let verdict = self.verify(chain_id, anchors).await;
        let base = match &self.anchorer {
            Some(a) => a.health(None),
            None => HealthReport::new(),
        };
        let mut report = HealthReport::new();
        match &verdict {
            Ok(v) => {
                report = report
                    .critical("chain", crate::anchorer::verdict_health(v))
                    .detail(v.to_string());
            }
            Err(e) => {
                report = report
                    .critical("chain", reliakit_health::Health::Unhealthy)
                    .detail(e.to_string());
            }
        }
        for c in base.components() {
            report.push(c.name.clone(), c.status, c.criticality);
        }
        report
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
            AppendError::Db(e) => Error::Db(e),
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

async fn tip_in(
    tx: &mut Transaction<'_, Postgres>,
    chain_id: &str,
) -> Result<Option<Record>, sqlx::Error> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM tamperlog_events WHERE chain_id = $1 ORDER BY row_id DESC LIMIT 1"
    ))
    .bind(chain_id)
    .fetch_optional(&mut **tx)
    .await?;
    row.as_ref().map(decode).transpose()
}

fn decode(row: &PgRow) -> Result<Record, sqlx::Error> {
    let row_id: i64 = row.try_get("row_id")?;
    let key_epoch: i32 = row.try_get("key_epoch")?;
    Ok(Record {
        v: crate::record::FORMAT_VERSION,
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
        let store = PgStore::new(PgPool::connect(&url).await.unwrap(), KeyRing::new());
        store.migrate().await.unwrap();
        let chain = format!("lost-commit-{}", std::process::id());
        let e = Event::now(chain.as_str(), "a.b", "user", "x", serde_json::json!({}));
        let attempted = std::sync::Mutex::new(None);
        // First attempt commits; pretend its reply was lost and run it again.
        let first = store.append_once(&e, &attempted).await.unwrap();
        let second = store.append_once(&e, &attempted).await.unwrap();
        assert_eq!(first, second);
        assert_eq!(store.tip(&chain).await.unwrap().unwrap().row_id, 1);
        // A fresh append of the same event is a new row, as intended.
        assert_eq!(store.append(&e).await.unwrap().row_id, 2);
    }
}
