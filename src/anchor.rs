//! Tip anchors.
//!
//! An anchor names one committed row: `(chain_id, row_id, event_hash, key_epoch)`.
//! It is written somewhere the database owner cannot quietly rewrite (a file on
//! another machine, a write-once bucket, a timestamping service). Verification
//! then checks that the anchored row still exists with the same hash. If the
//! chain now ends before the anchored row, the verdict is
//! [`TruncatedSinceAnchor`](crate::Verdict::TruncatedSinceAnchor).
//!
//! An anchor deliberately does not store a row count. Counts race with
//! concurrent appends and produce false truncation alarms; a named row does not.

use crate::error::Error;
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

/// A pointer to one committed row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    /// Format version (always 1).
    pub v: u32,
    /// Chain the row belongs to.
    pub chain_id: String,
    /// The anchored row.
    pub row_id: u64,
    /// The anchored row's event hash.
    pub event_hash: String,
    /// The anchored row's key epoch.
    pub key_epoch: u32,
    /// When the anchor was taken (UTC, informational, not verified).
    pub anchored_at: String,
}

impl Anchor {
    /// Anchor the given row, stamping the current time.
    pub fn for_record(r: &crate::Record) -> Self {
        Anchor {
            v: 1,
            chain_id: r.chain_id.clone(),
            row_id: r.row_id,
            event_hash: r.event_hash.clone(),
            key_epoch: r.key_epoch,
            anchored_at: crate::record::iso_millis_now(),
        }
    }
}

/// Where anchors are written. Implementations must be durable when `write`
/// returns `Ok`. Writes are synchronous; the async anchorer runs them on a
/// blocking thread under a time budget.
pub trait AnchorSink: Send + Sync {
    /// Short, stable name used in reports and health output.
    fn name(&self) -> &str;
    /// Durably record `anchor`.
    fn write(&self, anchor: &Anchor) -> Result<(), Error>;
}

/// Append-only JSONL file sink.
///
/// ```
/// use tamperlog::{AnchorSink, Chain, FileSink, KeyRing};
///
/// let mut chain = Chain::new("orders", KeyRing::new());
/// chain.record("order.created", "user", "create", serde_json::json!({}))?;
/// let path = std::env::temp_dir().join(format!("tl-doc-{}.jsonl", std::process::id()));
/// let sink = FileSink::new(&path);
/// sink.write(&chain.anchor().unwrap())?;
/// assert_eq!(tamperlog::anchor::read_anchors(&path)?.len(), 1);
/// # std::fs::remove_file(&path)?;
/// # Ok::<(), tamperlog::Error>(())
/// ```
/// Each anchor is one line; the file is fsynced
/// after every write. Opened in append mode, so existing lines are never
/// rewritten by this process.
#[derive(Debug, Clone)]
pub struct FileSink {
    name: String,
    path: PathBuf,
}

impl FileSink {
    /// A sink writing to `path` (created if missing).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        FileSink {
            name: format!("file:{}", path.display()),
            path,
        }
    }

    /// The file path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl AnchorSink for FileSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn write(&self, anchor: &Anchor) -> Result<(), Error> {
        let mut line = serde_json::to_string(anchor).map_err(|e| Error::Json(e.to_string()))?;
        line.push('\n');
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(line.as_bytes())?;
        f.sync_all()?;
        Ok(())
    }
}

/// Read every anchor from a JSONL file, with size and depth limits per line.
pub fn read_anchors(path: impl AsRef<Path>) -> Result<Vec<Anchor>, Error> {
    let f = std::fs::File::open(path)?;
    crate::jsonl::JsonlReader::new(std::io::BufReader::new(f)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_sink_appends_and_reads_back() {
        let dir = std::env::temp_dir().join(format!("tamperlog-anchor-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("anchors.jsonl");
        let _ = std::fs::remove_file(&path);
        let sink = FileSink::new(&path);
        let a = Anchor {
            v: 1,
            chain_id: "c".into(),
            row_id: 3,
            event_hash: "a".repeat(64),
            key_epoch: 0,
            anchored_at: "2026-01-01T00:00:00.000Z".into(),
        };
        sink.write(&a).unwrap();
        sink.write(&Anchor {
            row_id: 4,
            ..a.clone()
        })
        .unwrap();
        let back = read_anchors(&path).unwrap();
        assert_eq!(back.len(), 2);
        assert_eq!(back[0], a);
        assert_eq!(back[1].row_id, 4);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
