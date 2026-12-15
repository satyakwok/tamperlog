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
use crate::ids::EventTime;
use crate::jsonl::{ANCHORS_FORMAT, Header, LineReader, write_line};
use crate::record::Record;
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};

/// A pointer to one committed row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    pub(crate) chain_id: String,
    pub(crate) row_id: u64,
    pub(crate) event_hash: String,
    pub(crate) key_epoch: u32,
    pub(crate) anchored_at: String,
}

/// JSON shape of one anchor line (anchors format v1).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnchorWire {
    v: u32,
    chain_id: String,
    row_id: u64,
    event_hash: String,
    key_epoch: u32,
    anchored_at: String,
}

impl Anchor {
    /// Anchor the given row, stamping the current time.
    pub fn for_record(r: &Record) -> Self {
        Anchor {
            chain_id: r.chain_id.clone(),
            row_id: r.row_id,
            event_hash: r.event_hash.clone(),
            key_epoch: r.key_epoch,
            anchored_at: EventTime::now().as_str().to_string(),
        }
    }

    /// The anchored row's chain.
    pub fn chain_id(&self) -> &str {
        &self.chain_id
    }

    /// The anchored row.
    pub fn row_id(&self) -> u64 {
        self.row_id
    }

    /// The anchored row's event hash.
    pub fn event_hash(&self) -> &str {
        &self.event_hash
    }

    /// The anchored row's key epoch.
    pub fn key_epoch(&self) -> u32 {
        self.key_epoch
    }

    /// When the anchor was taken (UTC; informational, not verified).
    pub fn anchored_at(&self) -> &str {
        &self.anchored_at
    }

    /// This anchor as one JSON line (no trailing newline), in the stable
    /// anchors format. Custom sinks store this string.
    pub fn to_json(&self) -> String {
        serde_json::to_string(&self.wire()).expect("anchor always serializes")
    }

    /// Parse one anchor line written by [`to_json`](Self::to_json).
    pub fn from_json(line: &str) -> Result<Self, Error> {
        let mut lines = LineReader::new(line.as_bytes());
        let wire: AnchorWire = lines
            .next_as()
            .ok_or_else(|| Error::format("empty anchor line"))??;
        Anchor::from_wire(wire)
    }

    /// Read every anchor from an anchors file (`tamperlog.anchors` version 1,
    /// as written by [`FileSink`]). Each line has size and depth limits.
    pub fn read_file(path: impl AsRef<Path>) -> Result<Vec<Anchor>, Error> {
        Self::read(BufReader::new(std::fs::File::open(path)?))
    }

    /// Read every anchor from an anchors file's contents, header included.
    ///
    /// ```
    /// let text = "{\"format\":\"tamperlog.anchors\",\"version\":1}\n";
    /// assert!(tamperlog::Anchor::read(text.as_bytes())?.is_empty());
    /// # Ok::<(), tamperlog::Error>(())
    /// ```
    pub fn read(reader: impl std::io::BufRead) -> Result<Vec<Anchor>, Error> {
        let mut lines = LineReader::new(reader);
        lines.header(ANCHORS_FORMAT)?;
        let mut out = Vec::new();
        while let Some(wire) = lines.next_as::<AnchorWire>() {
            out.push(Anchor::from_wire(wire?)?);
        }
        Ok(out)
    }

    fn wire(&self) -> AnchorWire {
        AnchorWire {
            v: 1,
            chain_id: self.chain_id.clone(),
            row_id: self.row_id,
            event_hash: self.event_hash.clone(),
            key_epoch: self.key_epoch,
            anchored_at: self.anchored_at.clone(),
        }
    }

    fn from_wire(w: AnchorWire) -> Result<Self, Error> {
        if w.v != 1 {
            return Err(Error::format(format!(
                "anchor version {} is not supported (this build reads 1)",
                w.v
            )));
        }
        Ok(Anchor {
            chain_id: w.chain_id,
            row_id: w.row_id,
            event_hash: w.event_hash,
            key_epoch: w.key_epoch,
            anchored_at: w.anchored_at,
        })
    }
}

/// Where anchors are written. Implement [`write`](Self::write); every other
/// method has a default, so methods added later do not break your sink.
///
/// Writes are synchronous and must be durable when they return `Ok`. The
/// Postgres store runs them on a blocking thread under a time budget.
pub trait AnchorSink: Send + Sync {
    /// Durably record `anchor`. [`Anchor::to_json`] gives the stable line
    /// format.
    fn write(&self, anchor: &Anchor) -> Result<(), Error>;

    /// Short, stable name used in reports and health output. Defaults to the
    /// type name.
    fn name(&self) -> &str {
        std::any::type_name::<Self>()
    }
}

/// Append-only anchors file. A new file starts with the header line
/// `{"format":"tamperlog.anchors","version":1}`; each anchor is one line and
/// the file is fsynced after every write. Opened in append mode, so existing
/// lines are never rewritten by this process.
///
/// ```
/// use tamperlog::{Action, Actor, Anchor, AnchorSink, Chain, ChainId, EventType, FileSink, KeyRing};
///
/// let mut chain = Chain::new(ChainId::new("orders")?, KeyRing::new());
/// let e = chain.event(EventType::new("order.created")?)
///     .actor(Actor::new("user")?).action(Action::new("create")?).build()?;
/// chain.append(&e)?;
/// let path = std::env::temp_dir().join(format!("tl-doc-{}.jsonl", std::process::id()));
/// # let _ = std::fs::remove_file(&path);
/// FileSink::new(&path).write(&chain.anchor().unwrap())?;
/// assert_eq!(Anchor::read_file(&path)?.len(), 1);
/// # std::fs::remove_file(&path)?;
/// # Ok::<(), tamperlog::Error>(())
/// ```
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
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        let mut buf = Vec::new();
        if f.metadata()?.len() == 0 {
            write_line(&mut buf, &Header::new(ANCHORS_FORMAT, None))?;
        }
        write_line(&mut buf, &anchor.wire())?;
        f.write_all(&buf)?;
        f.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn anchor(chain: &str, row_id: u64, hash: &str, epoch: u32) -> Anchor {
        Anchor {
            chain_id: chain.into(),
            row_id,
            event_hash: hash.into(),
            key_epoch: epoch,
            anchored_at: "2026-01-01T00:00:00.000Z".into(),
        }
    }

    #[test]
    fn file_sink_writes_header_once_and_reads_back() {
        let dir = std::env::temp_dir().join(format!("tamperlog-anchor-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("anchors.jsonl");
        let _ = std::fs::remove_file(&path);
        let sink = FileSink::new(&path);
        let a = anchor("c", 3, &"a".repeat(64), 0);
        sink.write(&a).unwrap();
        sink.write(&anchor("c", 4, &"b".repeat(64), 0)).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("{\"format\":\"tamperlog.anchors\",\"version\":1}\n"));
        assert_eq!(text.matches("tamperlog.anchors").count(), 1);
        let back = Anchor::read_file(&path).unwrap();
        assert_eq!(back, vec![a.clone(), anchor("c", 4, &"b".repeat(64), 0)]);
        assert_eq!(Anchor::from_json(&a.to_json()).unwrap(), a);

        std::fs::write(&path, "{\"format\":\"tamperlog.anchors\",\"version\":9}\n").unwrap();
        let e = Anchor::read_file(&path).unwrap_err();
        assert!(
            e.to_string()
                .contains("unsupported tamperlog.anchors version 9"),
            "{e}"
        );
        std::fs::write(&path, a.to_json()).unwrap();
        assert!(
            Anchor::read_file(&path).is_err(),
            "headerless file is rejected"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn default_name_is_the_type_name() {
        struct Null;
        impl AnchorSink for Null {
            fn write(&self, _: &Anchor) -> Result<(), Error> {
                Ok(())
            }
        }
        assert!(Null.name().ends_with("Null"));
    }
}
