//! Bounded JSONL reading and the versioned file formats.
//!
//! Each line is read with a hard byte cap, pre-parsed by
//! `reliakit_json::parse_with_limits` (size, depth, node and string limits),
//! and only then handed to serde, so hostile files cannot force unbounded
//! allocation or deep recursion.
//!
//! Both file formats start with a header line naming the format and version:
//!
//! ```text
//! {"format":"tamperlog.export","version":1,"chain_id":"billing"}
//! {"format":"tamperlog.anchors","version":1}
//! ```

use crate::error::Error;
use crate::ids::ChainId;
use crate::record::{Record, RecordWire};
use reliakit_json::JsonLimits;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

/// Hard cap on one JSONL line, in bytes.
pub(crate) const MAX_LINE_BYTES: usize = 4 << 20;
/// Format name of chain exports.
pub(crate) const EXPORT_FORMAT: &str = "tamperlog.export";
/// Format name of anchor files.
pub(crate) const ANCHORS_FORMAT: &str = "tamperlog.anchors";
/// The only file format version this build reads and writes.
pub(crate) const FILE_VERSION: u32 = 1;

fn line_limits() -> JsonLimits {
    JsonLimits::new()
        .with_max_input_bytes(MAX_LINE_BYTES)
        .with_max_depth(4)
        .with_max_string_bytes(3 << 20)
        .with_max_key_bytes(64)
        .with_max_object_members(64)
        .with_max_array_items(64)
        .with_max_total_nodes(256)
        .with_max_total_decoded_string_bytes(MAX_LINE_BYTES)
}

/// The first line of every tamperlog file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Header {
    pub(crate) format: String,
    pub(crate) version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) chain_id: Option<String>,
}

impl Header {
    pub(crate) fn new(format: &str, chain_id: Option<&str>) -> Self {
        Header {
            format: format.to_string(),
            version: FILE_VERSION,
            chain_id: chain_id.map(str::to_string),
        }
    }

    /// Check that this header is `format` at a supported version.
    pub(crate) fn expect(&self, format: &str) -> Result<(), Error> {
        if self.format != format {
            return Err(Error::format(format!(
                "expected a {format} file, found {}",
                self.format
            )));
        }
        if self.version != FILE_VERSION {
            return Err(Error::format(format!(
                "unsupported {format} version {} (this build reads version {FILE_VERSION})",
                self.version
            )));
        }
        Ok(())
    }
}

/// Reads bounded, pre-validated JSON lines; skips blank lines.
pub(crate) struct LineReader<R> {
    inner: R,
    line_no: u64,
    buf: Vec<u8>,
}

impl<R: BufRead> LineReader<R> {
    pub(crate) fn new(inner: R) -> Self {
        LineReader {
            inner,
            line_no: 0,
            buf: Vec::new(),
        }
    }

    /// Read one line into `self.buf` without ever holding more than
    /// `MAX_LINE_BYTES + 1` bytes. Returns `Ok(false)` at end of input.
    fn read_line_bounded(&mut self) -> Result<bool, Error> {
        self.buf.clear();
        loop {
            let available = self.inner.fill_buf()?;
            if available.is_empty() {
                return Ok(!self.buf.is_empty());
            }
            let (take, done) = match available.iter().position(|b| *b == b'\n') {
                Some(i) => (i + 1, true),
                None => (available.len(), false),
            };
            if self.buf.len() + take > MAX_LINE_BYTES + 1 {
                return Err(Error::format(format!(
                    "line {} exceeds {MAX_LINE_BYTES} bytes",
                    self.line_no + 1
                )));
            }
            self.buf.extend_from_slice(&available[..take]);
            self.inner.consume(take);
            if done {
                return Ok(true);
            }
        }
    }

    /// The next non-blank line, decoded as `T`.
    pub(crate) fn next_as<T: DeserializeOwned>(&mut self) -> Option<Result<T, Error>> {
        loop {
            match self.read_line_bounded() {
                Err(e) => return Some(Err(e)),
                Ok(false) => return None,
                Ok(true) => {}
            }
            self.line_no += 1;
            let line = self.buf.trim_ascii();
            if line.is_empty() {
                continue;
            }
            let n = self.line_no;
            if let Err(e) = reliakit_json::parse_with_limits(line, line_limits()) {
                return Some(Err(Error::format(format!("line {n}: {e}"))));
            }
            return Some(
                serde_json::from_slice::<T>(line)
                    .map_err(|e| Error::format(format!("line {n}: {e}"))),
            );
        }
    }

    /// Read and check the header line.
    pub(crate) fn header(&mut self, format: &str) -> Result<Header, Error> {
        let missing = || {
            Error::format(format!(
                "missing {format} header line (expected {{\"format\":\"{format}\",\"version\":{FILE_VERSION},...}})"
            ))
        };
        let value: serde_json::Value = self.next_as().ok_or_else(missing)??;
        if value.get("format").is_none() {
            return Err(missing());
        }
        let header: Header = serde_json::from_value(value)
            .map_err(|e| Error::format(format!("bad {format} header: {e}")))?;
        header.expect(format)?;
        Ok(header)
    }
}

/// Parse exactly one bounded JSON line. Blank lines around it are ignored; a
/// second non-blank line is an error.
pub(crate) fn parse_one_line<T: DeserializeOwned>(input: &[u8], what: &str) -> Result<T, Error> {
    let mut lines = LineReader::new(input);
    let value = lines
        .next_as::<T>()
        .ok_or_else(|| Error::format(format!("empty {what} line")))??;
    if lines.next_as::<serde::de::IgnoredAny>().is_some() {
        return Err(Error::format(format!(
            "expected one {what} line, found more"
        )));
    }
    Ok(value)
}

/// Write one value as a JSONL line.
pub(crate) fn write_line<W: Write, T: Serialize>(w: &mut W, value: &T) -> Result<(), Error> {
    serde_json::to_writer(&mut *w, value).map_err(|e| Error::format(e.to_string()))?;
    w.write_all(b"\n")?;
    Ok(())
}

/// Write the export header line.
pub(crate) fn write_export_header<W: Write>(w: &mut W, chain_id: &str) -> Result<(), Error> {
    write_line(w, &Header::new(EXPORT_FORMAT, Some(chain_id)))
}

/// Write one export record line.
pub(crate) fn write_record<W: Write>(w: &mut W, r: &Record) -> Result<(), Error> {
    write_line(w, &RecordWire::from(r))
}

/// Streams the records of a chain export (`tamperlog.export` version 1),
/// with size and depth limits on every line. The header is checked when the
/// reader is created; unknown versions are rejected.
///
/// ```
/// use tamperlog::{Action, Actor, Chain, ChainId, EventType, ExportReader, KeyRing};
///
/// let mut chain = Chain::new(ChainId::new("orders")?, KeyRing::new());
/// let e = chain.event(EventType::new("order.created")?)
///     .actor(Actor::new("user")?).action(Action::new("create")?).build()?;
/// chain.append(&e)?;
/// let mut file = Vec::new();
/// chain.export_jsonl(&mut file)?;
///
/// let reader = ExportReader::new(file.as_slice())?;
/// assert_eq!(reader.chain_id().as_str(), "orders");
/// assert_eq!(reader.count(), 1);
/// # Ok::<(), tamperlog::Error>(())
/// ```
pub struct ExportReader<R> {
    lines: LineReader<R>,
    chain_id: ChainId,
}

impl<R: BufRead> ExportReader<R> {
    /// Read and check the header from `reader`.
    pub fn new(reader: R) -> Result<Self, Error> {
        let mut lines = LineReader::new(reader);
        let header = lines.header(EXPORT_FORMAT)?;
        let chain_id = header
            .chain_id
            .ok_or_else(|| Error::format("export header has no chain_id"))?;
        let chain_id =
            ChainId::new(chain_id).map_err(|e| Error::format(format!("export header: {e}")))?;
        Ok(ExportReader { lines, chain_id })
    }

    /// The chain id named in the header.
    pub fn chain_id(&self) -> &ChainId {
        &self.chain_id
    }
}

impl ExportReader<BufReader<File>> {
    /// Open an export file.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        Self::new(BufReader::new(File::open(path)?))
    }
}

impl<R: BufRead> Iterator for ExportReader<R> {
    type Item = Result<Record, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let wire = self.lines.next_as::<RecordWire>()?;
        Some(wire.and_then(Record::try_from))
    }
}

impl<R> std::fmt::Debug for ExportReader<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportReader")
            .field("chain_id", &self.chain_id)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorKind;
    use std::io::Cursor;

    fn first<T: DeserializeOwned>(input: impl Into<Vec<u8>>) -> Option<Result<T, Error>> {
        LineReader::new(Cursor::new(input.into())).next_as::<T>()
    }

    #[test]
    fn rejects_deep_nesting_before_serde() {
        let deep = format!("{}{}\n", "[".repeat(50), "]".repeat(50));
        let r = first::<serde_json::Value>(deep).unwrap();
        assert_eq!(r.unwrap_err().kind(), ErrorKind::Format);
    }

    #[test]
    fn rejects_oversized_line_without_buffering_it_all() {
        let r = first::<serde_json::Value>(vec![b'x'; MAX_LINE_BYTES + 10]).unwrap();
        assert_eq!(r.unwrap_err().kind(), ErrorKind::Format);
    }

    #[test]
    fn export_header_is_required_and_versioned() {
        let missing = ExportReader::new(Cursor::new("{\"v\":1}\n")).unwrap_err();
        assert!(
            missing
                .to_string()
                .contains("missing tamperlog.export header"),
            "{missing}"
        );
        let v2 = r#"{"format":"tamperlog.export","version":2,"chain_id":"c"}"#;
        let e = ExportReader::new(Cursor::new(v2)).unwrap_err();
        assert!(
            e.to_string()
                .contains("unsupported tamperlog.export version 2"),
            "{e}"
        );
        let wrong = r#"{"format":"tamperlog.anchors","version":1}"#;
        assert!(ExportReader::new(Cursor::new(wrong)).is_err());
        let ok = "\n{\"format\":\"tamperlog.export\",\"version\":1,\"chain_id\":\"c\"}\n\n";
        let r = ExportReader::new(Cursor::new(ok)).unwrap();
        assert_eq!(r.chain_id().as_str(), "c");
        assert_eq!(r.count(), 0);
    }
}
