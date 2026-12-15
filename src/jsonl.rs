//! Bounded JSONL import and export.
//!
//! Each line is first read with a hard byte cap, then pre-parsed by
//! `reliakit_json::parse_with_limits` (size, depth, node and string limits),
//! and only then handed to serde. A hostile export file therefore cannot make
//! the verifier allocate without bound or recurse deeply.

use crate::error::Error;
use reliakit_json::JsonLimits;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::io::{BufRead, Write};
use std::marker::PhantomData;

/// Hard cap on one JSONL line, in bytes.
pub const MAX_LINE_BYTES: usize = 4 << 20;

/// Limits applied to every line. Records and anchors are flat objects, so the
/// depth limit is small; the canonical payload travels as one string field.
pub fn line_limits() -> JsonLimits {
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

/// Streaming reader yielding one `T` per non-empty line.
pub struct JsonlReader<R, T> {
    inner: R,
    line_no: u64,
    buf: Vec<u8>,
    _t: PhantomData<T>,
}

impl<R: BufRead, T: DeserializeOwned> JsonlReader<R, T> {
    /// Wrap a buffered reader.
    pub fn new(inner: R) -> Self {
        JsonlReader {
            inner,
            line_no: 0,
            buf: Vec::new(),
            _t: PhantomData,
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
                return Err(Error::Json(format!(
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
}

impl<R: BufRead, T: DeserializeOwned> Iterator for JsonlReader<R, T> {
    type Item = Result<T, Error>;

    fn next(&mut self) -> Option<Self::Item> {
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
                return Some(Err(Error::Json(format!("line {n}: {e}"))));
            }
            return Some(
                serde_json::from_slice::<T>(line)
                    .map_err(|e| Error::Json(format!("line {n}: {e}"))),
            );
        }
    }
}

/// Write one value as a JSONL line.
pub fn write_line<W: Write, T: Serialize>(w: &mut W, value: &T) -> Result<(), Error> {
    serde_json::to_writer(&mut *w, value).map_err(|e| Error::Json(e.to_string()))?;
    w.write_all(b"\n")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Anchor;
    use std::io::Cursor;

    #[test]
    fn rejects_deep_nesting_before_serde() {
        let deep = format!("{}{}\n", "[".repeat(50), "]".repeat(50));
        let mut r: JsonlReader<_, serde_json::Value> = JsonlReader::new(Cursor::new(deep));
        assert!(matches!(r.next(), Some(Err(Error::Json(_)))));
    }

    #[test]
    fn rejects_oversized_line_without_buffering_it_all() {
        let big = vec![b'x'; MAX_LINE_BYTES + 10];
        let mut r: JsonlReader<_, Anchor> = JsonlReader::new(Cursor::new(big));
        assert!(matches!(r.next(), Some(Err(Error::Json(_)))));
    }

    #[test]
    fn skips_blank_lines() {
        let a =
            r#"{"v":1,"chain_id":"c","row_id":1,"event_hash":"x","key_epoch":0,"anchored_at":"t"}"#;
        let input = format!("\n{a}\n\n{a}");
        let r: JsonlReader<_, Anchor> = JsonlReader::new(Cursor::new(input));
        assert_eq!(r.filter(|x| x.is_ok()).count(), 2);
    }
}
