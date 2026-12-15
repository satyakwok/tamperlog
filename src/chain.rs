//! High-level, in-memory chain.
//!
//! [`Chain`] keeps row ids and previous hashes for you. Use it for tests,
//! small logs, or to build an export; use `pg::PgStore` (feature `postgres`) for a
//! database-backed log. [`crate::record::seal`] stays available as the
//! low-level building block.

use crate::anchor::Anchor;
use crate::error::Error;
use crate::jsonl;
use crate::keys::KeyRing;
use crate::record::{Event, Record, seal};
use crate::verify::{Verdict, Verifier};
use serde_json::Value;
use std::io::Write;

/// An append-only chain held in memory.
///
/// ```
/// use tamperlog::{Chain, KeyRing};
///
/// let mut chain = Chain::new("orders", KeyRing::new().with_key(1, vec![7; 32])?);
/// chain.record("order.created", "user", "create", serde_json::json!({ "id": 1 }))?;
/// let anchor = chain.anchor().expect("chain is not empty");
/// assert!(chain.verify_with_anchors([anchor])?.is_ok());
///
/// let mut jsonl = Vec::new();
/// chain.export_jsonl(&mut jsonl)?; // input for `tamperlog verify`
/// # Ok::<(), tamperlog::Error>(())
/// ```
#[derive(Debug, Clone)]
pub struct Chain {
    chain_id: String,
    keys: KeyRing,
    min_epoch: u32,
    rows: Vec<Record>,
}

impl Chain {
    /// An empty chain. Rows are written with the ring's current epoch, and
    /// verification rejects rows below that epoch (no unkeyed downgrade).
    pub fn new(chain_id: impl Into<String>, keys: KeyRing) -> Self {
        let min_epoch = keys.current_epoch();
        Chain {
            chain_id: chain_id.into(),
            keys,
            min_epoch,
            rows: Vec::new(),
        }
    }

    /// The chain id.
    pub fn id(&self) -> &str {
        &self.chain_id
    }

    /// Append a fully specified event. Its `chain_id` must match this chain.
    pub fn append(&mut self, event: &Event) -> Result<&Record, Error> {
        if event.chain_id != self.chain_id {
            return Err(Error::Invalid(format!(
                "event belongs to chain {:?}, not {:?}",
                event.chain_id, self.chain_id
            )));
        }
        let prev = self.rows.last().map(|r| r.event_hash.as_str());
        let row_id = self.rows.len() as u64 + 1;
        let rec = seal(event, row_id, prev, &self.keys)?;
        self.rows.push(rec);
        Ok(self.rows.last().expect("just pushed"))
    }

    /// Append an event stamped with the current UTC time.
    pub fn record(
        &mut self,
        event_type: &str,
        actor_type: &str,
        action: &str,
        payload: Value,
    ) -> Result<&Record, Error> {
        let e = Event::now(
            self.chain_id.clone(),
            event_type,
            actor_type,
            action,
            payload,
        );
        self.append(&e)
    }

    /// Add a key epoch; later rows use it. Earlier rows keep verifying.
    pub fn rotate_key(&mut self, epoch: u32, key: Vec<u8>) -> Result<(), Error> {
        if epoch <= self.keys.current_epoch() {
            return Err(Error::Key(format!(
                "new epoch must be above {}",
                self.keys.current_epoch()
            )));
        }
        self.keys.insert(epoch, key)
    }

    /// All rows, oldest first.
    pub fn records(&self) -> &[Record] {
        &self.rows
    }

    /// The last row, if any.
    pub fn tip(&self) -> Option<&Record> {
        self.rows.last()
    }

    /// An anchor naming the current tip, if the chain is not empty.
    pub fn anchor(&self) -> Option<Anchor> {
        self.tip().map(Anchor::for_record)
    }

    /// Verify the chain as it is now, without anchors.
    pub fn verify(&self) -> Verdict {
        self.verifier()
            .verify(
                self.rows
                    .iter()
                    .cloned()
                    .map(Ok::<_, std::convert::Infallible>),
            )
            .unwrap_or_else(|never| match never {})
    }

    /// Verify the chain against anchors (fails only if anchors conflict).
    pub fn verify_with_anchors<I: IntoIterator<Item = Anchor>>(
        &self,
        anchors: I,
    ) -> Result<Verdict, Error> {
        let v = self.verifier().with_anchors(anchors)?;
        Ok(v.verify(
            self.rows
                .iter()
                .cloned()
                .map(Ok::<_, std::convert::Infallible>),
        )
        .unwrap_or_else(|never| match never {}))
    }

    /// Write every row as JSONL (the format `tamperlog verify` reads).
    pub fn export_jsonl<W: Write>(&self, out: &mut W) -> Result<(), Error> {
        for r in &self.rows {
            jsonl::write_line(out, r)?;
        }
        out.flush()?;
        Ok(())
    }

    fn verifier(&self) -> Verifier {
        Verifier::new(self.chain_id.clone(), self.keys.clone()).min_epoch(self.min_epoch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::BreakReason;
    use serde_json::json;

    fn keyed() -> Chain {
        Chain::new("c", KeyRing::new().with_key(1, vec![3; 32]).unwrap())
    }

    #[test]
    fn appends_link_and_verify() {
        let mut c = keyed();
        for i in 0..4 {
            c.record("item.added", "user", "add", json!({ "i": i }))
                .unwrap();
        }
        assert_eq!(c.records().len(), 4);
        assert_eq!(c.records()[3].row_id, 4);
        assert_eq!(
            c.records()[3].prev_hash.as_deref(),
            Some(c.records()[2].event_hash.as_str())
        );
        assert!(matches!(c.verify(), Verdict::Ok { checked: 4, .. }));
        assert!(c.verify_with_anchors(c.anchor()).unwrap().is_ok());
    }

    #[test]
    fn rejects_foreign_events() {
        let mut c = keyed();
        let e = Event::now("other", "item.added", "user", "add", json!({}));
        assert!(c.append(&e).is_err());
    }

    #[test]
    fn rotation_keeps_old_rows_valid() {
        let mut c = keyed();
        c.record("a.b", "user", "x", json!({})).unwrap();
        assert!(c.rotate_key(1, vec![4; 32]).is_err());
        c.rotate_key(2, vec![4; 32]).unwrap();
        c.record("a.b", "user", "x", json!({})).unwrap();
        let epochs: Vec<u32> = c.records().iter().map(|r| r.key_epoch).collect();
        assert_eq!(epochs, vec![1, 2]);
        assert!(c.verify().is_ok());
    }

    #[test]
    fn keyed_chain_rejects_unkeyed_rows() {
        let c = keyed();
        let mut legacy = Chain::new("c", KeyRing::new());
        legacy.record("a.b", "user", "x", json!({})).unwrap();
        let v = c
            .verifier()
            .verify(
                legacy
                    .records()
                    .iter()
                    .cloned()
                    .map(Ok::<_, std::convert::Infallible>),
            )
            .unwrap();
        assert_eq!(
            v,
            Verdict::Broken {
                row_id: 1,
                reason: BreakReason::EpochBelowMinimum
            }
        );
    }
}
