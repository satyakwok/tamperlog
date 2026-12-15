//! High-level, in-memory chain.
//!
//! [`Chain`] keeps row ids and previous hashes for you. Use it for tests,
//! small logs, or to build an export; use `PgStore` (feature `postgres`) for a
//! database-backed log. [`Record::seal`] stays available as the low-level
//! building block.

use crate::anchor::Anchor;
use crate::error::Error;
use crate::ids::{ChainId, EventType};
use crate::jsonl;
use crate::keys::KeyRing;
use crate::record::{Event, EventBuilder, Record};
use crate::verify::{Verdict, Verifier};
use std::io::Write;

/// An append-only chain held in memory.
///
/// ```
/// use tamperlog::{Action, Actor, Chain, ChainId, EventType, KeyRing};
///
/// let keys = KeyRing::new().with_key(1, vec![7; 32])?;
/// let mut chain = Chain::new(ChainId::new("orders")?, keys);
/// let event = chain.event(EventType::new("order.created")?)
///     .actor(Actor::new("user")?)
///     .action(Action::new("create")?)
///     .payload(serde_json::json!({ "id": 1 }))
///     .build()?;
/// chain.append(&event)?;
/// let anchor = chain.anchor().expect("chain is not empty");
/// assert!(chain.verify_with_anchors([anchor])?.is_ok());
///
/// let mut export = Vec::new();
/// chain.export_jsonl(&mut export)?; // input for `tamperlog verify`
/// # Ok::<(), tamperlog::Error>(())
/// ```
#[derive(Debug, Clone)]
pub struct Chain {
    chain_id: ChainId,
    keys: KeyRing,
    min_epoch: u32,
    rows: Vec<Record>,
}

impl Chain {
    /// An empty chain. Rows are written with the ring's current epoch, and
    /// verification rejects rows below that epoch (no unkeyed downgrade).
    pub fn new(chain_id: ChainId, keys: KeyRing) -> Self {
        let min_epoch = keys.current_epoch();
        Chain {
            chain_id,
            keys,
            min_epoch,
            rows: Vec::new(),
        }
    }

    /// The chain id.
    pub fn id(&self) -> &ChainId {
        &self.chain_id
    }

    /// Start an event on this chain.
    pub fn event(&self, event_type: EventType) -> EventBuilder {
        Event::builder(self.chain_id.clone(), event_type)
    }

    /// Append an event. Its chain id must match this chain.
    pub fn append(&mut self, event: &Event) -> Result<&Record, Error> {
        if event.chain_id != self.chain_id {
            return Err(Error::invalid(format!(
                "event belongs to chain {:?}, not {:?}",
                event.chain_id.as_str(),
                self.chain_id.as_str()
            )));
        }
        let rec = Record::seal(event, self.rows.last(), &self.keys)?;
        self.rows.push(rec);
        Ok(self.rows.last().expect("just pushed"))
    }

    /// Add a key epoch; later rows use it. Earlier rows keep verifying.
    pub fn rotate_key(&mut self, epoch: u32, key: Vec<u8>) -> Result<(), Error> {
        if epoch <= self.keys.current_epoch() {
            return Err(Error::key(format!(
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
        self.verifier().verify(self.rows.iter().cloned())
    }

    /// Verify the chain against anchors (fails only if anchors conflict).
    pub fn verify_with_anchors(
        &self,
        anchors: impl IntoIterator<Item = Anchor>,
    ) -> Result<Verdict, Error> {
        let v = self.verifier().with_anchors(anchors)?;
        Ok(v.verify(self.rows.iter().cloned()))
    }

    /// Write the chain as an export (format `tamperlog.export` version 1:
    /// a header line, then one record per line). `tamperlog verify` and
    /// [`ExportReader`](crate::ExportReader) read it.
    pub fn export_jsonl(&self, out: &mut impl Write) -> Result<(), Error> {
        jsonl::write_export_header(out, self.chain_id.as_str())?;
        for r in &self.rows {
            jsonl::write_record(out, r)?;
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
    use crate::ids::{Action, Actor};
    use crate::verify::BreakReason;
    use serde_json::json;

    fn keyed() -> Chain {
        Chain::new(
            ChainId::new("c").unwrap(),
            KeyRing::new().with_key(1, vec![3; 32]).unwrap(),
        )
    }

    fn add(c: &mut Chain, payload: serde_json::Value) {
        let e = c
            .event(EventType::new("item.added").unwrap())
            .actor(Actor::new("user").unwrap())
            .action(Action::new("add").unwrap())
            .payload(payload)
            .build()
            .unwrap();
        c.append(&e).unwrap();
    }

    #[test]
    fn appends_link_and_verify() {
        let mut c = keyed();
        for i in 0..4 {
            add(&mut c, json!({ "i": i }));
        }
        assert_eq!(c.records().len(), 4);
        assert_eq!(c.records()[3].row_id(), 4);
        assert_eq!(
            c.records()[3].prev_hash(),
            Some(c.records()[2].event_hash())
        );
        assert!(matches!(c.verify(), Verdict::Ok { checked: 4, .. }));
        assert!(c.verify_with_anchors(c.anchor()).unwrap().is_ok());
    }

    #[test]
    fn rejects_foreign_events() {
        let mut c = keyed();
        let e = crate::record::tests::event("other", 1);
        assert!(c.append(&e).is_err());
    }

    #[test]
    fn rotation_keeps_old_rows_valid() {
        let mut c = keyed();
        add(&mut c, json!({}));
        assert!(c.rotate_key(1, vec![4; 32]).is_err());
        c.rotate_key(2, vec![4; 32]).unwrap();
        add(&mut c, json!({}));
        let epochs: Vec<u32> = c.records().iter().map(|r| r.key_epoch()).collect();
        assert_eq!(epochs, vec![1, 2]);
        assert!(c.verify().is_ok());
    }

    #[test]
    fn keyed_chain_rejects_unkeyed_rows() {
        let c = keyed();
        let mut legacy = Chain::new(ChainId::new("c").unwrap(), KeyRing::new());
        add(&mut legacy, json!({}));
        let v = c.verifier().verify(legacy.records().iter().cloned());
        assert_eq!(
            v,
            Verdict::Broken {
                row_id: 1,
                reason: BreakReason::EpochBelowMinimum
            }
        );
    }

    #[test]
    fn export_round_trips_through_reader() {
        let mut c = keyed();
        add(&mut c, json!({ "a": 1 }));
        add(&mut c, json!({ "a": 2 }));
        let mut buf = Vec::new();
        c.export_jsonl(&mut buf).unwrap();
        let reader = crate::ExportReader::new(buf.as_slice()).unwrap();
        assert_eq!(reader.chain_id().as_str(), "c");
        let rows: Vec<Record> = reader.map(Result::unwrap).collect();
        assert_eq!(rows, c.records());
    }
}
