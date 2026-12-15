//! Streaming chain verification.
//!
//! The verifier consumes rows one at a time in `row_id` order and keeps only
//! the previous hash, the previous row id and the anchor table, so memory does
//! not grow with the chain.

use crate::anchor::Anchor;
use crate::canonical;
use crate::error::Error;
use crate::ids::ChainId;
use crate::keys::{KeyRing, ct_eq};
use crate::record::Record;
use std::collections::BTreeMap;
use std::fmt;

/// The result of verifying one chain.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verdict {
    /// Every row checked out and every anchor for this chain was found intact.
    #[non_exhaustive]
    Ok {
        /// Rows checked.
        checked: u64,
        /// Event hash of the last row, `None` for an empty chain.
        last_hash: Option<String>,
    },
    /// The first row that failed, and why.
    #[non_exhaustive]
    Broken {
        /// The failing row (the row at which the problem became visible).
        row_id: u64,
        /// What failed.
        reason: BreakReason,
    },
    /// The chain ends before a row that an anchor says was committed.
    #[non_exhaustive]
    TruncatedSinceAnchor {
        /// The anchor naming the missing row (the latest one, if several).
        anchor: Anchor,
    },
    /// A row uses a key epoch the verifier has no key for. Nothing can be said
    /// about that row or anything after it: treat this as a failure. It can
    /// mean the verifier lacks a newer key, or that a row's epoch was edited.
    #[non_exhaustive]
    KeyEpochUnknown {
        /// The row.
        row_id: u64,
        /// Its epoch.
        epoch: u32,
    },
}

impl Verdict {
    /// True only for [`Verdict::Ok`].
    pub fn is_ok(&self) -> bool {
        matches!(self, Verdict::Ok { .. })
    }
}

/// Why a row failed verification.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BreakReason {
    /// The record itself is malformed (bad field, bad hash format, bad version).
    InvalidRecord(String),
    /// The row belongs to another chain.
    ChainIdMismatch,
    /// Row ids are not consecutive: a row was removed, inserted or moved.
    #[non_exhaustive]
    SeqGap {
        /// The row id that should come next.
        expected: u64,
    },
    /// Row 1 claims a previous hash.
    GenesisHasPrev,
    /// `prev_hash` does not match the previous row's `event_hash`.
    PrevHashMismatch,
    /// The payload no longer hashes to `payload_hash`.
    PayloadHashMismatch,
    /// `event_hash` does not match the recomputed hash (edited metadata, or a
    /// wrong key: the two cannot be told apart).
    EventHashMismatch,
    /// A row uses a lower key epoch than the row before it.
    EpochRegression,
    /// A row uses an epoch below the verifier's minimum.
    EpochBelowMinimum,
    /// An anchor names this row with a different hash or epoch.
    AnchorMismatch,
}

impl BreakReason {
    /// A stable snake_case code for this reason, such as `seq_gap` or
    /// `event_hash_mismatch`, used by `tamperlog verify --json`.
    pub fn code(&self) -> &'static str {
        match self {
            BreakReason::InvalidRecord(_) => "invalid_record",
            BreakReason::ChainIdMismatch => "chain_id_mismatch",
            BreakReason::SeqGap { .. } => "seq_gap",
            BreakReason::GenesisHasPrev => "genesis_has_prev",
            BreakReason::PrevHashMismatch => "prev_hash_mismatch",
            BreakReason::PayloadHashMismatch => "payload_hash_mismatch",
            BreakReason::EventHashMismatch => "event_hash_mismatch",
            BreakReason::EpochRegression => "epoch_regression",
            BreakReason::EpochBelowMinimum => "epoch_below_minimum",
            BreakReason::AnchorMismatch => "anchor_mismatch",
        }
    }
}

impl fmt::Display for BreakReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BreakReason::InvalidRecord(m) => write!(f, "invalid record: {m}"),
            BreakReason::ChainIdMismatch => f.write_str("row belongs to another chain"),
            BreakReason::SeqGap { expected } => write!(f, "expected row {expected} next"),
            BreakReason::GenesisHasPrev => f.write_str("row 1 has a previous hash"),
            BreakReason::PrevHashMismatch => f.write_str("previous hash does not link"),
            BreakReason::PayloadHashMismatch => f.write_str("payload hash mismatch"),
            BreakReason::EventHashMismatch => {
                f.write_str("event hash mismatch (edited row or wrong key)")
            }
            BreakReason::EpochRegression => f.write_str("key epoch went backwards"),
            BreakReason::EpochBelowMinimum => f.write_str("key epoch below the required minimum"),
            BreakReason::AnchorMismatch => f.write_str("anchored row has a different hash"),
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Verdict::Ok { checked, last_hash } => write!(
                f,
                "OK: {checked} row{}, last hash {}",
                if *checked == 1 { "" } else { "s" },
                last_hash.as_deref().unwrap_or("(none)")
            ),
            Verdict::Broken { row_id, reason } => write!(f, "BROKEN at row {row_id}: {reason}"),
            Verdict::TruncatedSinceAnchor { anchor } => write!(
                f,
                "TRUNCATED: anchored row {} (hash {}) is missing",
                anchor.row_id(),
                anchor.event_hash()
            ),
            Verdict::KeyEpochUnknown { row_id, epoch } => {
                write!(f, "KEY EPOCH UNKNOWN: row {row_id} uses epoch {epoch}")
            }
        }
    }
}

/// Verification settings for one chain.
///
/// Feed it any iterator of rows in `row_id` order (a file, a query, a
/// `Vec`); memory stays constant.
///
/// ```
/// use tamperlog::{Action, Actor, Chain, ChainId, EventType, KeyRing, Verifier};
///
/// let keys = KeyRing::new().with_key(1, vec![7; 32])?;
/// let orders = ChainId::new("orders")?;
/// let mut chain = Chain::new(orders.clone(), keys.clone());
/// let e = chain.event(EventType::new("order.created")?)
///     .actor(Actor::new("user")?).action(Action::new("create")?).build()?;
/// chain.append(&e)?;
/// let verdict = Verifier::new(orders, keys).verify(chain.records().iter().cloned());
/// assert!(verdict.is_ok());
/// # Ok::<(), tamperlog::Error>(())
/// ```
#[derive(Debug, Clone)]
pub struct Verifier {
    chain_id: ChainId,
    keys: KeyRing,
    anchors: BTreeMap<u64, Anchor>,
    min_epoch: u32,
    resume: Option<Anchor>,
}

impl Verifier {
    /// Verify chain `chain_id` with `keys`.
    ///
    /// If `keys` holds any key, rows below epoch 1 are rejected by default, so
    /// a chain rewritten as unkeyed epoch-0 rows does not verify. Call
    /// [`min_epoch(0)`](Self::min_epoch) to accept legacy epoch-0 rows.
    pub fn new(chain_id: ChainId, keys: KeyRing) -> Self {
        let min_epoch = u32::from(keys.current_epoch() > 0);
        Verifier {
            chain_id,
            keys,
            anchors: BTreeMap::new(),
            min_epoch,
            resume: None,
        }
    }

    /// Add anchors. Anchors for other chains are ignored. If two anchors name
    /// the same row with different hashes, the anchors themselves conflict and
    /// an error is returned.
    pub fn with_anchors<I: IntoIterator<Item = Anchor>>(
        mut self,
        anchors: I,
    ) -> Result<Self, Error> {
        for a in anchors
            .into_iter()
            .filter(|a| a.chain_id == self.chain_id.as_str())
        {
            if let Some(prev) = self.anchors.get(&a.row_id) {
                if prev.event_hash != a.event_hash || prev.key_epoch != a.key_epoch {
                    return Err(Error::invalid(format!(
                        "conflicting anchors for row {}",
                        a.row_id
                    )));
                }
                continue;
            }
            self.anchors.insert(a.row_id, a);
        }
        Ok(self)
    }

    /// Reject rows with an epoch below `epoch` (see [`new`](Self::new) for
    /// the default). Raise it after retiring old keys; lower it to 0 only for
    /// chains with legacy epoch-0 rows.
    pub fn min_epoch(mut self, epoch: u32) -> Self {
        self.min_epoch = epoch;
        self
    }

    /// Verify only the rows after a trusted checkpoint, such as an anchor kept
    /// outside the database. The stream must then start at
    /// `checkpoint.row_id + 1` and link to `checkpoint.event_hash`. Without a
    /// checkpoint the stream must start at row 1, so deleting the oldest rows
    /// is detected.
    ///
    /// ```
    /// use tamperlog::{Action, Actor, Anchor, Chain, ChainId, EventType, KeyRing, Verifier};
    ///
    /// let orders = ChainId::new("orders")?;
    /// let mut chain = Chain::new(orders.clone(), KeyRing::new());
    /// for i in 0..3 {
    ///     let e = chain.event(EventType::new("order.created")?)
    ///         .actor(Actor::new("user")?).action(Action::new("create")?)
    ///         .payload(serde_json::json!({ "i": i })).build()?;
    ///     chain.append(&e)?;
    /// }
    /// let checkpoint = Anchor::for_record(&chain.records()[0]);
    /// let tail = chain.records()[1..].iter().cloned();
    /// let v = Verifier::new(orders, KeyRing::new()).resume_from(checkpoint).verify(tail);
    /// assert!(v.is_ok());
    /// # Ok::<(), tamperlog::Error>(())
    /// ```
    pub fn resume_from(mut self, checkpoint: Anchor) -> Self {
        self.resume = Some(checkpoint);
        self
    }

    /// The chain this verifier checks.
    pub fn chain_id(&self) -> &ChainId {
        &self.chain_id
    }

    /// The row id after which verification starts (0 for a full verify).
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn starts_after(&self) -> u64 {
        self.resume.as_ref().map_or(0, |a| a.row_id)
    }

    /// Begin an incremental verification.
    pub(crate) fn start(&self) -> VerifyState<'_> {
        VerifyState {
            v: self,
            prev: self.resume.as_ref().map(|a| Prev {
                row_id: a.row_id,
                hash: a.event_hash.clone(),
                epoch: a.key_epoch,
            }),
            checked: 0,
            done: None,
        }
    }

    /// Verify every row from `rows`, in `row_id` order as stored.
    pub fn verify(&self, rows: impl IntoIterator<Item = Record>) -> Verdict {
        let mut st = self.start();
        for row in rows {
            if !st.push(&row) {
                break;
            }
        }
        st.finish()
    }

    /// Like [`verify`](Self::verify), for fallible sources such as an
    /// [`ExportReader`](crate::ExportReader). Source errors (I/O, parse) are
    /// returned as `Err`; chain problems are a [`Verdict`].
    pub fn try_verify<E>(
        &self,
        rows: impl IntoIterator<Item = Result<Record, E>>,
    ) -> Result<Verdict, E> {
        let mut st = self.start();
        for row in rows {
            if !st.push(&row?) {
                break;
            }
        }
        Ok(st.finish())
    }
}

struct Prev {
    row_id: u64,
    hash: String,
    epoch: u32,
}

/// Incremental verification state. Memory is constant in the chain length.
pub(crate) struct VerifyState<'a> {
    v: &'a Verifier,
    prev: Option<Prev>,
    checked: u64,
    done: Option<Verdict>,
}

impl VerifyState<'_> {
    /// Feed the next row. Returns `false` once a verdict is final (the caller
    /// may stop reading).
    pub(crate) fn push(&mut self, r: &Record) -> bool {
        if self.done.is_some() {
            return false;
        }
        if let Some(v) = self.check(r) {
            self.done = Some(v);
            return false;
        }
        self.prev = Some(Prev {
            row_id: r.row_id,
            hash: r.event_hash.clone(),
            epoch: r.key_epoch,
        });
        self.checked += 1;
        true
    }

    fn check(&self, r: &Record) -> Option<Verdict> {
        let broken = |reason| {
            Some(Verdict::Broken {
                row_id: r.row_id,
                reason,
            })
        };
        if let Err(e) = r.check_fields() {
            return broken(BreakReason::InvalidRecord(e));
        }
        if r.chain_id != self.v.chain_id.as_str() {
            return broken(BreakReason::ChainIdMismatch);
        }
        match &self.prev {
            Some(p) => {
                if r.row_id != p.row_id + 1 {
                    return broken(BreakReason::SeqGap {
                        expected: p.row_id + 1,
                    });
                }
                if r.prev_hash.as_deref() != Some(p.hash.as_str()) {
                    return broken(BreakReason::PrevHashMismatch);
                }
                if r.key_epoch < p.epoch {
                    return broken(BreakReason::EpochRegression);
                }
            }
            None => {
                // No checkpoint: the stream must start at row 1, otherwise
                // the oldest rows were removed.
                if r.row_id != 1 {
                    return broken(BreakReason::SeqGap { expected: 1 });
                }
                if r.prev_hash.is_some() {
                    return broken(BreakReason::GenesisHasPrev);
                }
            }
        }
        if r.key_epoch < self.v.min_epoch {
            return broken(BreakReason::EpochBelowMinimum);
        }
        let payload_hash = canonical::payload_hash(&r.payload_canonical);
        if !ct_eq(payload_hash.as_bytes(), r.payload_hash.as_bytes()) {
            return broken(BreakReason::PayloadHashMismatch);
        }
        let Some(ok) = self
            .v
            .keys
            .verify_event_hash(r.key_epoch, &r.hash_input(), &r.event_hash)
        else {
            return Some(Verdict::KeyEpochUnknown {
                row_id: r.row_id,
                epoch: r.key_epoch,
            });
        };
        if !ok {
            return broken(BreakReason::EventHashMismatch);
        }
        if let Some(a) = self.v.anchors.get(&r.row_id) {
            if !ct_eq(a.event_hash.as_bytes(), r.event_hash.as_bytes())
                || a.key_epoch != r.key_epoch
            {
                return broken(BreakReason::AnchorMismatch);
            }
        }
        None
    }

    /// Finish: report the first failure, a truncation against the latest
    /// anchor beyond the last row, or `Ok`.
    pub(crate) fn finish(self) -> Verdict {
        if let Some(v) = self.done {
            return v;
        }
        let last = self.prev.as_ref().map(|p| p.row_id).unwrap_or(0);
        if let Some((_, a)) = self.v.anchors.range(last + 1..).next_back() {
            return Verdict::TruncatedSinceAnchor { anchor: a.clone() };
        }
        Verdict::Ok {
            checked: self.checked,
            last_hash: self.prev.map(|p| p.hash),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{Event, seal_at};

    const CHAIN: &str = "acct-7";

    fn event(i: u64) -> Event {
        crate::record::tests::event(CHAIN, i)
    }

    fn cid() -> ChainId {
        ChainId::new(CHAIN).unwrap()
    }

    /// Build a chain of `n` rows, switching key rings at the given row ids.
    fn chain(n: u64, rings: &[(u64, KeyRing)]) -> Vec<Record> {
        let mut out: Vec<Record> = Vec::new();
        for i in 1..=n {
            let ring = rings
                .iter()
                .rev()
                .find(|(from, _)| i >= *from)
                .map(|(_, r)| r.clone())
                .unwrap_or_default();
            let prev = out.last().map(|r| r.event_hash.clone());
            out.push(seal_at(&event(i), i, prev.as_deref(), &ring).unwrap());
        }
        out
    }

    fn run(v: &Verifier, rows: &[Record]) -> Verdict {
        v.verify(rows.iter().cloned())
    }

    fn key(b: u8) -> Vec<u8> {
        vec![b; 32]
    }

    fn ring1() -> KeyRing {
        KeyRing::new().with_key(1, key(7)).unwrap()
    }

    #[test]
    fn intact_chain_is_ok() {
        let rows = chain(5, &[(1, ring1())]);
        let v = run(&Verifier::new(cid(), ring1()), &rows);
        assert_eq!(
            v,
            Verdict::Ok {
                checked: 5,
                last_hash: Some(rows[4].event_hash.clone())
            }
        );
    }

    #[test]
    fn empty_chain_is_ok() {
        let v = run(&Verifier::new(cid(), KeyRing::new()), &[]);
        assert_eq!(
            v,
            Verdict::Ok {
                checked: 0,
                last_hash: None
            }
        );
    }

    #[test]
    fn edited_middle_payload_is_broken() {
        let mut rows = chain(5, &[(1, ring1())]);
        rows[2].payload_canonical = rows[2].payload_canonical.replace("change 3", "change X");
        let v = run(&Verifier::new(cid(), ring1()), &rows);
        assert_eq!(
            v,
            Verdict::Broken {
                row_id: 3,
                reason: BreakReason::PayloadHashMismatch
            }
        );
    }

    #[test]
    fn edited_middle_with_recomputed_payload_hash_is_broken() {
        let mut rows = chain(5, &[(1, ring1())]);
        rows[2].payload_canonical = rows[2].payload_canonical.replace("change 3", "change X");
        rows[2].payload_hash = canonical::payload_hash(&rows[2].payload_canonical);
        let v = run(&Verifier::new(cid(), ring1()), &rows);
        assert_eq!(
            v,
            Verdict::Broken {
                row_id: 3,
                reason: BreakReason::EventHashMismatch
            }
        );
    }

    #[test]
    fn edited_middle_metadata_is_broken() {
        let mut rows = chain(5, &[(1, ring1())]);
        rows[1].actor_type = "system".into();
        let v = run(&Verifier::new(cid(), ring1()), &rows);
        assert_eq!(
            v,
            Verdict::Broken {
                row_id: 2,
                reason: BreakReason::EventHashMismatch
            }
        );
    }

    #[test]
    fn epoch0_rewrite_of_one_row_breaks_the_next_link() {
        // Epoch 0 is unkeyed: an attacker can recompute the edited row's own
        // hash, but the next row still points at the old hash.
        let mut rows = chain(5, &[]);
        let mut e = event(3);
        e.payload = serde_json::json!({"i": 3, "note": "forged"});
        rows[2] = seal_at(&e, 3, Some(&rows[1].event_hash), &KeyRing::new()).unwrap();
        let v = run(&Verifier::new(cid(), KeyRing::new()), &rows);
        assert_eq!(
            v,
            Verdict::Broken {
                row_id: 4,
                reason: BreakReason::PrevHashMismatch
            }
        );
    }

    #[test]
    fn deleted_head_rows_are_broken() {
        // Regression: a stream starting after row 1 used to be accepted.
        let rows = chain(5, &[(1, ring1())]);
        let v = run(&Verifier::new(cid(), ring1()), &rows[2..]);
        assert_eq!(
            v,
            Verdict::Broken {
                row_id: 3,
                reason: BreakReason::SeqGap { expected: 1 }
            }
        );
        let mut renumbered = rows[1..].to_vec();
        for (i, r) in renumbered.iter_mut().enumerate() {
            r.row_id = i as u64 + 1;
        }
        let v = run(&Verifier::new(cid(), ring1()), &renumbered);
        assert_eq!(
            v,
            Verdict::Broken {
                row_id: 1,
                reason: BreakReason::GenesisHasPrev
            }
        );
    }

    #[test]
    fn resume_from_checkpoint() {
        let rows = chain(5, &[(1, ring1())]);
        let cp = Anchor::for_record(&rows[1]);
        let v = run(
            &Verifier::new(cid(), ring1()).resume_from(cp.clone()),
            &rows[2..],
        );
        assert_eq!(
            v,
            Verdict::Ok {
                checked: 3,
                last_hash: Some(rows[4].event_hash.clone())
            }
        );
        // A gap after the checkpoint is still caught.
        let v = run(
            &Verifier::new(cid(), ring1()).resume_from(cp.clone()),
            &rows[3..],
        );
        assert_eq!(
            v,
            Verdict::Broken {
                row_id: 4,
                reason: BreakReason::SeqGap { expected: 3 }
            }
        );
        // A checkpoint that does not match the stream is caught.
        let mut bad = cp;
        bad.event_hash = "0".repeat(64);
        let v = run(&Verifier::new(cid(), ring1()).resume_from(bad), &rows[2..]);
        assert_eq!(
            v,
            Verdict::Broken {
                row_id: 3,
                reason: BreakReason::PrevHashMismatch
            }
        );
    }

    #[test]
    fn deleted_middle_row_is_broken() {
        let mut rows = chain(5, &[(1, ring1())]);
        rows.remove(2);
        let v = run(&Verifier::new(cid(), ring1()), &rows);
        assert_eq!(
            v,
            Verdict::Broken {
                row_id: 4,
                reason: BreakReason::SeqGap { expected: 3 }
            }
        );
    }

    #[test]
    fn deleted_middle_row_with_renumbering_is_broken() {
        let mut rows = chain(5, &[(1, ring1())]);
        rows.remove(2);
        for (i, r) in rows.iter_mut().enumerate() {
            r.row_id = i as u64 + 1;
        }
        let v = run(&Verifier::new(cid(), ring1()), &rows);
        assert_eq!(
            v,
            Verdict::Broken {
                row_id: 3,
                reason: BreakReason::PrevHashMismatch
            }
        );
    }

    #[test]
    fn reordered_rows_are_broken() {
        let mut rows = chain(5, &[(1, ring1())]);
        rows.swap(1, 2);
        let v = run(&Verifier::new(cid(), ring1()), &rows);
        assert_eq!(
            v,
            Verdict::Broken {
                row_id: 3,
                reason: BreakReason::SeqGap { expected: 2 }
            }
        );
    }

    #[test]
    fn deleted_tail_without_anchor_is_not_detected() {
        // Documented limitation: without an anchor a shorter chain is valid.
        let mut rows = chain(5, &[(1, ring1())]);
        rows.truncate(3);
        let v = run(&Verifier::new(cid(), ring1()), &rows);
        assert_eq!(
            v,
            Verdict::Ok {
                checked: 3,
                last_hash: Some(rows[2].event_hash.clone())
            }
        );
    }

    #[test]
    fn deleted_tail_with_anchor_is_truncated() {
        let full = chain(5, &[(1, ring1())]);
        let anchor = Anchor::for_record(&full[3]);
        let rows = full[..3].to_vec();
        let verifier = Verifier::new(cid(), ring1())
            .with_anchors([anchor.clone()])
            .unwrap();
        assert_eq!(
            run(&verifier, &rows),
            Verdict::TruncatedSinceAnchor { anchor }
        );
    }

    #[test]
    fn anchored_row_with_other_hash_is_broken() {
        let rows = chain(5, &[(1, ring1())]);
        let mut anchor = Anchor::for_record(&rows[2]);
        anchor.event_hash = "f".repeat(64);
        let verifier = Verifier::new(cid(), ring1())
            .with_anchors([anchor])
            .unwrap();
        assert_eq!(
            run(&verifier, &rows),
            Verdict::Broken {
                row_id: 3,
                reason: BreakReason::AnchorMismatch
            }
        );
    }

    #[test]
    fn anchors_for_other_chains_are_ignored() {
        let rows = chain(3, &[]);
        let mut other = Anchor::for_record(&rows[2]);
        other.chain_id = "other".into();
        other.row_id = 99;
        let verifier = Verifier::new(cid(), KeyRing::new())
            .with_anchors([other])
            .unwrap();
        assert!(run(&verifier, &rows).is_ok());
    }

    #[test]
    fn wrong_key_is_broken() {
        let rows = chain(3, &[(1, ring1())]);
        let wrong = KeyRing::new().with_key(1, key(8)).unwrap();
        let v = run(&Verifier::new(cid(), wrong), &rows);
        assert_eq!(
            v,
            Verdict::Broken {
                row_id: 1,
                reason: BreakReason::EventHashMismatch
            }
        );
    }

    #[test]
    fn missing_key_epoch_is_reported() {
        let rows = chain(3, &[(1, ring1())]);
        let v = run(&Verifier::new(cid(), KeyRing::new()), &rows);
        assert_eq!(
            v,
            Verdict::KeyEpochUnknown {
                row_id: 1,
                epoch: 1
            }
        );
    }

    #[test]
    fn keyed_verifier_rejects_unkeyed_rewrite_by_default() {
        // Regression (review): an attacker without the key re-seals the whole
        // chain as epoch 0. A keyed verifier must not accept it.
        let forged = chain(5, &[]);
        let v = run(&Verifier::new(cid(), ring1()), &forged);
        assert_eq!(
            v,
            Verdict::Broken {
                row_id: 1,
                reason: BreakReason::EpochBelowMinimum
            }
        );
    }

    #[test]
    fn key_rotation_verifies_across_epochs() {
        let r1 = ring1();
        let r2 = ring1().with_key(2, key(9)).unwrap();
        let rows = chain(6, &[(3, r1), (5, r2.clone())]);
        let epochs: Vec<u32> = rows.iter().map(|r| r.key_epoch).collect();
        assert_eq!(epochs, vec![0, 0, 1, 1, 2, 2]);
        // A chain with a legacy epoch-0 prefix needs an explicit min_epoch(0).
        assert!(run(&Verifier::new(cid(), r2.clone()).min_epoch(0), &rows).is_ok());
        // Without the retired epoch-1 key, rows 3-4 cannot be checked.
        let only2 = KeyRing::new().with_key(2, key(9)).unwrap();
        assert_eq!(
            run(&Verifier::new(cid(), only2).min_epoch(0), &rows),
            Verdict::KeyEpochUnknown {
                row_id: 3,
                epoch: 1
            }
        );
        // By default a keyed verifier rejects the unkeyed prefix.
        assert_eq!(
            run(&Verifier::new(cid(), r2), &rows),
            Verdict::Broken {
                row_id: 1,
                reason: BreakReason::EpochBelowMinimum
            }
        );
    }

    #[test]
    fn epoch_regression_is_broken() {
        let r1 = ring1();
        let mut rows = chain(2, &[(1, r1.clone())]);
        let e = event(3);
        rows.push(seal_at(&e, 3, Some(&rows[1].event_hash), &KeyRing::new()).unwrap());
        assert_eq!(
            run(&Verifier::new(cid(), r1), &rows),
            Verdict::Broken {
                row_id: 3,
                reason: BreakReason::EpochRegression
            }
        );
    }

    #[test]
    fn foreign_chain_row_is_broken() {
        let mut rows = chain(2, &[]);
        rows[1].chain_id = "other".into();
        assert_eq!(
            run(&Verifier::new(cid(), KeyRing::new()), &rows),
            Verdict::Broken {
                row_id: 2,
                reason: BreakReason::ChainIdMismatch
            }
        );
    }

    #[test]
    fn conflicting_anchors_are_rejected() {
        let rows = chain(2, &[]);
        let a = Anchor::for_record(&rows[1]);
        let mut b = a.clone();
        b.event_hash = "e".repeat(64);
        assert!(
            Verifier::new(cid(), KeyRing::new())
                .with_anchors([a, b])
                .is_err()
        );
    }
}
