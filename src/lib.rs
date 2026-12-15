//! tamperlog: an honest, tamper-evident audit log.
//!
//! Every event in a chain stores the hash of the event before it, so editing,
//! deleting or reordering a stored row breaks verification. Rows can be keyed
//! (HMAC-SHA256, key epochs 1 and up) so that someone with write access to the
//! database but without the key cannot recompute a valid chain. Tip anchors,
//! written to sinks outside the database, catch tail deletion.
//!
//! The crate is explicit about what it does NOT detect; see the README.
//!
//! Layout:
//! - [`Chain`]: high-level in-memory chain that tracks row ids and hashes.
//! - [`record`]: the event you append, the stored [`Record`] and low-level `seal`.
//! - [`canonical`]: the v1 canonical encoding (documented byte format).
//! - [`keys`]: key epochs and the event hash (SHA-256 for epoch 0, HMAC-SHA256 after).
//! - [`verify`]: streaming verification returning a precise [`Verdict`].
//! - [`anchor`]: tip anchors, the [`AnchorSink`] trait and [`FileSink`].
//! - [`jsonl`]: bounded JSONL import and export.
//! - `anchorer` (feature `anchorer`): circuit-broken, time-bounded anchoring.
//! - `pg` (feature `postgres`): Postgres storage.

//! ```
//! use tamperlog::{Chain, KeyRing, Verdict};
//!
//! let mut chain = Chain::new("orders", KeyRing::new().with_key(1, vec![7; 32])?);
//! chain.record("order.created", "user", "create", serde_json::json!({ "id": 1 }))?;
//! assert!(matches!(chain.verify(), Verdict::Ok { checked: 1, .. }));
//! # Ok::<(), tamperlog::Error>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod anchor;
#[cfg(feature = "anchorer")]
pub mod anchorer;
pub mod canonical;
pub mod chain;
pub mod error;
pub mod jsonl;
pub mod keys;
#[cfg(feature = "postgres")]
pub mod pg;
pub mod record;
pub mod verify;

pub use anchor::{Anchor, AnchorSink, FileSink};
pub use chain::Chain;
pub use error::Error;
pub use keys::KeyRing;
pub use record::{Event, Record};
pub use verify::{BreakReason, Verdict, Verifier};
