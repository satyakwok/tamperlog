//! tamperlog: an honest, tamper-evident audit log.
//!
//! Every event in a chain stores the hash of the event before it, so editing,
//! deleting or reordering a stored row breaks verification. Rows are keyed
//! (HMAC-SHA256, key epochs 1 and up) so that someone with write access to the
//! database but without the key cannot recompute a valid chain. Tip anchors,
//! written to sinks outside the database, catch tail deletion.
//!
//! The crate is explicit about what it does NOT detect; see the README.
//!
//! - [`Chain`]: an in-memory chain. `PgStore` (feature `postgres`): the same
//!   in Postgres.
//! - [`Event`]: what you append, validated through [`ChainId`],
//!   [`EventType`], [`Actor`], [`Action`] and [`EventTime`].
//! - [`Record`]: a stored row. [`Verifier`] checks a stream of them and
//!   returns a [`Verdict`].
//! - [`Anchor`], [`AnchorSink`], [`FileSink`]: tip anchors kept outside the
//!   database.
//! - [`ExportReader`]: reads chain exports, the input of `tamperlog verify`.
//! - [`ExportCheck`]: the checks of `tamperlog verify` on one export, giving
//!   a [`VerifyReport`] with its exit code and `--json` output.
//!
//! See `STABILITY.md` for what is covered by semver (hash format, file
//! formats, CLI exit codes).
//!
//! ```
//! use tamperlog::{Action, Actor, Chain, ChainId, EventType, KeyRing, Verdict};
//!
//! let keys = KeyRing::new().with_key(1, vec![7; 32])?;
//! let mut chain = Chain::new(ChainId::new("orders")?, keys);
//! let event = chain.event(EventType::new("order.created")?)
//!     .actor(Actor::new("user")?)
//!     .action(Action::new("create")?)
//!     .payload(serde_json::json!({ "id": 1 }))
//!     .build()?;
//! chain.append(&event)?;
//! assert!(matches!(chain.verify(), Verdict::Ok { checked: 1, .. }));
//! # Ok::<(), tamperlog::Error>(())
//! ```

#![forbid(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![deny(missing_docs)]

mod anchor;
#[cfg(feature = "postgres")]
mod anchorer;
mod canonical;
mod chain;
mod error;
#[cfg(feature = "postgres")]
mod health;
mod ids;
mod jsonl;
mod keys;
#[cfg(feature = "postgres")]
mod pg;
mod record;
mod report;
#[cfg(test)]
mod vectors;
mod verify;

pub use anchor::{Anchor, AnchorSink, FileSink};
pub use chain::Chain;
pub use error::{Error, ErrorKind};
pub use ids::{Action, Actor, ChainId, EventTime, EventType};
pub use jsonl::ExportReader;
pub use keys::KeyRing;
pub use record::{Event, EventBuilder, Record};
pub use report::{ExportCheck, VerifyReport};
pub use verify::{BreakReason, Verdict, Verifier};

#[cfg(feature = "postgres")]
pub use anchorer::{AnchorReport, SinkOutcome};
#[cfg(feature = "postgres")]
pub use health::{HealthComponent, HealthReport, HealthStatus};
#[cfg(feature = "postgres")]
pub use pg::{PgStore, PgStoreBuilder};
