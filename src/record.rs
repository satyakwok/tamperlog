//! The event you append and the record that is stored.

use crate::canonical;
use crate::error::Error;
use crate::keys::{KeyRing, hash_input};
use reliakit_validate::{Validate, ValidationError, Violation};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Record format version written to exports.
pub const FORMAT_VERSION: u32 = 1;

/// An event to append. Fields are validated before hashing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// The chain this event belongs to. Empty string is the default chain.
    pub chain_id: String,
    /// Dotted event type, for example `user.login`.
    pub event_type: String,
    /// Who acted, for example `user`, `system`, `agent`.
    pub actor_type: String,
    /// What was done, for example `create`.
    pub action: String,
    /// UTC time, ISO 8601 with milliseconds and `Z`: `2026-01-02T03:04:05.678Z`.
    pub event_time: String,
    /// Arbitrary JSON payload (redacted and canonicalized before hashing).
    pub payload: Value,
}

impl Event {
    /// Convenience constructor that stamps the current UTC time.
    pub fn now(
        chain_id: impl Into<String>,
        event_type: impl Into<String>,
        actor_type: impl Into<String>,
        action: impl Into<String>,
        payload: Value,
    ) -> Self {
        Event {
            chain_id: chain_id.into(),
            event_type: event_type.into(),
            actor_type: actor_type.into(),
            action: action.into(),
            event_time: iso_millis_now(),
            payload,
        }
    }
}

/// A stored, hashed row. `row_id` is the 1-based position in its chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Format version (always 1 in this release).
    pub v: u32,
    /// Chain id.
    pub chain_id: String,
    /// 1-based sequence number within the chain.
    pub row_id: u64,
    /// See [`Event::event_time`].
    pub event_time: String,
    /// See [`Event::event_type`].
    pub event_type: String,
    /// See [`Event::actor_type`].
    pub actor_type: String,
    /// See [`Event::action`].
    pub action: String,
    /// The redacted, canonical payload exactly as hashed.
    pub payload_canonical: String,
    /// `hex(SHA-256(payload_canonical))`.
    pub payload_hash: String,
    /// Event hash of the previous row, `None` for row 1.
    pub prev_hash: Option<String>,
    /// This row's event hash.
    pub event_hash: String,
    /// Key epoch used for `event_hash` (0 = unkeyed SHA-256).
    pub key_epoch: u32,
}

impl Record {
    /// The v1 hash input for this record.
    pub fn hash_input(&self) -> String {
        hash_input(
            self.prev_hash.as_deref(),
            &self.payload_hash,
            &self.event_type,
            &self.actor_type,
            &self.action,
            &self.event_time,
            &self.chain_id,
        )
    }
}

/// Seal `event` as row `row_id` after a tail with hash `prev_hash`, using the
/// ring's current epoch. This is the low-level way records are created;
/// [`Chain`](crate::Chain) and `PgStore` call it for you.
///
/// ```
/// use tamperlog::{Event, KeyRing, record::seal};
///
/// let keys = KeyRing::new().with_key(1, vec![7; 32])?;
/// let e = Event::now("orders", "order.created", "user", "create", serde_json::json!({}));
/// let first = seal(&e, 1, None, &keys)?;
/// let second = seal(&e, 2, Some(&first.event_hash), &keys)?;
/// assert_eq!(second.prev_hash.as_deref(), Some(first.event_hash.as_str()));
/// # Ok::<(), tamperlog::Error>(())
/// ```
pub fn seal(
    event: &Event,
    row_id: u64,
    prev_hash: Option<&str>,
    keys: &KeyRing,
) -> Result<Record, Error> {
    event
        .validate()
        .map_err(|e| Error::Invalid(e.to_string()))?;
    if row_id == 0 {
        return Err(Error::Invalid("row_id starts at 1".into()));
    }
    if (row_id == 1) != prev_hash.is_none() {
        return Err(Error::Invalid(
            "row 1 has no previous hash and every later row has one".into(),
        ));
    }
    let payload_canonical = canonical::canonical_payload(&event.payload)?;
    let payload_hash = canonical::payload_hash(&payload_canonical);
    let epoch = keys.current_epoch();
    let input = hash_input(
        prev_hash,
        &payload_hash,
        &event.event_type,
        &event.actor_type,
        &event.action,
        &event.event_time,
        &event.chain_id,
    );
    let event_hash = keys
        .event_hash(epoch, &input)
        .ok_or_else(|| Error::Key(format!("no key for epoch {epoch}")))?;
    Ok(Record {
        v: FORMAT_VERSION,
        chain_id: event.chain_id.clone(),
        row_id,
        event_time: event.event_time.clone(),
        event_type: event.event_type.clone(),
        actor_type: event.actor_type.clone(),
        action: event.action.clone(),
        payload_canonical,
        payload_hash,
        prev_hash: prev_hash.map(str::to_string),
        event_hash,
        key_epoch: epoch,
    })
}

/// Current UTC time in the v1 timestamp format.
pub fn iso_millis_now() -> String {
    chrono::Utc::now()
        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string()
}

// ---- validation (reliakit-validate) ------------------------------------------

fn chars_ok(s: &str, extra: &[char]) -> bool {
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() || extra.contains(&c))
}

/// Chain ids: 0 to 128 chars of `[A-Za-z0-9._:-]` (empty = default chain).
pub fn valid_chain_id(s: &str) -> bool {
    s.len() <= 128 && chars_ok(s, &['.', '_', ':', '-'])
}

/// Event types: 1 to 128 chars of `[a-z0-9._-]`, starting with a letter.
pub fn valid_event_type(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

/// Actor types and actions: 1 to 64 chars of `[a-z0-9_-]`.
pub fn valid_actor_or_action(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
}

/// Timestamps: exactly `YYYY-MM-DDTHH:MM:SS.mmmZ` and a real UTC instant.
pub fn valid_event_time(s: &str) -> bool {
    // Leap seconds (":60") are rejected: JavaScript never produces them.
    s.len() == 24
        && s.get(17..19).is_some_and(|sec| sec != "60")
        && chrono::DateTime::parse_from_rfc3339(s)
            .map(|t| {
                t.with_timezone(&chrono::Utc)
                    .format("%Y-%m-%dT%H:%M:%S%.3fZ")
                    .to_string()
                    == s
            })
            .unwrap_or(false)
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

fn common_checks(
    chain_id: &str,
    event_type: &str,
    actor_type: &str,
    action: &str,
    event_time: &str,
) -> ValidationError {
    ValidationError::empty()
        .require_field(
            valid_chain_id(chain_id),
            "chain_id",
            "must be at most 128 chars of [A-Za-z0-9._:-]",
        )
        .require_field(
            valid_event_type(event_type),
            "event_type",
            "must be 1-128 chars of [a-z0-9._-] starting with a letter",
        )
        .require_field(
            valid_actor_or_action(actor_type),
            "actor_type",
            "must be 1-64 chars of [a-z0-9_-]",
        )
        .require_field(
            valid_actor_or_action(action),
            "action",
            "must be 1-64 chars of [a-z0-9_-]",
        )
        .require_field(
            valid_event_time(event_time),
            "event_time",
            "must be UTC like 2026-01-02T03:04:05.678Z",
        )
}

impl Validate for Event {
    type Error = ValidationError;

    fn validate(&self) -> Result<(), ValidationError> {
        common_checks(
            &self.chain_id,
            &self.event_type,
            &self.actor_type,
            &self.action,
            &self.event_time,
        )
        .finish()
    }
}

impl Validate for Record {
    type Error = ValidationError;

    fn validate(&self) -> Result<(), ValidationError> {
        common_checks(
            &self.chain_id,
            &self.event_type,
            &self.actor_type,
            &self.action,
            &self.event_time,
        )
        .require(
            self.v == FORMAT_VERSION,
            Violation::with_field("v", "unsupported format version"),
        )
        .require_field(self.row_id >= 1, "row_id", "must be 1 or higher")
        .require_field(
            is_hex64(&self.payload_hash),
            "payload_hash",
            "must be 64 lowercase hex chars",
        )
        .require_field(
            is_hex64(&self.event_hash),
            "event_hash",
            "must be 64 lowercase hex chars",
        )
        .require_field(
            self.prev_hash.as_deref().is_none_or(is_hex64),
            "prev_hash",
            "must be 64 lowercase hex chars or null",
        )
        .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ev() -> Event {
        Event {
            chain_id: "acct-1".into(),
            event_type: "user.login".into(),
            actor_type: "user".into(),
            action: "create".into(),
            event_time: "2026-01-02T03:04:05.678Z".into(),
            payload: json!({"n": 1}),
        }
    }

    #[test]
    fn valid_event_passes() {
        assert!(ev().validate().is_ok());
    }

    #[test]
    fn pipe_and_bad_fields_are_rejected() {
        let mut e = ev();
        e.event_type = "a|b".into();
        e.actor_type = String::new();
        e.event_time = "2026-01-02 03:04:05".into();
        e.chain_id = "has space".into();
        let err = e.validate().unwrap_err();
        assert_eq!(err.len(), 4, "{err}");
    }

    #[test]
    fn time_must_round_trip_exactly() {
        assert!(valid_event_time("2026-06-06T12:00:03.999Z"));
        assert!(!valid_event_time("2026-06-06T12:00:03.99Z"));
        assert!(!valid_event_time("2026-02-30T12:00:03.999Z"));
        assert!(!valid_event_time("2026-06-06T12:00:03.999+00:00"));
        assert!(!valid_event_time("2016-12-31T23:59:60.000Z"));
    }

    #[test]
    fn seal_enforces_row_one_rules() {
        let keys = KeyRing::new();
        assert!(seal(&ev(), 1, None, &keys).is_ok());
        assert!(seal(&ev(), 1, Some(&"0".repeat(64)), &keys).is_err());
        assert!(seal(&ev(), 2, None, &keys).is_err());
    }
}
