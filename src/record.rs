//! Events (what you append) and records (what is stored).

use crate::canonical;
use crate::error::Error;
use crate::ids::{
    Action, Actor, ChainId, EventTime, EventType, valid_actor, valid_chain_id, valid_event_time,
    valid_event_type, valid_word,
};
use crate::keys::{KeyRing, hash_input};
use reliakit_validate::{ValidationError, Violation};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Record format version (the `v` field of every stored row).
pub(crate) const FORMAT_VERSION: u32 = 1;

/// An event to append. Build one with [`Event::builder`] or
/// [`Chain::event`](crate::Chain::event).
///
/// ```
/// use tamperlog::{Action, Actor, ChainId, Event, EventType};
///
/// let event = Event::builder(ChainId::new("billing")?, EventType::new("invoice.paid")?)
///     .actor(Actor::new("user")?)
///     .action(Action::new("pay")?)
///     .payload(serde_json::json!({ "invoice": 42 }))
///     .build()?;
/// assert_eq!(event.chain_id().as_str(), "billing");
/// # Ok::<(), tamperlog::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub(crate) chain_id: ChainId,
    pub(crate) event_type: EventType,
    pub(crate) actor: Actor,
    pub(crate) action: Action,
    pub(crate) time: EventTime,
    pub(crate) payload: Value,
    pub(crate) redact: bool,
}

impl Event {
    /// Start building an event. Actor and action are required; the time
    /// defaults to now and the payload to `{}`.
    pub fn builder(chain_id: ChainId, event_type: EventType) -> EventBuilder {
        EventBuilder {
            chain_id,
            event_type,
            actor: None,
            action: None,
            time: None,
            payload: Ok(Value::Object(serde_json::Map::new())),
            redact: false,
        }
    }

    /// The chain this event belongs to.
    pub fn chain_id(&self) -> &ChainId {
        &self.chain_id
    }

    /// The event type.
    pub fn event_type(&self) -> &EventType {
        &self.event_type
    }

    /// Who acted.
    pub fn actor(&self) -> &Actor {
        &self.actor
    }

    /// What was done.
    pub fn action(&self) -> &Action {
        &self.action
    }

    /// When it happened.
    pub fn time(&self) -> &EventTime {
        &self.time
    }
}

/// Builder for [`Event`].
#[derive(Debug, Clone)]
#[must_use]
pub struct EventBuilder {
    chain_id: ChainId,
    event_type: EventType,
    actor: Option<Actor>,
    action: Option<Action>,
    time: Option<EventTime>,
    payload: Result<Value, String>,
    redact: bool,
}

impl EventBuilder {
    /// Who acted (required).
    pub fn actor(mut self, actor: Actor) -> Self {
        self.actor = Some(actor);
        self
    }

    /// What was done (required).
    pub fn action(mut self, action: Action) -> Self {
        self.action = Some(action);
        self
    }

    /// When it happened (default: now).
    pub fn time(mut self, time: EventTime) -> Self {
        self.time = Some(time);
        self
    }

    /// The payload: any value that serializes to JSON. It is stored exactly
    /// as given (canonicalized, see the README's payload rules). Floats are
    /// not allowed.
    pub fn payload(mut self, payload: impl Serialize) -> Self {
        self.payload = serde_json::to_value(payload).map_err(|e| e.to_string());
        self
    }

    /// Opt in to secret redaction before the payload is stored (feature
    /// `redact`). Applies the v1 rules of the original TypeScript writer:
    /// an object member whose key contains `api_key`, `secret`, `token`,
    /// `password`, `authorization`, `bearer`, `cookie`, `private_key`,
    /// `mnemonic` or `seed_phrase` (any case), and any string containing an
    /// `sk-` key, a bot token or a PEM private key header, becomes
    /// `"[REDACTED]"`.
    ///
    /// The rules match inside words, so harmless values such as
    /// `tokens_used` or `cookie_consent` are hidden too. Redaction is a writer
    /// policy: verification never re-applies it. It is best effort, not a
    /// guarantee that no secret is stored.
    #[cfg(feature = "redact")]
    pub fn redact_secrets(mut self) -> Self {
        self.redact = true;
        self
    }

    /// Finish. Fails if actor or action is missing, or the payload did not
    /// serialize.
    pub fn build(self) -> Result<Event, Error> {
        let actor = self
            .actor
            .ok_or_else(|| Error::invalid("event needs an actor"))?;
        let action = self
            .action
            .ok_or_else(|| Error::invalid("event needs an action"))?;
        let payload = self
            .payload
            .map_err(|e| Error::encoding(format!("payload does not serialize: {e}")))?;
        Ok(Event {
            chain_id: self.chain_id,
            event_type: self.event_type,
            actor,
            action,
            time: self.time.unwrap_or_else(EventTime::now),
            payload,
            redact: self.redact,
        })
    }
}

/// A stored, hashed row. Records read from files are untrusted until a
/// [`Verifier`](crate::Verifier) has checked them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub(crate) chain_id: String,
    pub(crate) row_id: u64,
    pub(crate) event_time: String,
    pub(crate) event_type: String,
    pub(crate) actor_type: String,
    pub(crate) action: String,
    pub(crate) payload_canonical: String,
    pub(crate) payload_hash: String,
    pub(crate) prev_hash: Option<String>,
    pub(crate) event_hash: String,
    pub(crate) key_epoch: u32,
}

impl Record {
    /// Seal `event` as the row after `after` (or as row 1), using the ring's
    /// current key epoch. This is the low-level building block;
    /// [`Chain`](crate::Chain) and `PgStore` call it for you.
    ///
    /// ```
    /// use tamperlog::{Action, Actor, ChainId, Event, EventType, KeyRing, Record};
    ///
    /// let keys = KeyRing::new().with_key(1, vec![7; 32])?;
    /// let e = Event::builder(ChainId::new("orders")?, EventType::new("order.created")?)
    ///     .actor(Actor::new("user")?)
    ///     .action(Action::new("create")?)
    ///     .build()?;
    /// let first = Record::seal(&e, None, &keys)?;
    /// let second = Record::seal(&e, Some(&first), &keys)?;
    /// assert_eq!(second.prev_hash(), Some(first.event_hash()));
    /// # Ok::<(), tamperlog::Error>(())
    /// ```
    pub fn seal(event: &Event, after: Option<&Record>, keys: &KeyRing) -> Result<Record, Error> {
        if let Some(prev) = after {
            if prev.chain_id != event.chain_id.as_str() {
                return Err(Error::invalid(
                    "event and previous row are on different chains",
                ));
            }
        }
        let row_id = after.map_or(1, |p| p.row_id + 1);
        seal_at(event, row_id, after.map(|p| p.event_hash.as_str()), keys)
    }

    /// The chain id, as stored.
    pub fn chain_id(&self) -> &str {
        &self.chain_id
    }

    /// 1-based position in the chain.
    pub fn row_id(&self) -> u64 {
        self.row_id
    }

    /// Event time, as stored.
    pub fn event_time(&self) -> &str {
        &self.event_time
    }

    /// Event type, as stored.
    pub fn event_type(&self) -> &str {
        &self.event_type
    }

    /// Actor, as stored.
    pub fn actor(&self) -> &str {
        &self.actor_type
    }

    /// Action, as stored.
    pub fn action(&self) -> &str {
        &self.action
    }

    /// The canonical payload JSON exactly as hashed (redacted only if the
    /// writer opted in).
    pub fn payload_json(&self) -> &str {
        &self.payload_canonical
    }

    /// `hex(SHA-256(payload_json))`.
    pub fn payload_hash(&self) -> &str {
        &self.payload_hash
    }

    /// The previous row's event hash; `None` for row 1.
    pub fn prev_hash(&self) -> Option<&str> {
        self.prev_hash.as_deref()
    }

    /// This row's event hash.
    pub fn event_hash(&self) -> &str {
        &self.event_hash
    }

    /// Key epoch of `event_hash` (0 = legacy unkeyed SHA-256).
    pub fn key_epoch(&self) -> u32 {
        self.key_epoch
    }

    /// This record as one line of the export format (`tamperlog.export`
    /// version 1), without a trailing newline. Store it anywhere, and read it
    /// back with [`from_json`](Self::from_json).
    ///
    /// ```
    /// use tamperlog::{Action, Actor, ChainId, Event, EventType, KeyRing, Record};
    ///
    /// let keys = KeyRing::new().with_key(1, vec![7; 32])?;
    /// let e = Event::builder(ChainId::new("orders")?, EventType::new("order.created")?)
    ///     .actor(Actor::new("user")?)
    ///     .action(Action::new("create")?)
    ///     .build()?;
    /// let rec = Record::seal(&e, None, &keys)?;
    /// let line = rec.to_json();
    /// assert_eq!(Record::from_json(&line)?, rec);
    /// # Ok::<(), tamperlog::Error>(())
    /// ```
    pub fn to_json(&self) -> String {
        serde_json::to_string(&RecordWire::from(self)).expect("a record always serializes")
    }

    /// Parse one record line written by [`to_json`](Self::to_json) or found
    /// in an export. The same limits as [`ExportReader`](crate::ExportReader)
    /// apply (line size, depth, string sizes), unknown fields are rejected and
    /// the `v` field must be 1.
    ///
    /// The result is untrusted: it only has the right shape. Check it with a
    /// [`Verifier`](crate::Verifier) before relying on it.
    pub fn from_json(line: &str) -> Result<Record, Error> {
        crate::jsonl::parse_one_line::<RecordWire>(line.as_bytes(), "record")
            .and_then(Record::try_from)
    }

    pub(crate) fn hash_input(&self) -> String {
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

    /// Structural checks on a stored record (not the hashes).
    pub(crate) fn check_fields(&self) -> Result<(), String> {
        ValidationError::empty()
            .require_field(valid_chain_id(&self.chain_id), "chain_id", "invalid")
            .require_field(valid_event_type(&self.event_type), "event_type", "invalid")
            .require_field(valid_actor(&self.actor_type), "actor_type", "invalid")
            .require_field(valid_word(&self.action), "action", "invalid")
            .require_field(valid_event_time(&self.event_time), "event_time", "invalid")
            .require_field(self.row_id >= 1, "row_id", "must be 1 or higher")
            .require(
                is_hex64(&self.payload_hash),
                Violation::with_field("payload_hash", "must be 64 lowercase hex chars"),
            )
            .require(
                is_hex64(&self.event_hash),
                Violation::with_field("event_hash", "must be 64 lowercase hex chars"),
            )
            .require(
                self.prev_hash.as_deref().is_none_or(is_hex64),
                Violation::with_field("prev_hash", "must be 64 lowercase hex chars or null"),
            )
            .finish()
            .map_err(|e| e.to_string())
    }
}

/// Seal at an explicit position. Crate-internal: the public path is
/// [`Record::seal`], which cannot be given an inconsistent position.
pub(crate) fn seal_at(
    event: &Event,
    row_id: u64,
    prev_hash: Option<&str>,
    keys: &KeyRing,
) -> Result<Record, Error> {
    if row_id == 0 || (row_id == 1) != prev_hash.is_none() {
        return Err(Error::invalid(
            "row 1 has no previous hash and every later row has one",
        ));
    }
    let payload_canonical = canonical::canonical_payload(&event.payload, event.redact)?;
    let payload_hash = canonical::payload_hash(&payload_canonical);
    let epoch = keys.current_epoch();
    let input = hash_input(
        prev_hash,
        &payload_hash,
        event.event_type.as_str(),
        event.actor.as_str(),
        event.action.as_str(),
        event.time.as_str(),
        event.chain_id.as_str(),
    );
    let event_hash = keys
        .event_hash(epoch, &input)
        .ok_or_else(|| Error::key(format!("no key for epoch {epoch}")))?;
    Ok(Record {
        chain_id: event.chain_id.as_str().to_string(),
        row_id,
        event_time: event.time.as_str().to_string(),
        event_type: event.event_type.as_str().to_string(),
        actor_type: event.actor.as_str().to_string(),
        action: event.action.as_str().to_string(),
        payload_canonical,
        payload_hash,
        prev_hash: prev_hash.map(str::to_string),
        event_hash,
        key_epoch: epoch,
    })
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

/// The JSON shape of one record line in an export (format v1). Field names
/// are part of the stable export format.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecordWire {
    v: u32,
    chain_id: String,
    row_id: u64,
    event_time: String,
    event_type: String,
    actor_type: String,
    action: String,
    payload_canonical: String,
    payload_hash: String,
    prev_hash: Option<String>,
    event_hash: String,
    key_epoch: u32,
}

impl From<&Record> for RecordWire {
    fn from(r: &Record) -> Self {
        RecordWire {
            v: FORMAT_VERSION,
            chain_id: r.chain_id.clone(),
            row_id: r.row_id,
            event_time: r.event_time.clone(),
            event_type: r.event_type.clone(),
            actor_type: r.actor_type.clone(),
            action: r.action.clone(),
            payload_canonical: r.payload_canonical.clone(),
            payload_hash: r.payload_hash.clone(),
            prev_hash: r.prev_hash.clone(),
            event_hash: r.event_hash.clone(),
            key_epoch: r.key_epoch,
        }
    }
}

impl TryFrom<RecordWire> for Record {
    type Error = Error;

    fn try_from(w: RecordWire) -> Result<Self, Error> {
        if w.v != FORMAT_VERSION {
            return Err(Error::format(format!(
                "record format version {} is not supported (this build reads {FORMAT_VERSION})",
                w.v
            )));
        }
        Ok(Record {
            chain_id: w.chain_id,
            row_id: w.row_id,
            event_time: w.event_time,
            event_type: w.event_type,
            actor_type: w.actor_type,
            action: w.action,
            payload_canonical: w.payload_canonical,
            payload_hash: w.payload_hash,
            prev_hash: w.prev_hash,
            event_hash: w.event_hash,
            key_epoch: w.key_epoch,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    /// Test helper: an event with fixed fields.
    pub(crate) fn event(chain: &str, i: u64) -> Event {
        Event::builder(
            ChainId::new(chain).unwrap(),
            EventType::new("doc.update").unwrap(),
        )
        .actor(Actor::new("user").unwrap())
        .action(Action::new("update").unwrap())
        .time(EventTime::new(format!("2026-03-01T10:00:{:02}.000Z", i % 60)).unwrap())
        .payload(json!({ "i": i, "note": format!("change {i}") }))
        .build()
        .unwrap()
    }

    #[test]
    fn builder_requires_actor_and_action() {
        let b = Event::builder(ChainId::new("c").unwrap(), EventType::new("a.b").unwrap());
        assert!(b.clone().build().is_err());
        assert!(b.clone().actor(Actor::new("u").unwrap()).build().is_err());
        let e = b
            .actor(Actor::new("u").unwrap())
            .action(Action::new("x").unwrap())
            .build()
            .unwrap();
        assert_eq!(e.payload, json!({}));
    }

    #[test]
    fn floats_fail_at_seal_time() {
        let e = Event::builder(ChainId::new("c").unwrap(), EventType::new("a.b").unwrap())
            .actor(Actor::new("u").unwrap())
            .action(Action::new("x").unwrap())
            .payload(json!({ "f": 1.5 }))
            .build()
            .unwrap();
        assert!(Record::seal(&e, None, &KeyRing::new()).is_err());
    }

    #[test]
    fn seal_positions() {
        let keys = KeyRing::new();
        let first = Record::seal(&event("c", 1), None, &keys).unwrap();
        assert_eq!(first.row_id(), 1);
        let second = Record::seal(&event("c", 2), Some(&first), &keys).unwrap();
        assert_eq!(second.row_id(), 2);
        assert!(Record::seal(&event("other", 3), Some(&second), &keys).is_err());
        assert!(seal_at(&event("c", 1), 1, Some(&"0".repeat(64)), &keys).is_err());
        assert!(seal_at(&event("c", 1), 2, None, &keys).is_err());
    }

    #[test]
    fn json_line_round_trip_and_rejections() {
        let keys = KeyRing::new().with_key(1, vec![3; 32]).unwrap();
        let r = Record::seal(&event("c", 1), None, &keys).unwrap();
        let line = r.to_json();
        assert!(!line.contains('\n'));
        assert_eq!(Record::from_json(&line).unwrap(), r);
        assert_eq!(Record::from_json(&format!("\n{line}\n\n")).unwrap(), r);
        let kind = |s: &str| Record::from_json(s).unwrap_err().kind();
        assert_eq!(kind(""), crate::ErrorKind::Format);
        assert_eq!(kind(&format!("{line}\n{line}")), crate::ErrorKind::Format);
        assert_eq!(
            kind(&line.replace("\"v\":1", "\"v\":2")),
            crate::ErrorKind::Format
        );
        assert_eq!(
            kind(&line.replace("\"v\":1", "\"v\":1,\"extra\":0")),
            crate::ErrorKind::Format
        );
        let deep = format!("{}{}", "[".repeat(50), "]".repeat(50));
        assert_eq!(kind(&deep), crate::ErrorKind::Format);
        let big = line.replace(
            "\"chain_id\":\"c\"",
            &format!("\"chain_id\":\"{}\"", "a".repeat(5 << 20)),
        );
        assert_eq!(kind(&big), crate::ErrorKind::Format);
    }

    #[test]
    fn wire_round_trip_and_version_check() {
        let r = Record::seal(&event("c", 1), None, &KeyRing::new()).unwrap();
        let json = serde_json::to_string(&RecordWire::from(&r)).unwrap();
        let back: RecordWire = serde_json::from_str(&json).unwrap();
        assert_eq!(Record::try_from(back).unwrap(), r);
        let v2 = json.replace("\"v\":1", "\"v\":2");
        let w: RecordWire = serde_json::from_str(&v2).unwrap();
        assert_eq!(
            Record::try_from(w).unwrap_err().kind(),
            crate::ErrorKind::Format
        );
    }
}
