//! Validated identifiers. Each is checked once, on construction, with
//! reliakit-validate, so the rest of the API can trust it.

use crate::error::Error;
use reliakit_validate::ValidationError;
use std::fmt;
use std::str::FromStr;

fn check(ok: bool, field: &'static str, rule: &'static str, value: &str) -> Result<(), Error> {
    ValidationError::empty()
        .require_field(ok, field, rule)
        .finish()
        .map_err(|e| Error::invalid(format!("{e} (got {value:?})")))
}

pub(crate) fn valid_chain_id(s: &str) -> bool {
    s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
}

pub(crate) fn valid_event_type(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

pub(crate) fn valid_actor(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '@' | '-'))
}

pub(crate) fn valid_word(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
}

pub(crate) fn valid_event_time(s: &str) -> bool {
    // Leap seconds (":60") are rejected: JavaScript never produces them.
    s.len() == 24
        && s.get(17..19).is_some_and(|sec| sec != "60")
        && chrono::DateTime::parse_from_rfc3339(s)
            .map(|t| {
                t.with_timezone(&chrono::Utc)
                    .format(TIME_FORMAT)
                    .to_string()
                    == s
            })
            .unwrap_or(false)
}

const TIME_FORMAT: &str = "%Y-%m-%dT%H:%M:%S%.3fZ";

macro_rules! id_type {
    ($(#[$doc:meta])* $name:ident, $valid:path, $field:literal, $rule:literal) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            #[doc = concat!("Validate and wrap `value`: `", $rule, "`.")]
            pub fn new(value: impl Into<String>) -> Result<Self, Error> {
                let value = value.into();
                check($valid(&value), $field, $rule, &value)?;
                Ok($name(value))
            }

            /// The validated string.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = Error;
            fn from_str(s: &str) -> Result<Self, Error> {
                Self::new(s)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = Error;
            fn try_from(s: &str) -> Result<Self, Error> {
                Self::new(s)
            }
        }

        impl TryFrom<String> for $name {
            type Error = Error;
            fn try_from(s: String) -> Result<Self, Error> {
                Self::new(s)
            }
        }
    };
}

id_type!(
    /// A chain id: up to 128 chars of `[A-Za-z0-9._:-]`. Empty is allowed and
    /// names the default chain.
    ///
    /// ```
    /// use tamperlog::ChainId;
    /// assert!(ChainId::new("billing").is_ok());
    /// assert!(ChainId::new("has space").is_err());
    /// ```
    ChainId,
    valid_chain_id,
    "chain_id",
    "at most 128 chars of [A-Za-z0-9._:-]"
);

id_type!(
    /// A dotted event type such as `invoice.paid`: 1 to 128 chars of
    /// `[a-z0-9._-]`, starting with a letter.
    EventType,
    valid_event_type,
    "event_type",
    "1-128 chars of [a-z0-9._-] starting with a letter"
);

id_type!(
    /// Who acted, such as `user`, `user:42`, `svc.billing` or
    /// `ops@example.com`: 1 to 128 chars of `[A-Za-z0-9._:@-]`. `|` and
    /// whitespace are never allowed.
    ///
    /// ```
    /// use tamperlog::Actor;
    /// assert!(Actor::new("user:42").is_ok());
    /// assert!(Actor::new("ops@example.com").is_ok());
    /// assert!(Actor::new("a|b").is_err());
    /// ```
    Actor,
    valid_actor,
    "actor",
    "1-128 chars of [A-Za-z0-9._:@-]"
);

id_type!(
    /// What was done, such as `create` or `pay`: 1 to 64 chars of
    /// `[a-z0-9_-]`.
    Action,
    valid_word,
    "action",
    "1-64 chars of [a-z0-9_-]"
);

id_type!(
    /// A UTC timestamp with milliseconds, exactly `YYYY-MM-DDTHH:MM:SS.mmmZ`
    /// (what JavaScript's `toISOString` produces). Leap seconds are rejected.
    ///
    /// ```
    /// use tamperlog::EventTime;
    /// assert!(EventTime::new("2026-01-02T03:04:05.678Z").is_ok());
    /// assert!(EventTime::new("2026-01-02 03:04:05").is_err());
    /// ```
    EventTime,
    valid_event_time,
    "event_time",
    "a UTC time like 2026-01-02T03:04:05.678Z"
);

impl EventTime {
    /// The current UTC time, truncated to milliseconds.
    pub fn now() -> Self {
        EventTime(chrono::Utc::now().format(TIME_FORMAT).to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_rules() {
        assert!(ChainId::new("").is_ok());
        assert!(ChainId::new("a|b").is_err());
        assert!(EventType::new("Invoice.paid").is_err());
        assert!(EventType::new("1abc").is_err());
        assert!(Actor::new("").is_err());
        assert!(Actor::new("User:42").is_ok());
        assert!(Actor::new("first.last@example.com").is_ok());
        assert!(Actor::new("a".repeat(128)).is_ok());
        assert!(Actor::new("a".repeat(129)).is_err());
        assert!(Actor::new("a|b").is_err());
        assert!(Actor::new("a b").is_err());
        assert!(Action::new("pay|x").is_err());
        assert!(EventTime::new("2026-06-06T12:00:03.999Z").is_ok());
        assert!(EventTime::new("2026-06-06T12:00:03.99Z").is_err());
        assert!(EventTime::new("2026-02-30T12:00:03.999Z").is_err());
        assert!(EventTime::new("2016-12-31T23:59:60.000Z").is_err());
        assert!(EventTime::new(EventTime::now().as_str()).is_ok());
    }

    #[test]
    fn conversions_and_errors() {
        let c: ChainId = "orders".parse().unwrap();
        assert_eq!(c.as_str(), "orders");
        assert_eq!(c.to_string(), "orders");
        let e = Actor::try_from("bad actor").unwrap_err();
        assert_eq!(e.kind(), crate::ErrorKind::Invalid);
        assert!(e.to_string().contains("actor"), "{e}");
    }
}
