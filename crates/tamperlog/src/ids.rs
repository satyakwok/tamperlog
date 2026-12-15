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

/// `YYYY-MM-DDTHH:MM:SS.mmmZ`, a real calendar date, UTC, millisecond
/// precision. Leap seconds (":60") are rejected: JavaScript never produces
/// them.
pub(crate) fn valid_event_time(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 24 {
        return false;
    }
    let shape = b.iter().enumerate().all(|(i, c)| match i {
        4 | 7 => *c == b'-',
        10 => *c == b'T',
        13 | 16 => *c == b':',
        19 => *c == b'.',
        23 => *c == b'Z',
        _ => c.is_ascii_digit(),
    });
    if !shape {
        return false;
    }
    let num = |a: usize, z: usize| {
        b[a..z]
            .iter()
            .fold(0_u32, |n, c| n * 10 + u32::from(c - b'0'))
    };
    let (year, month, day) = (num(0, 4), num(5, 7), num(8, 10));
    (1..=12).contains(&month)
        && day >= 1
        && day <= days_in_month(year, month)
        && num(11, 13) < 24
        && num(14, 16) < 60
        && num(17, 19) < 60
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Format milliseconds since the Unix epoch as an event time.
pub(crate) fn format_unix_millis(ms: u64) -> String {
    let days = ms / 86_400_000;
    let rem = ms % 86_400_000;
    // Days to civil date (proleptic Gregorian), after Howard Hinnant's
    // `civil_from_days`.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3_600_000,
        rem / 60_000 % 60,
        rem / 1000 % 60,
        rem % 1000
    )
}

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
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        EventTime(format_unix_millis(ms))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_time_calendar() {
        for ok in [
            "2024-02-29T00:00:00.000Z",
            "2000-02-29T23:59:59.999Z",
            "0000-01-01T00:00:00.000Z",
            "9999-12-31T23:59:59.999Z",
        ] {
            assert!(valid_event_time(ok), "{ok}");
        }
        for bad in [
            "2023-02-29T00:00:00.000Z",
            "1900-02-29T00:00:00.000Z",
            "2026-04-31T00:00:00.000Z",
            "2026-13-01T00:00:00.000Z",
            "2026-00-01T00:00:00.000Z",
            "2026-01-00T00:00:00.000Z",
            "2026-01-01T24:00:00.000Z",
            "2026-01-01T00:60:00.000Z",
            "2026-06-30T23:59:60.000Z",
            "2026-01-01T00:00:00.000+",
            "2026-01-01 00:00:00.000Z",
            "2026-01-01T00:00:00.00Z",
        ] {
            assert!(!valid_event_time(bad), "{bad}");
        }
        assert_eq!(format_unix_millis(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_unix_millis(951_782_400_123),
            "2000-02-29T00:00:00.123Z"
        );
        assert_eq!(
            format_unix_millis(1_798_761_599_999),
            "2026-12-31T23:59:59.999Z"
        );
        assert!(valid_event_time(EventTime::now().as_str()));
    }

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
