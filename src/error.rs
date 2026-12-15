//! Error type for operations that can fail before a verdict is reached.

use std::fmt;

/// Errors from appending, encoding, reading or storing events.
///
/// A verification result is never an `Error`: a broken chain is reported as a
/// [`Verdict`](crate::Verdict). `Error` is for inputs that cannot be processed
/// at all (invalid event, unreadable file, database failure).
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The event or record failed validation. The string lists the violations.
    Invalid(String),
    /// The payload cannot be encoded in the v1 canonical form.
    Encoding(String),
    /// A JSON or JSONL input was malformed or exceeded its limits.
    Json(String),
    /// Reading or writing a file failed.
    Io(std::io::Error),
    /// A key string could not be parsed.
    Key(String),
    /// A database operation failed (feature `postgres`).
    #[cfg(feature = "postgres")]
    Db(sqlx::Error),
    /// A retried database operation gave up.
    #[cfg(feature = "postgres")]
    RetryExhausted {
        /// How many attempts were made.
        attempts: u32,
        /// The last error seen.
        last: sqlx::Error,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Invalid(m) => write!(f, "invalid input: {m}"),
            Error::Encoding(m) => write!(f, "encoding error: {m}"),
            Error::Json(m) => write!(f, "json error: {m}"),
            Error::Io(e) => write!(f, "io error: {e}"),
            Error::Key(m) => write!(f, "key error: {m}"),
            #[cfg(feature = "postgres")]
            Error::Db(e) => write!(f, "database error: {e}"),
            #[cfg(feature = "postgres")]
            Error::RetryExhausted { attempts, last } => {
                write!(f, "database error after {attempts} attempts: {last}")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            #[cfg(feature = "postgres")]
            Error::Db(e) => Some(e),
            #[cfg(feature = "postgres")]
            Error::RetryExhausted { last, .. } => Some(last),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

#[cfg(feature = "postgres")]
impl From<sqlx::Error> for Error {
    fn from(e: sqlx::Error) -> Self {
        Error::Db(e)
    }
}
