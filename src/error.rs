//! The crate's single error type.

use std::fmt;

/// What kind of failure an [`Error`] is. New kinds may be added.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// An id, event, record or argument failed validation.
    Invalid,
    /// A payload cannot be encoded in the canonical form.
    Encoding,
    /// A file or line is malformed, too large, or has an unsupported version.
    Format,
    /// Reading or writing a file failed.
    Io,
    /// A key or key specification is unusable.
    Key,
    /// A database operation failed (feature `postgres`).
    Database,
}

/// An error from tamperlog. Inspect it with [`kind`](Error::kind); the
/// message text is for humans and not stable. Underlying errors (I/O,
/// database) are available through [`std::error::Error::source`].
///
/// A broken chain is not an `Error`: it is a [`Verdict`](crate::Verdict).
pub struct Error {
    kind: ErrorKind,
    message: String,
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

impl Error {
    /// The kind of failure.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub(crate) fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Error {
            kind,
            message: message.into(),
            source: None,
        }
    }

    pub(crate) fn with_source(
        kind: ErrorKind,
        message: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Error {
            kind,
            message: message.into(),
            source: Some(Box::new(source)),
        }
    }

    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Invalid, message)
    }

    pub(crate) fn encoding(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Encoding, message)
    }

    pub(crate) fn format(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Format, message)
    }

    pub(crate) fn key(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Key, message)
    }

    #[cfg(feature = "postgres")]
    pub(crate) fn database(e: sqlx::Error) -> Self {
        Self::with_source(ErrorKind::Database, format!("database error: {e}"), e)
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Error")
            .field("kind", &self.kind)
            .field("message", &self.message)
            .finish()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::with_source(ErrorKind::Io, format!("io error: {e}"), e)
    }
}

/// Convert database results without a public `From<sqlx::Error>` impl.
#[cfg(feature = "postgres")]
pub(crate) trait DbResultExt<T> {
    fn db(self) -> Result<T, Error>;
}

#[cfg(feature = "postgres")]
impl<T> DbResultExt<T> for Result<T, sqlx::Error> {
    fn db(self) -> Result<T, Error> {
        self.map_err(Error::database)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;

    #[test]
    fn kind_message_and_source() {
        let e = Error::from(std::io::Error::other("disk gone"));
        assert_eq!(e.kind(), ErrorKind::Io);
        assert!(e.to_string().contains("disk gone"));
        assert!(e.source().is_some());
        assert_eq!(Error::invalid("x").kind(), ErrorKind::Invalid);
        assert!(Error::invalid("x").source().is_none());
    }
}
