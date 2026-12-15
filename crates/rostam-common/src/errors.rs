//! Central error type for Rostam.
//!
//! Every crate in the Rostam workspace uses [`RostamError`] as its error type.
//! This gives us a single, serializable, inspectable error taxonomy that can
//! cross FFI boundaries (see `rostam-ffi`) without losing context.

use thiserror::Error;

/// The central error type for Rostam.
///
/// Variants are grouped by subsystem so that UI layers can display
/// domain-appropriate messages and so that logs can be filtered by category.
#[derive(Debug, Error)]
pub enum RostamError {
    /// I/O failure while reading or writing a file.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// A serialization or deserialization failure.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// A configuration file is malformed or missing required fields.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// A profile with the given identifier does not exist.
    #[error("profile not found: {0}")]
    ProfileNotFound(String),

    /// A subscription could not be fetched, parsed, or validated.
    #[error("subscription error: {0}")]
    Subscription(String),

    /// The engine failed to start, stopped unexpectedly, or rejected a command.
    #[error("engine error: {0}")]
    Engine(String),

    /// A platform-specific operation failed (system proxy, service registration, …).
    #[error("platform error: {0}")]
    Platform(String),

    /// A storage operation failed.
    #[error("storage error: {0}")]
    Storage(String),

    /// A cryptographic operation failed.
    #[error("crypto error: {0}")]
    Crypto(String),

    /// A network request failed.
    #[error("network error: {0}")]
    Network(String),

    /// A parsing operation failed.
    #[error("parse error: {0}")]
    Parse(String),

    /// A feature is planned but not yet implemented.
    #[error("not implemented: {0}")]
    NotImplemented(String),

    /// An internal invariant was violated. This should be reported as a bug.
    #[error("internal error: {0}")]
    Internal(String),
}

impl RostamError {
    /// Return a stable, machine-readable category string for this error.
    ///
    /// Used by FFI consumers and telemetry to classify errors without
    /// depending on the human-readable message.
    #[must_use]
    pub const fn category(&self) -> &'static str {
        match self {
            Self::Io(_) => "io",
            Self::Serialization(_) => "serialization",
            Self::InvalidConfig(_) => "invalid_config",
            Self::ProfileNotFound(_) => "profile_not_found",
            Self::Subscription(_) => "subscription",
            Self::Engine(_) => "engine",
            Self::Platform(_) => "platform",
            Self::Storage(_) => "storage",
            Self::Crypto(_) => "crypto",
            Self::Network(_) => "network",
            Self::Parse(_) => "parse",
            Self::NotImplemented(_) => "not_implemented",
            Self::Internal(_) => "internal",
        }
    }

    /// Returns `true` if the error is likely transient and the caller may retry.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::Network(_))
    }
}

/// Convenience [`Result`] alias used throughout the Rostam workspace.
pub type Result<T> = std::result::Result<T, RostamError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_error_carries_through() {
        let raw = std::io::Error::new(std::io::ErrorKind::NotFound, "missing");
        let err: RostamError = raw.into();
        assert_eq!(err.category(), "io");
        assert!(!err.is_retryable());
    }

    #[test]
    fn network_error_is_retryable() {
        let err = RostamError::Network("timeout".into());
        assert!(err.is_retryable());
        assert_eq!(err.category(), "network");
    }

    #[test]
    fn categories_are_stable() {
        let cases = [
            (RostamError::Serialization("x".into()), "serialization"),
            (RostamError::InvalidConfig("x".into()), "invalid_config"),
            (RostamError::ProfileNotFound("x".into()), "profile_not_found"),
            (RostamError::Subscription("x".into()), "subscription"),
            (RostamError::Engine("x".into()), "engine"),
            (RostamError::Platform("x".into()), "platform"),
            (RostamError::Storage("x".into()), "storage"),
            (RostamError::Crypto("x".into()), "crypto"),
            (RostamError::Parse("x".into()), "parse"),
            (RostamError::NotImplemented("x".into()), "not_implemented"),
            (RostamError::Internal("x".into()), "internal"),
        ];
        for (err, expected) in cases {
            assert_eq!(err.category(), expected);
        }
    }
}
