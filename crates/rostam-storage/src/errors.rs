//! Error types for `rostam-storage`.

use thiserror::Error;

/// Errors that can occur during storage operations.
#[derive(Debug, Error)]
pub enum StorageError {
    /// A SQLite operation failed.
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),

    /// A filesystem operation failed.
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),

    /// A serialization or deserialization operation failed.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// A schema migration failed.
    #[error("migration error: {0}")]
    Migration(String),

    /// An encryption or decryption operation failed.
    #[error("crypto error: {0}")]
    Crypto(String),

    /// A requested record was not found.
    #[error("record not found: {0}")]
    NotFound(String),

    /// The database schema version is newer than this binary understands.
    #[error("schema version {found} is newer than supported version {supported}")]
    SchemaTooNew {
        /// The version found in the database.
        found: i64,
        /// The highest version this binary supports.
        supported: i64,
    },
}

impl From<StorageError> for rostam_common::RostamError {
    fn from(e: StorageError) -> Self {
        match e {
            StorageError::Io(io) => Self::Io(io),
            other => Self::Storage(other.to_string()),
        }
    }
}

/// Convenience [`Result`] alias for `rostam-storage`.
pub type Result<T> = std::result::Result<T, StorageError>;
