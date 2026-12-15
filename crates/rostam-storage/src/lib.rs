//! # rostam-storage
//!
//! Persistent storage layer for Rostam.
//!
//! Provides a SQLite-backed store for profiles, subscriptions, routing rules,
//! and application settings, with automatic schema migrations and an
//! encrypted secrets store for sensitive material (WireGuard private keys,
//! OpenVPN credentials, etc.).
//!
//! ## Design
//!
//! - **Single writer**: All write paths go through a single connection guarded
//!   by a [`std::sync::Mutex`]. This is sufficient for Rostam's write volume
//!   (a few writes per second at most) and keeps the API simple.
//! - **Versioned migrations**: Schema migrations are applied transactionally
//!   on open, so a failed migration leaves the database unchanged.
//! - **Encrypted secrets**: Secrets are stored in a separate table encrypted
//!   with a key derived from a per-installation master key. The master key is
//!   stored in the OS keystore where available, or in a 0600 file otherwise.
//!
//! ## Example
//!
//! ```no_run
//! use rostam_storage::Storage;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let storage = Storage::open_default()?;
//! let count = storage.profile_count()?;
//! println!("{count} profiles stored");
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(clippy::all)]
#![warn(clippy::pedantic)]

pub mod crypto;
pub mod errors;
pub mod migrations;
pub mod models;
pub mod repository;

pub use errors::{Result, StorageError};
pub use repository::Storage;
