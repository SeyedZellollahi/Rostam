//! # rostam-common
//!
//! Shared types, error definitions, logging utilities, and version constants
//! for the Rostam cross-platform VPN client.
//!
//! This crate is dependency-light by design: it only depends on foundational
//! crates (serde, thiserror, tracing, uuid, chrono) so that every other Rostam
//! crate can depend on it without pulling in heavy transitive dependencies.
//!
//! ## Modules
//!
//! - [`errors`] — the central [`RostamError`] type and [`Result`] alias
//! - [`types`] — domain types shared across crates (`ConnectionState`, `TrafficSnapshot`, …)
//! - [`logging`] — `tracing` subscriber bootstrap
//! - [`version`] — compile-time version and build metadata

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(clippy::all)]
#![warn(clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]

pub mod errors;
pub mod logging;
pub mod types;
pub mod version;

pub use errors::{Result, RostamError};
pub use types::{ConnectionState, ProfileId, TrafficSnapshot};
pub use version::VERSION;
