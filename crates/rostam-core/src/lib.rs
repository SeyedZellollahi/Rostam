//! # rostam-core
//!
//! The business-logic heart of Rostam: profile model, routing engine,
//! subscription manager, and engine abstraction.
//!
//! This crate is **UI-agnostic** and **platform-agnostic**. It depends only
//! on `rostam-common`, `rostam-storage`, and foundational crates. The desktop
//! app, Android shell, and CLI tools all consume `rostam-core` through the
//! same public API.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(clippy::all)]
#![warn(clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]

pub mod engine;
pub mod errors;
pub mod profile;
pub mod routing;
pub mod subscription;

pub use engine::{EngineConfig, EngineHandle, EngineKind, EngineStatus};
pub use errors::{CoreError, Result};
pub use profile::{Outbound, Profile, ProfileKind, Protocol};
pub use routing::{RoutingAction, RoutingEngine, RoutingRule};
pub use subscription::Subscription;
