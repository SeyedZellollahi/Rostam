//! Core domain types shared across Rostam crates.
//!
//! These types are serializable and stable enough to cross FFI boundaries
//! (they are mirrored in Kotlin and Swift via UniFFI records).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Unique identifier for a [`crate::ProfileId`]-bearing entity.
///
/// Wraps a [`Uuid`] so that the type system prevents mixing profile IDs with
/// arbitrary UUIDs elsewhere in the codebase.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProfileId(pub Uuid);

impl ProfileId {
    /// Generate a fresh, random profile identifier.
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for ProfileId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for ProfileId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::str::FromStr for ProfileId {
    type Err = uuid::Error;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        Ok(Self(Uuid::parse_str(s)?))
    }
}

/// The connection state of the engine.
///
/// Serialized with an internal `state` tag so it's easy to pattern-match in
/// front-end code (e.g. `if (state.state === "connected") …`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ConnectionState {
    /// The engine is not running.
    Disconnected,
    /// The engine is starting up.
    Connecting,
    /// The engine is running and the active outbound is up.
    Connected,
    /// The engine encountered an error and stopped.
    Error {
        /// Human-readable error message.
        message: String,
    },
}

impl ConnectionState {
    /// Return `true` if the state is [`Self::Connected`].
    #[must_use]
    pub fn is_connected(&self) -> bool {
        matches!(self, Self::Connected)
    }

    /// Return `true` if the state is [`Self::Connecting`] or [`Self::Connected`].
    #[must_use]
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Connecting | Self::Connected)
    }
}

/// A point-in-time snapshot of traffic statistics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficSnapshot {
    /// Cumulative bytes sent since the engine started.
    pub bytes_sent: u64,
    /// Cumulative bytes received since the engine started.
    pub bytes_received: u64,
    /// Instantaneous upload rate in bytes per second.
    pub upload_rate: u64,
    /// Instantaneous download rate in bytes per second.
    pub download_rate: u64,
    /// UTC timestamp when the snapshot was taken.
    pub timestamp: DateTime<Utc>,
}

impl TrafficSnapshot {
    /// Create a snapshot with the current timestamp and zero rates.
    #[must_use]
    pub fn now(bytes_sent: u64, bytes_received: u64) -> Self {
        Self {
            bytes_sent,
            bytes_received,
            upload_rate: 0,
            download_rate: 0,
            timestamp: Utc::now(),
        }
    }
}

impl Default for TrafficSnapshot {
    fn default() -> Self {
        Self {
            bytes_sent: 0,
            bytes_received: 0,
            upload_rate: 0,
            download_rate: 0,
            timestamp: Utc::now(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_id_is_unique() {
        let a = ProfileId::new();
        let b = ProfileId::new();
        assert_ne!(a, b);
    }

    #[test]
    fn profile_id_roundtrips_through_string() {
        let id = ProfileId::new();
        let s = id.to_string();
        let parsed: ProfileId = s.parse().expect("valid uuid");
        assert_eq!(id, parsed);
    }

    #[test]
    fn connection_state_serialization_uses_tag() {
        let json = serde_json::to_string(&ConnectionState::Connected).expect("ser");
        assert_eq!(json, r#"{"state":"connected"}"#);

        let json = serde_json::to_string(&ConnectionState::Error {
            message: "boom".into(),
        })
        .expect("ser");
        assert!(json.contains(r#""state":"error""#));
        assert!(json.contains(r#""message":"boom""#));
    }

    #[test]
    fn connection_state_helpers() {
        assert!(ConnectionState::Connected.is_connected());
        assert!(!ConnectionState::Disconnected.is_connected());
        assert!(ConnectionState::Connecting.is_active());
        assert!(ConnectionState::Connected.is_active());
        assert!(!ConnectionState::Disconnected.is_active());
    }
}
