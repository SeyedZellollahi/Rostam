//! Domain models stored in the database.
//!
//! These types are serializable and (where applicable) convertible to and from
//! `rostam-core` types. The storage layer is intentionally **not** coupled to
//! `rostam-core`'s richer types — it stores flat, versioned records and lets
//! the core crate handle migration to richer types.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// The kind of a stored profile.
///
/// Determines how the `config` JSON blob is interpreted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileKind {
    /// A sing-box JSON outbound.
    SingBox,
    /// An OpenVPN `.ovpn` configuration.
    OpenVpn,
    /// A WireGuard `.conf` configuration.
    WireGuard,
    /// An AmneziaWG `.conf` configuration.
    AmneziaWg,
    /// A V2Ray / Xray URI (`vless://`, `vmess://`, …).
    Uri,
}

impl ProfileKind {
    /// Return the canonical string identifier used in the database.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::SingBox => "singbox",
            Self::OpenVpn => "openvpn",
            Self::WireGuard => "wireguard",
            Self::AmneziaWg => "amneziawg",
            Self::Uri => "uri",
        }
    }

    /// Parse a profile kind from its canonical string identifier.
    #[must_use]
    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s {
            "singbox" => Some(Self::SingBox),
            "openvpn" => Some(Self::OpenVpn),
            "wireguard" => Some(Self::WireGuard),
            "amneziawg" => Some(Self::AmneziaWg),
            "uri" => Some(Self::Uri),
            _ => None,
        }
    }
}

/// A stored profile record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileRecord {
    /// Unique identifier.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// The kind of configuration.
    pub kind: ProfileKind,
    /// The configuration payload, as a JSON string.
    pub config: String,
    /// Whether the profile is enabled.
    pub enabled: bool,
    /// When the profile was created.
    pub created_at: DateTime<Utc>,
    /// When the profile was last updated.
    pub updated_at: DateTime<Utc>,
}

/// A stored subscription record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionRecord {
    /// Unique identifier.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// The URL to fetch.
    pub url: String,
    /// How often to refresh, in seconds.
    pub update_interval_secs: i64,
    /// When the subscription was last successfully updated.
    pub last_updated_at: Option<DateTime<Utc>>,
    /// The error message from the last update attempt, if any.
    pub last_error: Option<String>,
    /// Whether the subscription is enabled.
    pub enabled: bool,
    /// When the subscription was created.
    pub created_at: DateTime<Utc>,
    /// When the subscription was last updated.
    pub updated_at: DateTime<Utc>,
}

/// The action taken by a routing rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingAction {
    /// Send traffic to the proxy.
    Proxy,
    /// Send traffic directly (bypass).
    Direct,
    /// Block traffic.
    Block,
}

impl RoutingAction {
    /// Return the canonical string identifier.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Direct => "direct",
            Self::Block => "block",
        }
    }

    /// Parse from a canonical string.
    #[must_use]
    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s {
            "proxy" => Some(Self::Proxy),
            "direct" => Some(Self::Direct),
            "block" => Some(Self::Block),
            _ => None,
        }
    }
}

/// A stored routing rule record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingRuleRecord {
    /// Unique identifier.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// Lower numbers are evaluated first.
    pub priority: i64,
    /// The type of pattern (`domain`, `ip_cidr`, `geosite`, `geoip`, `process`).
    pub rule_type: String,
    /// The pattern to match (e.g. `example.com`, `192.168.0.0/16`, `cn`).
    pub pattern: String,
    /// What to do when the rule matches.
    pub action: RoutingAction,
    /// Whether the rule is enabled.
    pub enabled: bool,
    /// When the rule was created.
    pub created_at: DateTime<Utc>,
    /// When the rule was last updated.
    pub updated_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_kind_roundtrips() {
        for k in [
            ProfileKind::SingBox,
            ProfileKind::OpenVpn,
            ProfileKind::WireGuard,
            ProfileKind::AmneziaWg,
            ProfileKind::Uri,
        ] {
            assert_eq!(ProfileKind::from_str_opt(k.as_str()), Some(k));
        }
    }

    #[test]
    fn profile_kind_rejects_unknown() {
        assert_eq!(ProfileKind::from_str_opt("nope"), None);
    }

    #[test]
    fn routing_action_roundtrips() {
        for a in [RoutingAction::Proxy, RoutingAction::Direct, RoutingAction::Block] {
            assert_eq!(RoutingAction::from_str_opt(a.as_str()), Some(a));
        }
    }
}
