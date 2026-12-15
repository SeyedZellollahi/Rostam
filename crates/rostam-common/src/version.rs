//! Compile-time version and build metadata.

use std::sync::OnceLock;

/// The crate version, taken from `CARGO_PKG_VERSION`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// An optional short git commit hash, set at build time via `ROSTAM_GIT_SHA`.
pub const GIT_SHA: Option<&str> = option_env!("ROSTAM_GIT_SHA");

/// An optional build timestamp, set at build time via `ROSTAM_BUILD_TIME`.
pub const BUILD_TIME: Option<&str> = option_env!("ROSTAM_BUILD_TIME");

/// A cached, pre-formatted version banner.
static BANNER: OnceLock<String> = OnceLock::new();

/// Return a single-line version banner suitable for logs and diagnostics.
///
/// Format: `Rostam v0.1.0 (abc1234, built 2025-01-15T10:30:00Z)`.
/// Missing build metadata is omitted.
#[must_use]
pub fn banner() -> &'static str {
    BANNER.get_or_init(|| {
        let mut out = format!("Rostam v{VERSION}");
        let mut meta = Vec::new();
        if let Some(sha) = GIT_SHA {
            meta.push(sha.to_string());
        }
        if let Some(ts) = BUILD_TIME {
            meta.push(format!("built {ts}"));
        }
        if !meta.is_empty() {
            out.push_str(" (");
            out.push_str(&meta.join(", "));
            out.push(')');
        }
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_non_empty() {
        assert!(!VERSION.is_empty());
    }

    #[test]
    fn banner_contains_version() {
        assert!(banner().contains(VERSION));
    }

    #[test]
    fn banner_is_cached() {
        let a = banner().as_ptr();
        let b = banner().as_ptr();
        assert_eq!(a, b);
    }
}
