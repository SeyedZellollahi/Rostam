//! Logging bootstrap for Rostam.
//!
//! Rostam uses [`tracing`] for structured logging. This module provides a
//! single entry point — [`init`] — that configures a subscriber with:
//!
//! - environment-based filtering via `ROSTAM_LOG` (e.g. `ROSTAM_LOG=debug`)
//! - optional JSON output for machine-readable logs
//! - optional file appender for persistent logs
//!
//! Calling [`init`] more than once is safe: it is a no-op after the first call.

use std::sync::Once;
use std::path::Path;

use tracing_subscriber::filter::EnvFilter;
use tracing_subscriber::fmt;
use tracing_subscriber::prelude::*;

static INIT: Once = Once::new();

/// Log output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    /// Human-readable, pretty-printed logs (default for development).
    Pretty,
    /// Compact single-line logs (default for production).
    Compact,
    /// JSON lines (for structured log aggregation).
    Json,
}

/// Configuration for the Rostam logging subsystem.
#[derive(Debug, Clone)]
pub struct LogConfig {
    /// The filter directive (e.g. `info`, `rostam_engine=debug`).
    ///
    /// If `None`, the `ROSTAM_LOG` environment variable is consulted, and if
    /// that is unset, `info` is used as a fallback.
    pub filter: Option<String>,
    /// The output format.
    pub format: LogFormat,
    /// An optional log file path. When set, logs are also written to this file.
    pub file: Option<std::path::PathBuf>,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            filter: None,
            format: LogFormat::Compact,
            file: None,
        }
    }
}

impl LogConfig {
    /// Create a config that reads its filter from `ROSTAM_LOG`.
    #[must_use]
    pub fn from_env() -> Self {
        Self::default()
    }

    /// Set an explicit filter directive.
    #[must_use]
    pub fn with_filter(mut self, filter: impl Into<String>) -> Self {
        self.filter = Some(filter.into());
        self
    }

    /// Set the output format.
    #[must_use]
    pub const fn with_format(mut self, format: LogFormat) -> Self {
        self.format = format;
        self
    }

    /// Set the log file path.
    #[must_use]
    pub fn with_file(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.file = Some(path.into());
        self
    }

    /// Resolve the effective filter string.
    fn resolve_filter(&self) -> String {
        self.filter
            .clone()
            .or_else(|| std::env::var("ROSTAM_LOG").ok())
            .unwrap_or_else(|| "info".to_string())
    }
}

/// Initialise the global tracing subscriber.
///
/// This function is idempotent: subsequent calls after the first are ignored.
/// Call it once at the very beginning of `main` in every binary (desktop app,
/// Android entry point, CLI tools, tests).
pub fn init(config: LogConfig) {
    INIT.call_once(|| {
        let filter = EnvFilter::try_new(config.resolve_filter())
            .unwrap_or_else(|_| EnvFilter::new("info"));

        // Build the base fmt layer.
        let registry = tracing_subscriber::registry().with(filter);

        match (&config.file, config.format) {
            // File + pretty
            (Some(path), LogFormat::Pretty) => {
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                match std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                {
                    Ok(file) => {
                        let file_layer = fmt::layer()
                            .pretty()
                            .with_writer(std::sync::Mutex::new(file));
                        let stdout_layer = fmt::layer().pretty();
                        let _ = registry.with(stdout_layer).with(file_layer).try_init();
                    }
                    Err(_) => {
                        let layer = fmt::layer().pretty();
                        let _ = registry.with(layer).try_init();
                    }
                }
            }
            // Stdout only, pretty / compact / json
            (None, LogFormat::Pretty) => {
                let layer = fmt::layer().pretty();
                let _ = registry.with(layer).try_init();
            }
            (None, LogFormat::Compact) => {
                let layer = fmt::layer().compact();
                let _ = registry.with(layer).try_init();
            }
            (None, LogFormat::Json) => {
                let layer = fmt::layer().json();
                let _ = registry.with(layer).try_init();
            }
            // File + compact / json — write only to file
            (Some(path), LogFormat::Compact) | (Some(path), LogFormat::Json) => {
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if let Ok(file) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                {
                    let writer = std::sync::Mutex::new(file);
                    if matches!(config.format, LogFormat::Json) {
                        let layer = fmt::layer().json().with_writer(writer);
                        let _ = registry.with(layer).try_init();
                    } else {
                        let layer = fmt::layer().compact().with_writer(writer);
                        let _ = registry.with(layer).try_init();
                    }
                }
            }
        }
    });
}

/// Initialise logging with a default configuration suitable for tests.
///
/// Uses `warn` as the default level to keep test output readable.
pub fn init_for_tests() {
    init(LogConfig::default().with_filter("warn"));
}

/// Return the default log directory for Rostam on this platform.
///
/// Returns `None` if no suitable directory can be determined (extremely rare).
#[must_use]
pub fn default_log_dir() -> Option<std::path::PathBuf> {
    dirs::data_local_dir().map(|d| d.join("Rostam").join("logs"))
}

/// Convenience: return the default log file path for Rostam.
///
/// The file is named `rostam.log` and resides in [`default_log_dir`].
#[must_use]
pub fn default_log_file() -> Option<std::path::PathBuf> {
    default_log_dir().map(|d| d.join("rostam.log"))
}

/// Return `true` if `path` looks like a Rostam log file (by extension).
#[must_use]
pub fn is_log_file(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("log"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_has_compact_format() {
        let cfg = LogConfig::default();
        assert_eq!(cfg.format, LogFormat::Compact);
        assert!(cfg.file.is_none());
    }

    #[test]
    fn builder_methods_work() {
        let cfg = LogConfig::default()
            .with_filter("debug")
            .with_format(LogFormat::Json);
        assert_eq!(cfg.filter.as_deref(), Some("debug"));
        assert_eq!(cfg.format, LogFormat::Json);
    }

    #[test]
    fn resolve_filter_prefers_explicit() {
        let cfg = LogConfig::default().with_filter("trace");
        assert_eq!(cfg.resolve_filter(), "trace");
    }

    #[test]
    fn resolve_filter_falls_back_to_info() {
        // Save and clear the env var.
        let prev = std::env::var("ROSTAM_LOG").ok();
        std::env::remove_var("ROSTAM_LOG");
        let cfg = LogConfig::default();
        assert_eq!(cfg.resolve_filter(), "info");
        if let Some(v) = prev {
            std::env::set_var("ROSTAM_LOG", v);
        }
    }

    #[test]
    fn is_log_file_detects_extension() {
        assert!(is_log_file(Path::new("/tmp/rostam.log")));
        assert!(is_log_file(Path::new("app.LOG")));
        assert!(!is_log_file(Path::new("/tmp/rostam.txt")));
    }
}
