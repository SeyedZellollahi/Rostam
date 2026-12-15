//! Schema migrations for the Rostam SQLite database.
//!
//! Migrations are applied sequentially, transactionally, on database open.
//! Each migration bumps the `user_version` pragma by one. A migration that
//! fails leaves the database at the previous version and returns an error.

use rusqlite::{Connection, Transaction};

use crate::errors::{Result, StorageError};

/// A single schema migration.
struct Migration {
    /// The schema version this migration upgrades to.
    version: i64,
    /// A short human-readable description.
    description: &'static str,
    /// The SQL statements to execute, in order.
    statements: &'static [&'static str],
}

/// The complete, ordered list of migrations.
///
/// Add new migrations to the **end** of this list. Never modify existing
/// migrations: they have already been applied to real user databases.
const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        description: "initial schema",
        statements: &[
            // Profiles: the core entity that represents a VPN configuration.
            r#"
            CREATE TABLE profiles (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL,
                kind TEXT NOT NULL,
                config TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            "#,
            r#"CREATE INDEX idx_profiles_kind ON profiles(kind)"#,
            r#"CREATE INDEX idx_profiles_enabled ON profiles(enabled)"#,
            // Subscriptions: URL sources for auto-updating profile groups.
            r#"
            CREATE TABLE subscriptions (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL,
                url TEXT NOT NULL,
                update_interval_secs INTEGER NOT NULL DEFAULT 21600,
                last_updated_at TEXT,
                last_error TEXT,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            "#,
            r#"CREATE INDEX idx_subscriptions_enabled ON subscriptions(enabled)"#,
            // Settings: key-value store for application preferences.
            r#"
            CREATE TABLE settings (
                key TEXT PRIMARY KEY NOT NULL,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            "#,
            // Secrets: encrypted material for sensitive data.
            r#"
            CREATE TABLE secrets (
                name TEXT PRIMARY KEY NOT NULL,
                ciphertext BLOB NOT NULL,
                nonce BLOB NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            "#,
        ],
    },
    Migration {
        version: 2,
        description: "add routing rules table",
        statements: &[
            r#"
            CREATE TABLE routing_rules (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL,
                priority INTEGER NOT NULL DEFAULT 100,
                rule_type TEXT NOT NULL,
                pattern TEXT NOT NULL,
                action TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            "#,
            r#"CREATE INDEX idx_routing_rules_priority ON routing_rules(priority, enabled)"#,
        ],
    },
];

/// The highest schema version this binary knows about.
#[must_use]
pub const fn latest_version() -> i64 {
    // The list is non-empty and sorted; we assert this in a test.
    MIGRATIONS.last().map_or(0, |m| m.version)
}

/// Apply all pending migrations to `conn`.
///
/// Returns the new schema version. If the database is already at
/// [`latest_version`], returns immediately. If the database is at a **newer**
/// version than this binary supports, returns [`StorageError::SchemaTooNew`].
pub fn apply(conn: &mut Connection) -> Result<i64> {
    let current: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    let target = latest_version();

    if current > target {
        return Err(StorageError::SchemaTooNew {
            found: current,
            supported: target,
        });
    }

    if current == target {
        return Ok(current);
    }

    for m in MIGRATIONS.iter().filter(|m| m.version > current) {
        let tx = conn.transaction()?;
        apply_one(&tx, m)?;
        tx.pragma_update(None, "user_version", m.version)?;
        tx.commit()?;
        tracing::info!(
            version = m.version,
            description = m.description,
            "applied schema migration"
        );
    }

    Ok(target)
}

fn apply_one(tx: &Transaction<'_>, m: &Migration) -> Result<()> {
    for stmt in m.statements {
        tx.execute_batch(stmt).map_err(|e| {
            StorageError::Migration(format!(
                "migration v{} ({}) failed: {e}",
                m.version, m.description
            ))
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latest_version_is_positive() {
        assert!(latest_version() >= 1);
    }

    #[test]
    fn migrations_are_strictly_increasing() {
        let versions: Vec<i64> = MIGRATIONS.iter().map(|m| m.version).collect();
        for w in versions.windows(2) {
            assert!(w[1] > w[0], "migrations not sorted: {versions:?}");
        }
    }

    #[test]
    fn migrations_have_descriptions() {
        for m in MIGRATIONS {
            assert!(!m.description.is_empty());
            assert!(!m.statements.is_empty());
        }
    }

    #[test]
    fn apply_on_fresh_db_succeeds() {
        let mut conn = Connection::open_in_memory().expect("open memory db");
        let version = apply(&mut conn).expect("migrate");
        assert_eq!(version, latest_version());
    }

    #[test]
    fn apply_is_idempotent() {
        let mut conn = Connection::open_in_memory().expect("open memory db");
        let v1 = apply(&mut conn).expect("migrate 1");
        let v2 = apply(&mut conn).expect("migrate 2");
        assert_eq!(v1, v2);
    }

    #[test]
    fn rejects_future_schema() {
        let mut conn = Connection::open_in_memory().expect("open memory db");
        conn.pragma_update(None, "user_version", 9999_i64)
            .expect("set version");
        let err = apply(&mut conn).expect_err("should reject");
        assert!(matches!(err, StorageError::SchemaTooNew { .. }));
    }

    #[test]
    fn all_tables_exist_after_migration() {
        let mut conn = Connection::open_in_memory().expect("open memory db");
        apply(&mut conn).expect("migrate");
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type='table'")
            .expect("prepare")
            .query_map([], |row| row.get(0))
            .expect("query")
            .filter_map(std::result::Result::ok)
            .collect();
        for expected in ["profiles", "subscriptions", "settings", "secrets", "routing_rules"] {
            assert!(tables.iter().any(|t| t == expected), "missing table: {expected}");
        }
    }
}
