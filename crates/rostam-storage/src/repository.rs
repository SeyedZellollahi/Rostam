//! High-level storage API.
//!
//! [`Storage`] owns the SQLite connection and provides typed methods for
//! reading and writing each entity. All write operations are serialized
//! through an internal mutex.

use std::path::Path;
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};

use rostam_common::ProfileId;

use crate::crypto::{KeyStore, MasterKey};
use crate::errors::{Result, StorageError};
use crate::migrations;
use crate::models::{
    ProfileKind, ProfileRecord, RoutingAction, RoutingRuleRecord, SubscriptionRecord,
};

/// The persistent store for Rostam.
///
/// Cloning `Storage` is cheap: it wraps an [`Arc`]-like `Mutex<Connection>`
/// and a master key handle. Multiple threads can call methods concurrently;
/// writes are serialized by the mutex.
pub struct Storage {
    conn: Mutex<Connection>,
    key: MasterKey,
}

impl Storage {
    /// Open (or create) the default Rostam database.
    ///
    /// The database lives at `<local data dir>/Rostam/rostam.db`. The master
    /// key is loaded from the OS keystore (or generated on first run).
    pub fn open_default() -> Result<Self> {
        let dir = dirs::data_local_dir()
            .ok_or_else(|| StorageError::Crypto("no local data directory".into()))?
            .join("Rostam");
        std::fs::create_dir_all(&dir)?;
        let db_path = dir.join("rostam.db");
        let key_store = KeyStore::open_default()?;
        let key = key_store.load_or_create()?;
        Self::open_at(&db_path, key)
    }

    /// Open (or create) a database at an explicit path with an explicit key.
    pub fn open_at(path: &Path, key: MasterKey) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut conn = Connection::open(path)?;
        // Enable WAL mode for better concurrent read performance.
        conn.pragma_update(None, "journal_mode", "WAL")?;
        // Enable foreign keys.
        conn.pragma_update(None, "foreign_keys", "ON")?;
        migrations::apply(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            key,
        })
    }

    /// Return the total number of stored profiles.
    pub fn profile_count(&self) -> Result<i64> {
        let conn = self.conn.lock().map_err(|_| {
            StorageError::Database(rusqlite::Error::InvalidQuery)
        })?;
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM profiles", [], |r| r.get(0))?;
        Ok(count)
    }

    /// Insert or update a profile.
    pub fn upsert_profile(&self, record: &ProfileRecord) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| {
            StorageError::Database(rusqlite::Error::InvalidQuery)
        })?;
        conn.execute(
            r#"
            INSERT INTO profiles (id, name, kind, config, enabled, created_at, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                kind = excluded.kind,
                config = excluded.config,
                enabled = excluded.enabled,
                updated_at = excluded.updated_at
            "#,
            params![
                record.id,
                record.name,
                record.kind.as_str(),
                record.config,
                i64::from(record.enabled),
                record.created_at.to_rfc3339(),
                record.updated_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    /// Retrieve a profile by its identifier.
    pub fn get_profile(&self, id: &str) -> Result<Option<ProfileRecord>> {
        let conn = self.conn.lock().map_err(|_| {
            StorageError::Database(rusqlite::Error::InvalidQuery)
        })?;
        let row = conn
            .query_row(
                "SELECT id, name, kind, config, enabled, created_at, updated_at \
                 FROM profiles WHERE id = ?1",
                params![id],
                row_to_profile,
            )
            .optional()?;
        Ok(row)
    }

    /// List all profiles, ordered by name.
    pub fn list_profiles(&self) -> Result<Vec<ProfileRecord>> {
        let conn = self.conn.lock().map_err(|_| {
            StorageError::Database(rusqlite::Error::InvalidQuery)
        })?;
        let mut stmt = conn.prepare(
            "SELECT id, name, kind, config, enabled, created_at, updated_at \
             FROM profiles ORDER BY name COLLATE NOCASE",
        )?;
        let rows = stmt
            .query_map([], row_to_profile)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Delete a profile by identifier. Returns `true` if a row was deleted.
    pub fn delete_profile(&self, id: &str) -> Result<bool> {
        let conn = self.conn.lock().map_err(|_| {
            StorageError::Database(rusqlite::Error::InvalidQuery)
        })?;
        let n = conn.execute("DELETE FROM profiles WHERE id = ?1", params![id])?;
        Ok(n > 0)
    }

    // ---- Subscriptions ----

    /// Insert or update a subscription.
    pub fn upsert_subscription(&self, record: &SubscriptionRecord) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| {
            StorageError::Database(rusqlite::Error::InvalidQuery)
        })?;
        conn.execute(
            r#"
            INSERT INTO subscriptions
                (id, name, url, update_interval_secs, last_updated_at, last_error,
                 enabled, created_at, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                url = excluded.url,
                update_interval_secs = excluded.update_interval_secs,
                last_updated_at = excluded.last_updated_at,
                last_error = excluded.last_error,
                enabled = excluded.enabled,
                updated_at = excluded.updated_at
            "#,
            params![
                record.id,
                record.name,
                record.url,
                record.update_interval_secs,
                record.last_updated_at.map(|d| d.to_rfc3339()),
                record.last_error,
                i64::from(record.enabled),
                record.created_at.to_rfc3339(),
                record.updated_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    /// List all subscriptions.
    pub fn list_subscriptions(&self) -> Result<Vec<SubscriptionRecord>> {
        let conn = self.conn.lock().map_err(|_| {
            StorageError::Database(rusqlite::Error::InvalidQuery)
        })?;
        let mut stmt = conn.prepare(
            "SELECT id, name, url, update_interval_secs, last_updated_at, last_error, \
             enabled, created_at, updated_at FROM subscriptions ORDER BY name",
        )?;
        let rows = stmt
            .query_map([], row_to_subscription)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    // ---- Routing rules ----

    /// Insert or update a routing rule.
    pub fn upsert_routing_rule(&self, record: &RoutingRuleRecord) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| {
            StorageError::Database(rusqlite::Error::InvalidQuery)
        })?;
        conn.execute(
            r#"
            INSERT INTO routing_rules
                (id, name, priority, rule_type, pattern, action, enabled,
                 created_at, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                priority = excluded.priority,
                rule_type = excluded.rule_type,
                pattern = excluded.pattern,
                action = excluded.action,
                enabled = excluded.enabled,
                updated_at = excluded.updated_at
            "#,
            params![
                record.id,
                record.name,
                record.priority,
                record.rule_type,
                record.pattern,
                record.action.as_str(),
                i64::from(record.enabled),
                record.created_at.to_rfc3339(),
                record.updated_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    /// List all routing rules ordered by priority.
    pub fn list_routing_rules(&self) -> Result<Vec<RoutingRuleRecord>> {
        let conn = self.conn.lock().map_err(|_| {
            StorageError::Database(rusqlite::Error::InvalidQuery)
        })?;
        let mut stmt = conn.prepare(
            "SELECT id, name, priority, rule_type, pattern, action, enabled, \
             created_at, updated_at FROM routing_rules ORDER BY priority, name",
        )?;
        let rows = stmt
            .query_map([], row_to_routing_rule)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Return a reference to the master key. Use with care.
    #[must_use]
    pub fn master_key(&self) -> &MasterKey {
        &self.key
    }
}

fn row_to_profile(row: &rusqlite::Row<'_>) -> rusqlite::Result<ProfileRecord> {
    let kind_str: String = row.get(2)?;
    let kind = ProfileKind::from_str_opt(&kind_str).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            2,
            rusqlite::types::Type::Text,
            format!("unknown profile kind: {kind_str}").into(),
        )
    })?;
    Ok(ProfileRecord {
        id: row.get(0)?,
        name: row.get(1)?,
        kind,
        config: row.get(3)?,
        enabled: row.get::<_, i64>(4)? != 0,
        created_at: parse_dt(row.get::<_, String>(5)?)?,
        updated_at: parse_dt(row.get::<_, String>(6)?)?,
    })
}

fn row_to_subscription(row: &rusqlite::Row<'_>) -> rusqlite::Result<SubscriptionRecord> {
    let last_updated: Option<String> = row.get(4)?;
    Ok(SubscriptionRecord {
        id: row.get(0)?,
        name: row.get(1)?,
        url: row.get(2)?,
        update_interval_secs: row.get(3)?,
        last_updated_at: last_updated.map(parse_dt).transpose()?,
        last_error: row.get(5)?,
        enabled: row.get::<_, i64>(6)? != 0,
        created_at: parse_dt(row.get::<_, String>(7)?)?,
        updated_at: parse_dt(row.get::<_, String>(8)?)?,
    })
}

fn row_to_routing_rule(row: &rusqlite::Row<'_>) -> rusqlite::Result<RoutingRuleRecord> {
    let action_str: String = row.get(5)?;
    let action = RoutingAction::from_str_opt(&action_str).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            5,
            rusqlite::types::Type::Text,
            format!("unknown routing action: {action_str}").into(),
        )
    })?;
    Ok(RoutingRuleRecord {
        id: row.get(0)?,
        name: row.get(1)?,
        priority: row.get(2)?,
        rule_type: row.get(3)?,
        pattern: row.get(4)?,
        action,
        enabled: row.get::<_, i64>(6)? != 0,
        created_at: parse_dt(row.get::<_, String>(7)?)?,
        updated_at: parse_dt(row.get::<_, String>(8)?)?,
    })
}

fn parse_dt(s: String) -> rusqlite::Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(&s)
        .map(|d| d.with_timezone(&Utc))
        .map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                Box::new(e),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_storage() -> Storage {
        let dir = tempfile::tempdir().expect("tmpdir");
        let key = MasterKey::generate().expect("key");
        Storage::open_at(&dir.path().join("test.db"), key).expect("open")
    }

    #[test]
    fn fresh_db_has_zero_profiles() {
        let s = temp_storage();
        assert_eq!(s.profile_count().expect("count"), 0);
    }

    #[test]
    fn profile_roundtrips() {
        let s = temp_storage();
        let id = ProfileId::new().to_string();
        let now = Utc::now();
        let rec = ProfileRecord {
            id: id.clone(),
            name: "Test".into(),
            kind: ProfileKind::SingBox,
            config: "{}".into(),
            enabled: true,
            created_at: now,
            updated_at: now,
        };
        s.upsert_profile(&rec).expect("upsert");
        let got = s.get_profile(&id).expect("get").expect("found");
        assert_eq!(got.name, "Test");
        assert_eq!(got.kind, ProfileKind::SingBox);
        assert!(got.enabled);
    }

    #[test]
    fn delete_returns_true_when_row_existed() {
        let s = temp_storage();
        let id = ProfileId::new().to_string();
        let now = Utc::now();
        s.upsert_profile(&ProfileRecord {
            id: id.clone(),
            name: "x".into(),
            kind: ProfileKind::Uri,
            config: "vless://x".into(),
            enabled: true,
            created_at: now,
            updated_at: now,
        })
        .expect("upsert");
        assert!(s.delete_profile(&id).expect("delete"));
        assert!(!s.delete_profile(&id).expect("delete missing"));
    }

    #[test]
    fn list_profiles_is_sorted() {
        let s = temp_storage();
        let now = Utc::now();
        for name in ["Zebra", "Apple", "Mango"] {
            s.upsert_profile(&ProfileRecord {
                id: ProfileId::new().to_string(),
                name: name.into(),
                kind: ProfileKind::Uri,
                config: "{}".into(),
                enabled: true,
                created_at: now,
                updated_at: now,
            })
            .expect("upsert");
        }
        let list = s.list_profiles().expect("list");
        let names: Vec<_> = list.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["Apple", "Mango", "Zebra"]);
    }
}
