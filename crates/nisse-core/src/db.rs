use anyhow::{bail, Context, Result};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::validation::validate_slug;

const MIGRATION_001: &str = include_str!("../migrations/001_init.sql");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppStatus {
    Stopped,
    Deploying,
    Running,
    Unhealthy,
    Crashed,
}

impl AppStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Deploying => "deploying",
            Self::Running => "running",
            Self::Unhealthy => "unhealthy",
            Self::Crashed => "crashed",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s {
            "deploying" => Self::Deploying,
            "running" => Self::Running,
            "unhealthy" => Self::Unhealthy,
            "crashed" => Self::Crashed,
            _ => Self::Stopped,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppRecord {
    pub slug: String,
    pub status: AppStatus,
    pub active_release_id: Option<String>,
    pub memory_mb: u64,
    pub cpu_millicores: u64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseRecord {
    pub id: String,
    pub slug: String,
    pub binary_sha256: String,
    pub status: String,
    pub test_log: String,
    pub pre_deploy_backup_id: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRecord {
    pub id: String,
    pub slug: String,
    pub release_id: Option<String>,
    pub trigger: String,
    pub file_path: String,
    pub size_bytes: u64,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsSample {
    pub slug: String,
    pub ts: i64,
    pub cpu_millis: u64,
    pub memory_bytes: u64,
    pub req_count: u64,
    pub req_errors: u64,
}

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
}

impl Database {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("failed to open control database '{}'", path.display()))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        conn.execute_batch(MIGRATION_001)
            .context("failed to apply 001_init.sql migration")?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        conn.execute_batch(MIGRATION_001)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn create_app(&self, slug: &str) -> Result<AppRecord> {
        validate_slug(slug)?;
        let now = Utc::now().timestamp();
        let conn = self.conn.lock().unwrap();
        let exists: bool = conn
            .query_row(
                "SELECT 1 FROM apps WHERE slug = ?1",
                params![slug],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if exists {
            bail!("app '{slug}' already exists");
        }
        conn.execute(
            "INSERT INTO apps (slug, status, memory_mb, cpu_millicores, created_at, updated_at)
             VALUES (?1, 'stopped', 128, 500, ?2, ?2)",
            params![slug, now],
        )?;
        Ok(AppRecord {
            slug: slug.to_string(),
            status: AppStatus::Stopped,
            active_release_id: None,
            memory_mb: 128,
            cpu_millicores: 500,
            created_at: now,
            updated_at: now,
        })
    }

    pub fn delete_app(&self, slug: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let affected = conn.execute("DELETE FROM apps WHERE slug = ?1", params![slug])?;
        if affected == 0 {
            bail!("app '{slug}' not found");
        }
        Ok(())
    }

    pub fn get_app(&self, slug: &str) -> Result<Option<AppRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT slug, status, active_release_id, memory_mb, cpu_millicores, created_at, updated_at
             FROM apps WHERE slug = ?1",
            params![slug],
            row_to_app,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn list_apps(&self) -> Result<Vec<AppRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT slug, status, active_release_id, memory_mb, cpu_millicores, created_at, updated_at
             FROM apps ORDER BY slug ASC",
        )?;
        let rows = stmt
            .query_map([], row_to_app)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn update_app_config(
        &self,
        slug: &str,
        memory_mb: Option<u64>,
        cpu_millicores: Option<u64>,
    ) -> Result<AppRecord> {
        if let Some(mem) = memory_mb {
            if !(16..=65536).contains(&mem) {
                bail!("memory_mb must be between 16 and 65536");
            }
        }
        if let Some(cpu) = cpu_millicores {
            if !(50..=64000).contains(&cpu) {
                bail!("cpu_millicores must be between 50 and 64000");
            }
        }
        let now = Utc::now().timestamp();
        let conn = self.conn.lock().unwrap();
        let existing = conn
            .query_row(
                "SELECT slug, status, active_release_id, memory_mb, cpu_millicores, created_at, updated_at
                 FROM apps WHERE slug = ?1",
                params![slug],
                row_to_app,
            )
            .optional()?
            .with_context(|| format!("app '{slug}' not found"))?;

        let new_mem = memory_mb.unwrap_or(existing.memory_mb);
        let new_cpu = cpu_millicores.unwrap_or(existing.cpu_millicores);
        conn.execute(
            "UPDATE apps SET memory_mb = ?1, cpu_millicores = ?2, updated_at = ?3 WHERE slug = ?4",
            params![new_mem as i64, new_cpu as i64, now, slug],
        )?;

        Ok(AppRecord {
            memory_mb: new_mem,
            cpu_millicores: new_cpu,
            updated_at: now,
            ..existing
        })
    }

    pub fn set_app_status(&self, slug: &str, status: AppStatus) -> Result<()> {
        let now = Utc::now().timestamp();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE apps SET status = ?1, updated_at = ?2 WHERE slug = ?3",
            params![status.as_str(), now, slug],
        )?;
        Ok(())
    }

    pub fn set_active_release(
        &self,
        slug: &str,
        release_id: Option<&str>,
        status: AppStatus,
    ) -> Result<()> {
        let now = Utc::now().timestamp();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE apps SET active_release_id = ?1, status = ?2, updated_at = ?3 WHERE slug = ?4",
            params![release_id, status.as_str(), now, slug],
        )?;
        Ok(())
    }

    pub fn insert_release(&self, rel: &ReleaseRecord) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO releases (id, slug, binary_sha256, status, test_log, pre_deploy_backup_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                rel.id,
                rel.slug,
                rel.binary_sha256,
                rel.status,
                rel.test_log,
                rel.pre_deploy_backup_id,
                rel.created_at
            ],
        )?;
        Ok(())
    }

    pub fn update_release_status(
        &self,
        release_id: &str,
        status: &str,
        test_log: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        if let Some(log) = test_log {
            conn.execute(
                "UPDATE releases SET status = ?1, test_log = ?2 WHERE id = ?3",
                params![status, log, release_id],
            )?;
        } else {
            conn.execute(
                "UPDATE releases SET status = ?1 WHERE id = ?2",
                params![status, release_id],
            )?;
        }
        Ok(())
    }

    pub fn get_release(&self, release_id: &str) -> Result<Option<ReleaseRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, slug, binary_sha256, status, test_log, pre_deploy_backup_id, created_at
             FROM releases WHERE id = ?1",
            params![release_id],
            row_to_release,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn list_releases(&self, slug: &str) -> Result<Vec<ReleaseRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, slug, binary_sha256, status, test_log, pre_deploy_backup_id, created_at
             FROM releases WHERE slug = ?1 ORDER BY created_at DESC",
        )?;
        let rows = stmt
            .query_map(params![slug], row_to_release)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn insert_backup(&self, backup: &BackupRecord) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO backups (id, slug, release_id, trigger, file_path, size_bytes, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                backup.id,
                backup.slug,
                backup.release_id,
                backup.trigger,
                backup.file_path,
                backup.size_bytes as i64,
                backup.created_at
            ],
        )?;
        Ok(())
    }

    pub fn get_backup(&self, backup_id: &str) -> Result<Option<BackupRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, slug, release_id, trigger, file_path, size_bytes, created_at
             FROM backups WHERE id = ?1",
            params![backup_id],
            row_to_backup,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn list_backups(&self, slug: &str) -> Result<Vec<BackupRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, slug, release_id, trigger, file_path, size_bytes, created_at
             FROM backups WHERE slug = ?1 ORDER BY created_at DESC",
        )?;
        let rows = stmt
            .query_map(params![slug], row_to_backup)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn delete_backup_record(&self, backup_id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM backups WHERE id = ?1", params![backup_id])?;
        Ok(())
    }

    pub fn insert_metrics_sample(&self, sample: &MetricsSample) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO metrics_samples (slug, ts, cpu_millis, memory_bytes, req_count, req_errors)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                sample.slug,
                sample.ts,
                sample.cpu_millis as i64,
                sample.memory_bytes as i64,
                sample.req_count as i64,
                sample.req_errors as i64,
            ],
        )?;
        // Prune samples older than 7 days
        let cutoff = sample.ts - 7 * 86_400;
        conn.execute(
            "DELETE FROM metrics_samples WHERE ts < ?1",
            params![cutoff],
        )?;
        Ok(())
    }

    pub fn latest_metrics_for_app(&self, slug: &str) -> Result<Option<MetricsSample>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT slug, ts, cpu_millis, memory_bytes, req_count, req_errors
             FROM metrics_samples WHERE slug = ?1 ORDER BY ts DESC LIMIT 1",
            params![slug],
            |r| {
                Ok(MetricsSample {
                    slug: r.get(0)?,
                    ts: r.get(1)?,
                    cpu_millis: r.get::<_, i64>(2)? as u64,
                    memory_bytes: r.get::<_, i64>(3)? as u64,
                    req_count: r.get::<_, i64>(4)? as u64,
                    req_errors: r.get::<_, i64>(5)? as u64,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }
}

fn row_to_app(r: &rusqlite::Row<'_>) -> rusqlite::Result<AppRecord> {
    Ok(AppRecord {
        slug: r.get(0)?,
        status: AppStatus::from_db(&r.get::<_, String>(1)?),
        active_release_id: r.get(2)?,
        memory_mb: r.get::<_, i64>(3)? as u64,
        cpu_millicores: r.get::<_, i64>(4)? as u64,
        created_at: r.get(5)?,
        updated_at: r.get(6)?,
    })
}

fn row_to_release(r: &rusqlite::Row<'_>) -> rusqlite::Result<ReleaseRecord> {
    Ok(ReleaseRecord {
        id: r.get(0)?,
        slug: r.get(1)?,
        binary_sha256: r.get(2)?,
        status: r.get(3)?,
        test_log: r.get(4)?,
        pre_deploy_backup_id: r.get(5)?,
        created_at: r.get(6)?,
    })
}

fn row_to_backup(r: &rusqlite::Row<'_>) -> rusqlite::Result<BackupRecord> {
    Ok(BackupRecord {
        id: r.get(0)?,
        slug: r.get(1)?,
        release_id: r.get(2)?,
        trigger: r.get(3)?,
        file_path: r.get(4)?,
        size_bytes: r.get::<_, i64>(5)? as u64,
        created_at: r.get(6)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_and_config_lifecycle() {
        let db = Database::open_in_memory().unwrap();
        let app = db.create_app("notes").unwrap();
        assert_eq!(app.memory_mb, 128);
        assert_eq!(app.cpu_millicores, 500);
        assert_eq!(app.status, AppStatus::Stopped);

        let updated = db.update_app_config("notes", Some(256), Some(1000)).unwrap();
        assert_eq!(updated.memory_mb, 256);
        assert_eq!(updated.cpu_millicores, 1000);

        // Out-of-range bounds rejected
        assert!(db.update_app_config("notes", Some(4), None).is_err());
        assert!(db.create_app("notes").is_err());

        assert_eq!(db.list_apps().unwrap().len(), 1);
        db.delete_app("notes").unwrap();
        assert!(db.get_app("notes").unwrap().is_none());
    }
}
