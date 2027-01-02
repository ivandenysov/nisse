use anyhow::{bail, Context, Result};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::validation::{validate_slug, validate_username};

const INIT_SQL: &str = include_str!("../migrations/001_init.sql");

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppAccess {
    Public,
    Private,
}

impl AppAccess {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Private => "private",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s {
            "public" => Self::Public,
            _ => Self::Private,
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "public" => Ok(Self::Public),
            "private" => Ok(Self::Private),
            other => bail!("invalid access '{other}' (expected 'public' or 'private')"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppRecord {
    pub slug: String,
    pub status: AppStatus,
    pub access: AppAccess,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRecord {
    pub id: String,
    pub username: String,
    pub password_hash: String,
    pub is_admin: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserSummary {
    pub id: String,
    pub username: String,
    pub is_admin: bool,
    pub active_sessions: u64,
    pub created_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthTokenKind {
    Invite,
    Reset,
}

impl AuthTokenKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Invite => "invite",
            Self::Reset => "reset",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s {
            "reset" => Self::Reset,
            _ => Self::Invite,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthTokenRecord {
    pub token_hash: String,
    pub kind: AuthTokenKind,
    pub user_id: Option<String>,
    pub is_admin: bool,
    pub expires_at: i64,
    pub created_at: i64,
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
        conn.execute_batch(INIT_SQL)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        conn.execute_batch(INIT_SQL)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Creates a new app defaulting to `private` access.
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
            "INSERT INTO apps (slug, status, access, memory_mb, cpu_millicores, created_at, updated_at)
             VALUES (?1, 'stopped', 'private', 128, 500, ?2, ?2)",
            params![slug, now],
        )?;
        Ok(AppRecord {
            slug: slug.to_string(),
            status: AppStatus::Stopped,
            access: AppAccess::Private,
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
            "SELECT slug, status, access, active_release_id, memory_mb, cpu_millicores, created_at, updated_at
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
            "SELECT slug, status, access, active_release_id, memory_mb, cpu_millicores, created_at, updated_at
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
        access: Option<AppAccess>,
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
                "SELECT slug, status, access, active_release_id, memory_mb, cpu_millicores, created_at, updated_at
                 FROM apps WHERE slug = ?1",
                params![slug],
                row_to_app,
            )
            .optional()?
            .with_context(|| format!("app '{slug}' not found"))?;

        let new_mem = memory_mb.unwrap_or(existing.memory_mb);
        let new_cpu = cpu_millicores.unwrap_or(existing.cpu_millicores);
        let new_access = access.unwrap_or(existing.access);
        conn.execute(
            "UPDATE apps SET memory_mb = ?1, cpu_millicores = ?2, access = ?3, updated_at = ?4 WHERE slug = ?5",
            params![new_mem as i64, new_cpu as i64, new_access.as_str(), now, slug],
        )?;

        Ok(AppRecord {
            memory_mb: new_mem,
            cpu_millicores: new_cpu,
            access: new_access,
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

    // -------------------------------------------------------------------------
    // Users, single-use auth tokens, sessions, and per-app access grants
    // -------------------------------------------------------------------------

    pub fn create_invite_token(
        &self,
        token_hash: &str,
        is_admin: bool,
        ttl_secs: i64,
    ) -> Result<AuthTokenRecord> {
        let now = Utc::now().timestamp();
        let expires_at = now + ttl_secs;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM auth_tokens WHERE expires_at <= ?1",
            params![now],
        )?;
        conn.execute(
            "INSERT INTO auth_tokens (token_hash, kind, user_id, is_admin, expires_at, created_at)
             VALUES (?1, 'invite', NULL, ?2, ?3, ?4)",
            params![token_hash, is_admin as i64, expires_at, now],
        )?;
        Ok(AuthTokenRecord {
            token_hash: token_hash.to_string(),
            kind: AuthTokenKind::Invite,
            user_id: None,
            is_admin,
            expires_at,
            created_at: now,
        })
    }

    /// Revokes all active sessions for `username`, clears prior reset tokens for that user,
    /// and stores a new single-use password reset token hash.
    pub fn create_reset_token(
        &self,
        username: &str,
        token_hash: &str,
        ttl_secs: i64,
    ) -> Result<(UserRecord, AuthTokenRecord)> {
        let norm = username.trim().to_ascii_lowercase();
        let now = Utc::now().timestamp();
        let expires_at = now + ttl_secs;
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;

        let user = tx
            .query_row(
                "SELECT id, username, password_hash, is_admin, created_at, updated_at
                 FROM users WHERE username = ?1",
                params![norm],
                row_to_user,
            )
            .optional()?
            .with_context(|| format!("user '{norm}' not found"))?;

        // Immediately invalidate all existing sessions & stale reset tokens for this user
        tx.execute("DELETE FROM sessions WHERE user_id = ?1", params![user.id])?;
        tx.execute(
            "DELETE FROM auth_tokens WHERE (kind = 'reset' AND user_id = ?1) OR expires_at <= ?2",
            params![user.id, now],
        )?;
        tx.execute(
            "INSERT INTO auth_tokens (token_hash, kind, user_id, is_admin, expires_at, created_at)
             VALUES (?1, 'reset', ?2, ?3, ?4, ?5)",
            params![token_hash, user.id, user.is_admin as i64, expires_at, now],
        )?;
        tx.commit()?;

        let token = AuthTokenRecord {
            token_hash: token_hash.to_string(),
            kind: AuthTokenKind::Reset,
            user_id: Some(user.id.clone()),
            is_admin: user.is_admin,
            expires_at,
            created_at: now,
        };
        Ok((user, token))
    }

    pub fn get_valid_token(
        &self,
        token_hash: &str,
        expected_kind: AuthTokenKind,
    ) -> Result<Option<AuthTokenRecord>> {
        let now = Utc::now().timestamp();
        let conn = self.conn.lock().unwrap();
        let rec = conn
            .query_row(
                "SELECT token_hash, kind, user_id, is_admin, expires_at, created_at
                 FROM auth_tokens
                 WHERE token_hash = ?1 AND kind = ?2 AND expires_at > ?3",
                params![token_hash, expected_kind.as_str(), now],
                row_to_auth_token,
            )
            .optional()?;
        Ok(rec)
    }

    /// Atomically validates & consumes an invite token and inserts the new user.
    pub fn consume_invite_and_create_user(
        &self,
        token_hash: &str,
        user_id: &str,
        raw_username: &str,
        password_hash: &str,
    ) -> Result<UserRecord> {
        let username = validate_username(raw_username)?;
        let now = Utc::now().timestamp();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;

        let token = tx
            .query_row(
                "SELECT token_hash, kind, user_id, is_admin, expires_at, created_at
                 FROM auth_tokens
                 WHERE token_hash = ?1 AND kind = 'invite' AND expires_at > ?2",
                params![token_hash, now],
                row_to_auth_token,
            )
            .optional()?
            .context("invite link is invalid or has expired")?;

        let taken: bool = tx
            .query_row(
                "SELECT 1 FROM users WHERE username = ?1",
                params![username],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if taken {
            bail!("username '{username}' is already taken");
        }

        let deleted = tx.execute(
            "DELETE FROM auth_tokens WHERE token_hash = ?1",
            params![token_hash],
        )?;
        if deleted != 1 {
            bail!("invite link has already been used");
        }

        tx.execute(
            "INSERT INTO users (id, username, password_hash, is_admin, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
            params![user_id, username, password_hash, token.is_admin as i64, now],
        )?;
        tx.commit()?;

        Ok(UserRecord {
            id: user_id.to_string(),
            username,
            password_hash: password_hash.to_string(),
            is_admin: token.is_admin,
            created_at: now,
            updated_at: now,
        })
    }

    /// Atomically consumes a password reset token, updates the user's password hash,
    /// and clears all sessions for that user.
    pub fn consume_reset_and_update_password(
        &self,
        token_hash: &str,
        new_password_hash: &str,
    ) -> Result<UserRecord> {
        let now = Utc::now().timestamp();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;

        let token = tx
            .query_row(
                "SELECT token_hash, kind, user_id, is_admin, expires_at, created_at
                 FROM auth_tokens
                 WHERE token_hash = ?1 AND kind = 'reset' AND expires_at > ?2",
                params![token_hash, now],
                row_to_auth_token,
            )
            .optional()?
            .context("password reset link is invalid or has expired")?;

        let user_id = token
            .user_id
            .context("password reset token is missing user reference")?;

        let deleted = tx.execute(
            "DELETE FROM auth_tokens WHERE token_hash = ?1",
            params![token_hash],
        )?;
        if deleted != 1 {
            bail!("password reset link has already been used");
        }

        let updated = tx.execute(
            "UPDATE users SET password_hash = ?1, updated_at = ?2 WHERE id = ?3",
            params![new_password_hash, now, user_id],
        )?;
        if updated == 0 {
            bail!("account no longer exists");
        }

        tx.execute("DELETE FROM sessions WHERE user_id = ?1", params![user_id])?;

        let user = tx.query_row(
            "SELECT id, username, password_hash, is_admin, created_at, updated_at
             FROM users WHERE id = ?1",
            params![user_id],
            row_to_user,
        )?;
        tx.commit()?;
        Ok(user)
    }

    pub fn get_user_by_id(&self, id: &str) -> Result<Option<UserRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, username, password_hash, is_admin, created_at, updated_at
             FROM users WHERE id = ?1",
            params![id],
            row_to_user,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn get_user_by_username(&self, username: &str) -> Result<Option<UserRecord>> {
        let norm = username.trim().to_ascii_lowercase();
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, username, password_hash, is_admin, created_at, updated_at
             FROM users WHERE username = ?1",
            params![norm],
            row_to_user,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn list_users(&self) -> Result<Vec<UserSummary>> {
        let now = Utc::now().timestamp();
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT u.id, u.username, u.is_admin, u.created_at,
                    (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id AND s.expires_at > ?1)
             FROM users u
             ORDER BY u.username ASC",
        )?;
        let rows = stmt
            .query_map(params![now], |r| {
                Ok(UserSummary {
                    id: r.get(0)?,
                    username: r.get(1)?,
                    is_admin: r.get::<_, i64>(2)? != 0,
                    created_at: r.get(3)?,
                    active_sessions: r.get::<_, i64>(4)? as u64,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn delete_user_by_username(&self, username: &str) -> Result<()> {
        let norm = username.trim().to_ascii_lowercase();
        let conn = self.conn.lock().unwrap();
        let affected = conn.execute("DELETE FROM users WHERE username = ?1", params![norm])?;
        if affected == 0 {
            bail!("user '{norm}' not found");
        }
        Ok(())
    }

    pub fn set_user_admin(&self, username: &str, is_admin: bool) -> Result<UserSummary> {
        let norm = username.trim().to_ascii_lowercase();
        let now = Utc::now().timestamp();
        let conn = self.conn.lock().unwrap();
        let affected = conn.execute(
            "UPDATE users SET is_admin = ?1, updated_at = ?2 WHERE username = ?3",
            params![is_admin as i64, now, norm],
        )?;
        if affected == 0 {
            bail!("user '{norm}' not found");
        }
        let summary = conn.query_row(
            "SELECT u.id, u.username, u.is_admin, u.created_at,
                    (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id AND s.expires_at > ?1)
             FROM users u WHERE u.username = ?2",
            params![now, norm],
            |r| {
                Ok(UserSummary {
                    id: r.get(0)?,
                    username: r.get(1)?,
                    is_admin: r.get::<_, i64>(2)? != 0,
                    created_at: r.get(3)?,
                    active_sessions: r.get::<_, i64>(4)? as u64,
                })
            },
        )?;
        Ok(summary)
    }

    pub fn grant_app_access(&self, slug: &str, username: &str) -> Result<()> {
        let norm = username.trim().to_ascii_lowercase();
        let now = Utc::now().timestamp();
        let conn = self.conn.lock().unwrap();

        let app_exists: bool = conn
            .query_row("SELECT 1 FROM apps WHERE slug = ?1", params![slug], |_| Ok(true))
            .optional()?
            .unwrap_or(false);
        if !app_exists {
            bail!("app '{slug}' not found");
        }

        let user_id: String = conn
            .query_row(
                "SELECT id FROM users WHERE username = ?1",
                params![norm],
                |r| r.get(0),
            )
            .optional()?
            .with_context(|| format!("user '{norm}' not found"))?;

        conn.execute(
            "INSERT OR IGNORE INTO app_access (slug, user_id, created_at) VALUES (?1, ?2, ?3)",
            params![slug, user_id, now],
        )?;
        Ok(())
    }

    pub fn revoke_app_access(&self, slug: &str, username: &str) -> Result<()> {
        let norm = username.trim().to_ascii_lowercase();
        let conn = self.conn.lock().unwrap();
        let user_id: String = conn
            .query_row(
                "SELECT id FROM users WHERE username = ?1",
                params![norm],
                |r| r.get(0),
            )
            .optional()?
            .with_context(|| format!("user '{norm}' not found"))?;

        let affected = conn.execute(
            "DELETE FROM app_access WHERE slug = ?1 AND user_id = ?2",
            params![slug, user_id],
        )?;
        if affected == 0 {
            bail!("user '{norm}' does not have an explicit access grant for '{slug}'");
        }
        Ok(())
    }

    pub fn list_app_access(&self, slug: &str) -> Result<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let app_exists: bool = conn
            .query_row("SELECT 1 FROM apps WHERE slug = ?1", params![slug], |_| Ok(true))
            .optional()?
            .unwrap_or(false);
        if !app_exists {
            bail!("app '{slug}' not found");
        }
        let mut stmt = conn.prepare(
            "SELECT u.username
             FROM app_access a
             JOIN users u ON u.id = a.user_id
             WHERE a.slug = ?1
             ORDER BY u.username ASC",
        )?;
        let rows = stmt
            .query_map(params![slug], |r| r.get(0))?
            .collect::<std::result::Result<Vec<String>, _>>()?;
        Ok(rows)
    }

    pub fn user_has_app_access(&self, user_id: &str, slug: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let granted: bool = conn
            .query_row(
                "SELECT 1 FROM app_access WHERE slug = ?1 AND user_id = ?2",
                params![slug, user_id],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        Ok(granted)
    }

    pub fn list_user_granted_slugs(&self, user_id: &str) -> Result<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT slug FROM app_access WHERE user_id = ?1")?;
        let rows = stmt
            .query_map(params![user_id], |r| r.get(0))?
            .collect::<std::result::Result<Vec<String>, _>>()?;
        Ok(rows)
    }

    // -------------------------------------------------------------------------
    // Session store backing helpers (used by tower-sessions SqliteSessionStore)
    // -------------------------------------------------------------------------

    pub fn session_exists(&self, id: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let exists: bool = conn
            .query_row("SELECT 1 FROM sessions WHERE id = ?1", params![id], |_| Ok(true))
            .optional()?
            .unwrap_or(false);
        Ok(exists)
    }

    pub fn session_save(
        &self,
        id: &str,
        user_id: Option<&str>,
        data: &[u8],
        expires_at: i64,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO sessions (id, user_id, data, expires_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
               user_id = excluded.user_id,
               data = excluded.data,
               expires_at = excluded.expires_at",
            params![id, user_id, data, expires_at],
        )?;
        Ok(())
    }

    pub fn session_load(&self, id: &str, now_ts: i64) -> Result<Option<Vec<u8>>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT data FROM sessions WHERE id = ?1 AND expires_at > ?2",
            params![id, now_ts],
            |r| r.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn session_delete(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM sessions WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn delete_sessions_for_user(&self, user_id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM sessions WHERE user_id = ?1", params![user_id])?;
        Ok(())
    }

    pub fn prune_expired_sessions(&self) -> Result<usize> {
        let now = Utc::now().timestamp();
        let conn = self.conn.lock().unwrap();
        let n = conn.execute("DELETE FROM sessions WHERE expires_at <= ?1", params![now])?;
        let _ = conn.execute(
            "DELETE FROM auth_tokens WHERE expires_at <= ?1",
            params![now],
        );
        Ok(n)
    }
}

fn row_to_app(r: &rusqlite::Row<'_>) -> rusqlite::Result<AppRecord> {
    Ok(AppRecord {
        slug: r.get(0)?,
        status: AppStatus::from_db(&r.get::<_, String>(1)?),
        access: AppAccess::from_db(&r.get::<_, String>(2)?),
        active_release_id: r.get(3)?,
        memory_mb: r.get::<_, i64>(4)? as u64,
        cpu_millicores: r.get::<_, i64>(5)? as u64,
        created_at: r.get(6)?,
        updated_at: r.get(7)?,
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

fn row_to_user(r: &rusqlite::Row<'_>) -> rusqlite::Result<UserRecord> {
    Ok(UserRecord {
        id: r.get(0)?,
        username: r.get(1)?,
        password_hash: r.get(2)?,
        is_admin: r.get::<_, i64>(3)? != 0,
        created_at: r.get(4)?,
        updated_at: r.get(5)?,
    })
}

fn row_to_auth_token(r: &rusqlite::Row<'_>) -> rusqlite::Result<AuthTokenRecord> {
    Ok(AuthTokenRecord {
        token_hash: r.get(0)?,
        kind: AuthTokenKind::from_db(&r.get::<_, String>(1)?),
        user_id: r.get(2)?,
        is_admin: r.get::<_, i64>(3)? != 0,
        expires_at: r.get(4)?,
        created_at: r.get(5)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_and_config_lifecycle_private_by_default() {
        let db = Database::open_in_memory().unwrap();
        let app = db.create_app("notes").unwrap();
        assert_eq!(app.memory_mb, 128);
        assert_eq!(app.cpu_millicores, 500);
        assert_eq!(app.status, AppStatus::Stopped);
        assert_eq!(app.access, AppAccess::Private);

        let updated = db
            .update_app_config("notes", Some(256), Some(1000), Some(AppAccess::Public))
            .unwrap();
        assert_eq!(updated.memory_mb, 256);
        assert_eq!(updated.cpu_millicores, 1000);
        assert_eq!(updated.access, AppAccess::Public);

        assert!(db.update_app_config("notes", Some(4), None, None).is_err());
        assert!(db.create_app("notes").is_err());

        assert_eq!(db.list_apps().unwrap().len(), 1);
        db.delete_app("notes").unwrap();
        assert!(db.get_app("notes").unwrap().is_none());
    }

    #[test]
    fn invite_reset_delete_and_app_access_lifecycle() {
        let db = Database::open_in_memory().unwrap();
        db.create_app("notes").unwrap();

        // Create invite token and consume once
        db.create_invite_token("hash_inv_1", false, 3600).unwrap();
        let user = db
            .consume_invite_and_create_user("hash_inv_1", "u_1", "Alice", "argon2hash_1")
            .unwrap();
        assert_eq!(user.username, "alice");
        assert!(!user.is_admin);

        // Single-use invite cannot be replayed
        assert!(db
            .consume_invite_and_create_user("hash_inv_1", "u_2", "bob", "h2")
            .is_err());

        // Active session stored
        let future = Utc::now().timestamp() + 3600;
        db.session_save("sess_1", Some(&user.id), b"blob", future)
            .unwrap();
        assert!(db.session_load("sess_1", Utc::now().timestamp()).unwrap().is_some());

        // Grant and verify access
        assert!(!db.user_has_app_access(&user.id, "notes").unwrap());
        db.grant_app_access("notes", "alice").unwrap();
        assert!(db.user_has_app_access(&user.id, "notes").unwrap());
        assert_eq!(db.list_app_access("notes").unwrap(), vec!["alice"]);

        // Password reset immediately revokes existing session
        db.create_reset_token("alice", "hash_rst_1", 3600).unwrap();
        assert!(db.session_load("sess_1", Utc::now().timestamp()).unwrap().is_none());

        let updated = db
            .consume_reset_and_update_password("hash_rst_1", "argon2hash_2")
            .unwrap();
        assert_eq!(updated.password_hash, "argon2hash_2");
        assert!(db
            .consume_reset_and_update_password("hash_rst_1", "argon2hash_3")
            .is_err());

        // Delete cascades access grants and sessions
        db.session_save("sess_2", Some(&user.id), b"blob", future)
            .unwrap();
        db.delete_user_by_username("alice").unwrap();
        assert!(db.get_user_by_username("alice").unwrap().is_none());
        assert!(db.session_load("sess_2", Utc::now().timestamp()).unwrap().is_none());
        assert!(db.list_app_access("notes").unwrap().is_empty());
    }
}
