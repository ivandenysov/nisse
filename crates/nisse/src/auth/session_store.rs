use async_trait::async_trait;
use chrono::Utc;
use nisse_core::Database;
use std::fmt;
use tower_sessions::session::{Id, Record};
use tower_sessions::{session_store, SessionStore};

/// `tower-sessions` `SessionStore` backed directly by `nisse.db` (`sessions` table).
///
/// Indexes `user_id` alongside the serialized session record so password resets and
/// user deletions immediately revoke every active session across all browsers.
#[derive(Clone)]
pub struct SqliteSessionStore {
    db: Database,
}

impl fmt::Debug for SqliteSessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteSessionStore").finish_non_exhaustive()
    }
}

impl SqliteSessionStore {
    pub fn new(db: Database) -> Self {
        Self { db }
    }
}

/// Extracts `user_id` from `axum-login`'s stored session data when present.
fn extract_user_id(record: &Record) -> Option<String> {
    let val = record.data.get("axum-login.data")?;
    val.get("user_id")
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

#[async_trait]
impl SessionStore for SqliteSessionStore {
    async fn create(&self, record: &mut Record) -> session_store::Result<()> {
        let mut id = record.id;
        while self
            .db
            .session_exists(&id.to_string())
            .map_err(|e| session_store::Error::Backend(e.to_string()))?
        {
            id = Id::default();
        }
        record.id = id;
        self.save(record).await
    }

    async fn save(&self, record: &Record) -> session_store::Result<()> {
        let user_id = extract_user_id(record);
        let bytes =
            serde_json::to_vec(record).map_err(|e| session_store::Error::Encode(e.to_string()))?;
        let expires_at = record.expiry_date.unix_timestamp();
        self.db
            .session_save(&record.id.to_string(), user_id.as_deref(), &bytes, expires_at)
            .map_err(|e| session_store::Error::Backend(e.to_string()))
    }

    async fn load(&self, session_id: &Id) -> session_store::Result<Option<Record>> {
        let now = Utc::now().timestamp();
        let raw = self
            .db
            .session_load(&session_id.to_string(), now)
            .map_err(|e| session_store::Error::Backend(e.to_string()))?;
        match raw {
            Some(bytes) => {
                let record: Record = serde_json::from_slice(&bytes)
                    .map_err(|e| session_store::Error::Decode(e.to_string()))?;
                Ok(Some(record))
            }
            None => Ok(None),
        }
    }

    async fn delete(&self, session_id: &Id) -> session_store::Result<()> {
        self.db
            .session_delete(&session_id.to_string())
            .map_err(|e| session_store::Error::Backend(e.to_string()))
    }
}
