use serde::{Deserialize, Serialize};

use crate::db::{AppAccess, AppRecord, BackupRecord, MetricsSample, ReleaseRecord, UserSummary};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Status,
    ListApps,
    CreateApp {
        slug: String,
    },
    DeleteApp {
        slug: String,
    },
    GetConfig {
        slug: String,
    },
    SetConfig {
        slug: String,
        memory_mb: Option<u64>,
        cpu_millicores: Option<u64>,
        access: Option<AppAccess>,
    },
    Deploy {
        slug: String,
        binary_path: String,
    },
    Start {
        slug: String,
    },
    Stop {
        slug: String,
    },
    Restart {
        slug: String,
    },
    ListReleases {
        slug: String,
    },
    Rollback {
        slug: String,
        release_id: Option<String>,
        restore_data: bool,
    },
    BackupCreate {
        slug: String,
    },
    BackupList {
        slug: String,
    },
    BackupRestore {
        slug: String,
        backup_id: String,
    },
    UserCreate {
        admin: bool,
    },
    UserResetPassword {
        username: String,
    },
    UserDelete {
        username: String,
    },
    UserList,
    UserSetAdmin {
        username: String,
        admin: bool,
    },
    AccessGrant {
        slug: String,
        username: String,
    },
    AccessRevoke {
        slug: String,
        username: String,
    },
    AccessList {
        slug: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSummary {
    pub app: AppRecord,
    pub url: String,
    pub metrics: Option<MetricsSample>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemStatus {
    pub version: String,
    pub domain: String,
    pub running_apps: usize,
    pub total_apps: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenLinkResponse {
    pub url: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum IpcResponse {
    Ok { message: String },
    SystemStatus(SystemStatus),
    App(AppRecord),
    Apps(Vec<AppSummary>),
    Release(ReleaseRecord),
    Releases(Vec<ReleaseRecord>),
    Backup(BackupRecord),
    Backups(Vec<BackupRecord>),
    TokenLink(TokenLinkResponse),
    User(UserSummary),
    Users(Vec<UserSummary>),
    AccessList {
        slug: String,
        access: AppAccess,
        users: Vec<String>,
    },
    Error { message: String },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::AppStatus;

    #[test]
    fn ipc_response_roundtrip_all_variants() {
        let app = AppRecord {
            slug: "notes".into(),
            status: AppStatus::Running,
            access: AppAccess::Private,
            active_release_id: Some("rel_1".into()),
            memory_mb: 128,
            cpu_millicores: 500,
            created_at: 1,
            updated_at: 2,
        };
        let rel = ReleaseRecord {
            id: "rel_1".into(),
            slug: "notes".into(),
            binary_sha256: "abc".into(),
            status: "active".into(),
            test_log: "ok".into(),
            pre_deploy_backup_id: None,
            created_at: 1,
        };
        for resp in [
            IpcResponse::Ok {
                message: "done".into(),
            },
            IpcResponse::App(app),
            IpcResponse::Release(rel),
            IpcResponse::TokenLink(TokenLinkResponse {
                url: "https://auth.example.com/invite/abc".into(),
                expires_at: 100,
            }),
            IpcResponse::AccessList {
                slug: "notes".into(),
                access: AppAccess::Private,
                users: vec!["alice".into()],
            },
            IpcResponse::Error {
                message: "boom".into(),
            },
        ] {
            let json = serde_json::to_string(&resp).unwrap();
            let _back: IpcResponse = serde_json::from_str(&json).unwrap();
        }
    }
}
