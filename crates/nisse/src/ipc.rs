use anyhow::{Context, Result};
use chrono::Utc;
use crate::auth::{generate_secret_token, AuthProtection};
use nisse_core::{
    sha256_hex, AppStatus, AppSummary, DataPaths, IpcRequest, IpcResponse, MetricsSample,
    SystemStatus, TokenLinkResponse,
};
use nisse_runtime::deploy::live_sandbox_id;
use nisse_runtime::{MetricsRegistry, RuntimeManager};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tracing::{error, info};

use crate::tls::compute_cert_domains;

pub struct DaemonMeta {
    pub domain: String,
}

impl DaemonMeta {
    pub fn app_url(&self, slug: &str) -> String {
        if slug == "www" {
            format!("https://{}", self.domain)
        } else {
            format!("https://{slug}.{}", self.domain)
        }
    }
}

const INVITE_TTL_SECS: i64 = 24 * 3600;
const RESET_TTL_SECS: i64 = 3600;

/// Starts the local `0600` Unix domain socket server at `<data_root>/nisse.sock`.
pub async fn serve_ipc(
    paths: DataPaths,
    runtime: Arc<RuntimeManager>,
    metrics: MetricsRegistry,
    protection: Arc<AuthProtection>,
    meta: Arc<DaemonMeta>,
    cert_domains_tx: watch::Sender<Vec<String>>,
) -> Result<()> {
    let sock_path = paths.ipc_socket_path();
    if sock_path.exists() {
        let _ = fs::remove_file(&sock_path);
    }
    let listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("failed to bind IPC socket at {}", sock_path.display()))?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;
    info!(path = %sock_path.display(), "listening on local CLI IPC socket");

    loop {
        let (stream, _) = listener.accept().await?;
        let runtime = runtime.clone();
        let metrics = metrics.clone();
        let protection = protection.clone();
        let meta = meta.clone();
        let cert_domains_tx = cert_domains_tx.clone();
        tokio::spawn(async move {
            if let Err(err) =
                handle_client(stream, runtime, metrics, protection, meta, cert_domains_tx).await
            {
                error!(error = %err, "IPC client error");
            }
        });
    }
}

async fn handle_client(
    stream: UnixStream,
    runtime: Arc<RuntimeManager>,
    metrics: MetricsRegistry,
    protection: Arc<AuthProtection>,
    meta: Arc<DaemonMeta>,
    cert_domains_tx: watch::Sender<Vec<String>>,
) -> Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        return Ok(());
    }

    let response = match serde_json::from_str::<IpcRequest>(&line) {
        Ok(req) => dispatch(req, &runtime, &metrics, &protection, &meta, &cert_domains_tx).await,
        Err(err) => IpcResponse::Error {
            message: format!("invalid IPC request: {err}"),
        },
    };

    let mut payload = serde_json::to_string(&response)?;
    payload.push('\n');
    write_half.write_all(payload.as_bytes()).await?;
    write_half.shutdown().await?;
    Ok(())
}

fn refresh_cert_domains(
    runtime: &RuntimeManager,
    meta: &DaemonMeta,
    tx: &watch::Sender<Vec<String>>,
) {
    if let Ok(apps) = runtime.db().list_apps() {
        let slugs: Vec<String> = apps.into_iter().map(|a| a.slug).collect();
        let domains = compute_cert_domains(&meta.domain, &slugs);
        let _ = tx.send(domains);
    }
}

async fn dispatch(
    req: IpcRequest,
    runtime: &RuntimeManager,
    metrics_reg: &MetricsRegistry,
    protection: &AuthProtection,
    meta: &DaemonMeta,
    cert_domains_tx: &watch::Sender<Vec<String>>,
) -> IpcResponse {
    match req {
        IpcRequest::Status => match runtime.db().list_apps() {
            Ok(apps) => IpcResponse::SystemStatus(SystemStatus {
                version: env!("CARGO_PKG_VERSION").to_string(),
                domain: meta.domain.clone(),
                running_apps: runtime.routes().active_count(),
                total_apps: apps.len(),
            }),
            Err(e) => err_resp(e),
        },
        IpcRequest::ListApps => match runtime.db().list_apps() {
            Ok(apps) => {
                let mut summaries = Vec::with_capacity(apps.len());
                for app in apps {
                    let metrics = if app.status == AppStatus::Running {
                        let stats = runtime
                            .backend()
                            .stats(&live_sandbox_id(&app.slug))
                            .await
                            .unwrap_or_default();
                        let (req_count, req_errors) = metrics_reg.snapshot(&app.slug);
                        Some(MetricsSample {
                            slug: app.slug.clone(),
                            ts: Utc::now().timestamp(),
                            cpu_millis: stats.cpu_millis,
                            memory_bytes: stats.memory_bytes,
                            req_count,
                            req_errors,
                        })
                    } else {
                        runtime
                            .db()
                            .latest_metrics_for_app(&app.slug)
                            .ok()
                            .flatten()
                    };
                    let url = meta.app_url(&app.slug);
                    summaries.push(AppSummary { app, url, metrics });
                }
                IpcResponse::Apps(summaries)
            }
            Err(e) => err_resp(e),
        },
        IpcRequest::CreateApp { slug } => match runtime.create_app(&slug).await {
            Ok(app) => {
                refresh_cert_domains(runtime, meta, cert_domains_tx);
                IpcResponse::App(app)
            }
            Err(e) => err_resp(e),
        },
        IpcRequest::DeleteApp { slug } => match runtime.delete_app(&slug).await {
            Ok(()) => {
                refresh_cert_domains(runtime, meta, cert_domains_tx);
                IpcResponse::Ok {
                    message: format!("deleted app '{slug}'"),
                }
            }
            Err(e) => err_resp(e),
        },
        IpcRequest::GetConfig { slug } => match runtime.db().get_app(&slug) {
            Ok(Some(app)) => IpcResponse::App(app),
            Ok(None) => IpcResponse::Error {
                message: format!("app '{slug}' not found"),
            },
            Err(e) => err_resp(e),
        },
        IpcRequest::SetConfig {
            slug,
            memory_mb,
            cpu_millicores,
            access,
        } => match runtime
            .db()
            .update_app_config(&slug, memory_mb, cpu_millicores, access)
        {
            Ok(app) => IpcResponse::App(app),
            Err(e) => err_resp(e),
        },
        IpcRequest::Deploy { slug, binary_path } => {
            match runtime.deploy(&slug, Path::new(&binary_path)).await {
                Ok(rel) => IpcResponse::Release(rel),
                Err(e) => err_resp(e),
            }
        }
        IpcRequest::Start { slug } => match runtime.start_app(&slug).await {
            Ok(()) => IpcResponse::Ok {
                message: format!("started '{slug}'"),
            },
            Err(e) => err_resp(e),
        },
        IpcRequest::Stop { slug } => match runtime.stop_app(&slug).await {
            Ok(()) => IpcResponse::Ok {
                message: format!("stopped '{slug}'"),
            },
            Err(e) => err_resp(e),
        },
        IpcRequest::Restart { slug } => match runtime.restart_app(&slug).await {
            Ok(()) => IpcResponse::Ok {
                message: format!("restarted '{slug}'"),
            },
            Err(e) => err_resp(e),
        },
        IpcRequest::ListReleases { slug } => match runtime.db().list_releases(&slug) {
            Ok(rels) => IpcResponse::Releases(rels),
            Err(e) => err_resp(e),
        },
        IpcRequest::Rollback {
            slug,
            release_id,
            restore_data,
        } => match runtime
            .rollback(&slug, release_id.as_deref(), restore_data)
            .await
        {
            Ok(rel) => IpcResponse::Release(rel),
            Err(e) => err_resp(e),
        },
        IpcRequest::BackupCreate { slug } => match runtime.create_manual_backup(&slug).await {
            Ok(bkp) => IpcResponse::Backup(bkp),
            Err(e) => err_resp(e),
        },
        IpcRequest::BackupList { slug } => match runtime.db().list_backups(&slug) {
            Ok(list) => IpcResponse::Backups(list),
            Err(e) => err_resp(e),
        },
        IpcRequest::BackupRestore { slug, backup_id } => {
            match runtime.restore_manual_backup(&slug, &backup_id).await {
                Ok(()) => IpcResponse::Ok {
                    message: format!("restored backup '{backup_id}' for '{slug}'"),
                },
                Err(e) => err_resp(e),
            }
        }
        IpcRequest::UserCreate { admin } => match generate_secret_token() {
            Ok(raw_token) => {
                let hash = sha256_hex(raw_token.as_bytes());
                match runtime.db().create_invite_token(&hash, admin, INVITE_TTL_SECS) {
                    Ok(rec) => IpcResponse::TokenLink(TokenLinkResponse {
                        url: format!("https://auth.{}/invite/{raw_token}", meta.domain),
                        expires_at: rec.expires_at,
                    }),
                    Err(e) => err_resp(e),
                }
            }
            Err(e) => err_resp(e),
        },
        IpcRequest::UserResetPassword { username } => match generate_secret_token() {
            Ok(raw_token) => {
                let hash = sha256_hex(raw_token.as_bytes());
                match runtime
                    .db()
                    .create_reset_token(&username, &hash, RESET_TTL_SECS)
                {
                    Ok((user, rec)) => {
                        protection.clear_username_cooldown(&user.username);
                        IpcResponse::TokenLink(TokenLinkResponse {
                            url: format!("https://auth.{}/reset/{raw_token}", meta.domain),
                            expires_at: rec.expires_at,
                        })
                    }
                    Err(e) => err_resp(e),
                }
            }
            Err(e) => err_resp(e),
        },
        IpcRequest::UserDelete { username } => match runtime.db().delete_user_by_username(&username) {
            Ok(()) => {
                protection.clear_username_cooldown(&username);
                IpcResponse::Ok {
                    message: format!("deleted user '{username}' and revoked all sessions"),
                }
            }
            Err(e) => err_resp(e),
        },
        IpcRequest::UserList => match runtime.db().list_users() {
            Ok(users) => IpcResponse::Users(users),
            Err(e) => err_resp(e),
        },
        IpcRequest::UserSetAdmin { username, admin } => {
            match runtime.db().set_user_admin(&username, admin) {
                Ok(user) => IpcResponse::User(user),
                Err(e) => err_resp(e),
            }
        }
        IpcRequest::AccessGrant { slug, username } => {
            match runtime.db().grant_app_access(&slug, &username) {
                Ok(()) => IpcResponse::Ok {
                    message: format!("granted '{username}' access to '{slug}'"),
                },
                Err(e) => err_resp(e),
            }
        }
        IpcRequest::AccessRevoke { slug, username } => {
            match runtime.db().revoke_app_access(&slug, &username) {
                Ok(()) => IpcResponse::Ok {
                    message: format!("revoked '{username}' access to '{slug}'"),
                },
                Err(e) => err_resp(e),
            }
        }
        IpcRequest::AccessList { slug } => match runtime.db().get_app(&slug) {
            Ok(Some(app)) => match runtime.db().list_app_access(&slug) {
                Ok(users) => IpcResponse::AccessList {
                    slug,
                    access: app.access,
                    users,
                },
                Err(e) => err_resp(e),
            },
            Ok(None) => IpcResponse::Error {
                message: format!("app '{slug}' not found"),
            },
            Err(e) => err_resp(e),
        },
    }
}

fn err_resp(err: anyhow::Error) -> IpcResponse {
    IpcResponse::Error {
        message: format!("{err:#}"),
    }
}

/// Sends a single IPC request to the running `nisse serve` daemon over `<data_root>/nisse.sock`.
pub async fn send_ipc(paths: &DataPaths, req: &IpcRequest) -> Result<IpcResponse> {
    let sock = paths.ipc_socket_path();
    let mut stream = UnixStream::connect(&sock).await.with_context(|| {
        format!(
            "could not connect to nisse daemon at '{}' (is `nisse serve` running?)",
            sock.display()
        )
    })?;

    let mut payload = serde_json::to_string(req)?;
    payload.push('\n');
    stream.write_all(payload.as_bytes()).await?;
    stream.shutdown().await?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    let resp: IpcResponse =
        serde_json::from_str(&line).context("invalid JSON response from nisse daemon")?;
    Ok(resp)
}
