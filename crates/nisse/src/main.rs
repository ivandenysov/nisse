mod auth;
mod dns;
mod ipc;
mod logs;
mod proxy;
mod tls;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};
use crate::auth::{
    build_auth_layer, spawn_auth_cleanup, AuthKeys, AuthProtection, AuthState, CsrfService,
    NisseAuthBackend, PasswordService, SqliteSessionStore,
};
use nisse_core::{AppAccess, DataPaths, Database, IpcRequest, IpcResponse};
use nisse_runtime::{spawn_supervisor, MetricsRegistry, RoutingTable, RuntimeManager};
use nisse_sandbox::gvisor::{run_doctor, GvisorBackend};
use nisse_sandbox::rootfs::{build_distroless_base, ensure_runsc};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tracing::info;

use crate::ipc::{send_ipc, serve_ipc, DaemonMeta};
use crate::proxy::build_https_router;

#[derive(Parser)]
#[command(
    name = "nisse",
    version,
    about = "Self-hosted single-binary + SQLite web app runtime powered by gVisor"
)]
struct Cli {
    /// Override data directory (defaults to /var/lib/nisse for root or ~/.local/share/nisse)
    #[arg(long, env = "NISSE_DATA_DIR", global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Install gVisor runsc (if missing) and build the minimal distroless base rootfs
    Setup {
        /// Re-download runsc even if already present
        #[arg(long)]
        force: bool,
    },
    /// Verify kernel, cgroups v2, hardened gVisor runsc, and base rootfs
    Doctor,
    /// Start the nisse HTTPS daemon in the background (Let's Encrypt TLS on :443, HTTP -> HTTPS 308 on :80)
    Serve {
        /// Primary domain for routing <domain> (app `www`) and <slug>.<domain>
        #[arg(long)]
        domain: String,
        /// IP address to bind ports 80 and 443 (`::` listens dual-stack on both IPv4 and IPv6)
        #[arg(long, default_value = "::")]
        bind: IpAddr,
        /// Stay attached to the foreground (intended for systemd)
        #[arg(long)]
        foreground: bool,
        /// Use Let's Encrypt staging directory instead of production
        #[arg(long)]
        acme_staging: bool,
    },
    /// Stop the background nisse daemon and all running app sandboxes
    Shutdown,
    /// Create or delete an app
    App {
        #[command(subcommand)]
        action: AppAction,
    },
    /// Inspect or modify host-managed per-app configuration
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Deploy a single Linux binary to an app (runs pre-deploy /health test on cloned DB)
    Deploy {
        slug: String,
        binary: PathBuf,
    },
    /// List apps, status, URLs, and resource usage
    Ps,
    /// Start a stopped app
    Start { slug: String },
    /// Stop a running app
    Stop { slug: String },
    /// Restart an app
    Restart { slug: String },
    /// List releases for an app
    Releases { slug: String },
    /// Roll back an app to a previous release
    Rollback {
        slug: String,
        /// Specific release ID (defaults to previous successful release)
        release_id: Option<String>,
        /// Also restore the pre-deploy SQLite snapshot
        #[arg(long)]
        restore_data: bool,
    },
    /// View or tail app logs
    Logs {
        slug: String,
        /// Follow new log output
        #[arg(short = 'f', long)]
        follow: bool,
        /// Number of recent lines to display
        #[arg(short = 'n', long, default_value_t = 100)]
        lines: usize,
    },
    /// Manage SQLite backups for an app
    Backup {
        #[command(subcommand)]
        action: BackupAction,
    },
    /// Manage shared users across all apps (invite links, password resets, deletion)
    User {
        #[command(subcommand)]
        action: UserAction,
    },
    /// Manage per-user access grants for private apps
    Access {
        #[command(subcommand)]
        action: AccessAction,
    },
}

#[derive(Subcommand)]
enum UserAction {
    /// Generate a single-use 24h invite URL where a user sets their username and password
    Create {
        /// Grant admin privileges (access to all apps and future admin panel)
        #[arg(long)]
        admin: bool,
    },
    /// Revoke all sessions for a user and generate a single-use 1h password reset URL
    ResetPassword { username: String },
    /// Permanently delete a user and revoke all active sessions
    Delete { username: String },
    /// List registered users
    List,
    /// Promote or demote a user's admin role
    SetAdmin {
        username: String,
        #[arg(action = clap::ArgAction::Set)]
        admin: bool,
    },
}

#[derive(Subcommand)]
enum AccessAction {
    /// Grant a user access to a private app
    Grant { slug: String, username: String },
    /// Revoke a user's explicit access grant from a private app
    Revoke { slug: String, username: String },
    /// Show visibility and granted users for an app
    List { slug: String },
}

#[derive(Subcommand)]
enum AppAction {
    /// Register a new app slug
    Create { slug: String },
    /// Stop and permanently delete an app and its data
    Delete { slug: String },
}

#[derive(Subcommand)]
enum ConfigAction {
    /// Show resource limits and configuration for an app
    Show { slug: String },
    /// Set app configuration using key=value pairs (memory_mb=256 cpu_millicores=500 access=public|private)
    Set {
        slug: String,
        /// Assignments such as memory_mb=256 cpu_millicores=500 access=public
        #[arg(required = true)]
        pairs: Vec<String>,
    },
}

#[derive(Subcommand)]
enum BackupAction {
    /// Take an immediate online SQLite snapshot (.db.zst)
    Create { slug: String },
    /// List saved SQLite backups for an app
    List { slug: String },
    /// Restore a saved SQLite backup
    Restore { slug: String, backup_id: String },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                "nisse=info,nisse_runtime=info,nisse_sandbox=info".into()
            }),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();
    let paths = DataPaths::new(cli.data_dir.unwrap_or_else(DataPaths::default_root));

    match cli.command {
        Commands::Setup { force } => {
            paths.ensure_base_dirs()?;
            let runsc = ensure_runsc(&paths, force).await?;
            let base = build_distroless_base(&paths)?;
            println!("Setup complete:");
            println!("  data dir:     {}", paths.root().display());
            println!("  runsc:        {}", runsc.display());
            println!("  runtime-base: {}", base.display());
            Ok(())
        }
        Commands::Doctor => {
            paths.ensure_base_dirs()?;
            let report = run_doctor(&paths).await;
            println!("nisse doctor");
            println!("  kernel:       {}", report.kernel);
            println!("  arch:         {}", report.arch);
            println!(
                "  mode:         {}",
                if report.rootless { "rootless (userns)" } else { "root (full cgroups v2 + UID 1000)" }
            );
            println!("  cgroups v2:   {}", yn(report.cgroups_v2));
            println!(
                "  runsc:        {}",
                report
                    .runsc_path
                    .as_ref()
                    .map(|p| format!(
                        "{} ({})",
                        p.display(),
                        report.runsc_version.as_deref().unwrap_or("unknown")
                    ))
                    .unwrap_or_else(|| "MISSING (run `nisse setup`)".into())
            );
            println!("  runtime-base: {}", yn(report.runtime_base_ready));
            println!(
                "  gvisor check: {} ({})",
                if report.smoke_test_ok { "PASS" } else { "FAIL" },
                report.smoke_test_detail
            );
            if !report.is_healthy() {
                bail!("doctor checks failed");
            }
            Ok(())
        }
        Commands::Serve {
            domain,
            bind,
            foreground,
            acme_staging,
        } => {
            paths.ensure_base_dirs()?;
            if !foreground {
                return spawn_daemon(&paths, &domain, bind, acme_staging).await;
            }

            // When run directly in foreground (e.g. systemd / manual), warn once if DNS is not ready yet.
            if std::env::var_os("NISSE_DAEMON_CHILD").is_none() {
                if let Some(warning) = dns::check_domain_dns(&domain, bind).await {
                    eprint!("{warning}");
                }
            }

            // Record daemon PID for `nisse shutdown`
            let pid_path = paths.daemon_pid_path();
            std::fs::write(&pid_path, format!("{}\n", std::process::id()))?;

            let db = Database::open(&paths.db_path())?;
            let auth_keys = AuthKeys::load_or_create(&paths.auth_key_path())?;
            let passwords = PasswordService::new(auth_keys.pepper)?;
            let protection = Arc::new(AuthProtection::new(&auth_keys));
            let session_store = SqliteSessionStore::new(db.clone());
            let auth_backend = NisseAuthBackend::new(db.clone(), passwords.clone());
            let auth_layer = build_auth_layer(session_store, auth_backend, &domain);
            let auth_state = AuthState {
                db: db.clone(),
                passwords,
                protection: protection.clone(),
                csrf: CsrfService::new(auth_keys.csrf_hmac_key),
                base_domain: domain.clone(),
            };
            spawn_auth_cleanup(db.clone(), protection.clone());

            let backend = Arc::new(GvisorBackend::new(paths.clone())?);
            let routes = RoutingTable::new();
            let metrics = MetricsRegistry::new();

            let runtime = Arc::new(RuntimeManager::new(
                paths.clone(),
                db.clone(),
                backend.clone(),
                routes.clone(),
            ));

            // Restore any apps that were running prior to daemon restart
            runtime.restore_running_on_boot().await;

            // Start health monitor & metrics collector
            spawn_supervisor(runtime.clone(), db.clone(), paths.clone(), backend, metrics.clone());

            let meta = Arc::new(DaemonMeta {
                domain: domain.clone(),
            });

            // Live ACME SAN domain watch channel
            let slugs: Vec<String> = db
                .list_apps()
                .unwrap_or_default()
                .into_iter()
                .map(|a| a.slug)
                .collect();
            let initial_domains = tls::compute_cert_domains(&domain, &slugs);
            let (cert_domains_tx, cert_domains_rx) = tokio::sync::watch::channel(initial_domains);

            // Spawn local CLI IPC socket server
            let ipc_paths = paths.clone();
            let ipc_runtime = runtime.clone();
            let ipc_metrics = metrics.clone();
            let ipc_protection = protection.clone();
            let ipc_meta = meta.clone();
            tokio::spawn(async move {
                if let Err(err) = serve_ipc(
                    ipc_paths,
                    ipc_runtime,
                    ipc_metrics,
                    ipc_protection,
                    ipc_meta,
                    cert_domains_tx,
                )
                .await
                {
                    tracing::error!(error = %err, "IPC server terminated");
                }
            });

            let https_app = build_https_router(
                db.clone(),
                routes,
                metrics,
                domain.clone(),
                auth_state,
                auth_layer,
            );

            let shutdown_rt = runtime.clone();
            let sock_to_clean = paths.ipc_socket_path();

            // Always redirect HTTP :80 -> HTTPS :443
            let redir_addr = SocketAddr::new(bind, 80);
            let redir_domain = domain.clone();
            tokio::spawn(async move {
                if let Err(err) = tls::serve_http_redirect(redir_addr, redir_domain).await {
                    tracing::error!(error = %err, "HTTP redirect server on :80 failed");
                }
            });

            let https_addr = SocketAddr::new(bind, 443);
            let serve_fut = tls::serve_https_acme(
                https_addr,
                cert_domains_rx,
                !acme_staging,
                &paths,
                https_app,
            );

            tokio::select! {
                res = serve_fut => {
                    let _ = std::fs::remove_file(&sock_to_clean);
                    let _ = std::fs::remove_file(&pid_path);
                    res?;
                }
                _ = shutdown_signal() => {
                    info!("received shutdown signal; stopping app sandboxes");
                    shutdown_rt.shutdown_all().await;
                    let _ = std::fs::remove_file(&sock_to_clean);
                    let _ = std::fs::remove_file(&pid_path);
                }
            }
            Ok(())
        }
        Commands::Shutdown => shutdown_daemon(&paths).await,
        Commands::App { action } => match action {
            AppAction::Create { slug } => {
                let resp = send_ipc(&paths, &IpcRequest::CreateApp { slug }).await?;
                print_response(resp)
            }
            AppAction::Delete { slug } => {
                let resp = send_ipc(&paths, &IpcRequest::DeleteApp { slug }).await?;
                print_response(resp)
            }
        },
        Commands::Config { action } => match action {
            ConfigAction::Show { slug } => {
                let resp = send_ipc(&paths, &IpcRequest::GetConfig { slug }).await?;
                print_response(resp)
            }
            ConfigAction::Set { slug, pairs } => {
                let mut memory_mb = None;
                let mut cpu_millicores = None;
                let mut access = None;
                for pair in pairs {
                    let (k, v) = pair
                        .split_once('=')
                        .with_context(|| format!("expected key=value, got '{pair}'"))?;
                    match k {
                        "memory_mb" => {
                            memory_mb = Some(v.parse::<u64>().context("invalid memory_mb")?);
                        }
                        "cpu_millicores" => {
                            cpu_millicores =
                                Some(v.parse::<u64>().context("invalid cpu_millicores")?);
                        }
                        "access" => {
                            access = Some(AppAccess::parse(v)?);
                        }
                        other => bail!(
                            "unknown config key '{other}' (supported: memory_mb, cpu_millicores, access)"
                        ),
                    }
                }
                let resp = send_ipc(
                    &paths,
                    &IpcRequest::SetConfig {
                        slug,
                        memory_mb,
                        cpu_millicores,
                        access,
                    },
                )
                .await?;
                print_response(resp)
            }
        },
        Commands::Deploy { slug, binary } => {
            let abs = std::fs::canonicalize(&binary)
                .with_context(|| format!("binary '{}' not found", binary.display()))?;
            let resp = send_ipc(
                &paths,
                &IpcRequest::Deploy {
                    slug,
                    binary_path: abs.to_string_lossy().to_string(),
                },
            )
            .await?;
            print_response(resp)
        }
        Commands::Ps => {
            let resp = send_ipc(&paths, &IpcRequest::ListApps).await?;
            print_response(resp)
        }
        Commands::Start { slug } => {
            let resp = send_ipc(&paths, &IpcRequest::Start { slug }).await?;
            print_response(resp)
        }
        Commands::Stop { slug } => {
            let resp = send_ipc(&paths, &IpcRequest::Stop { slug }).await?;
            print_response(resp)
        }
        Commands::Restart { slug } => {
            let resp = send_ipc(&paths, &IpcRequest::Restart { slug }).await?;
            print_response(resp)
        }
        Commands::Releases { slug } => {
            let resp = send_ipc(&paths, &IpcRequest::ListReleases { slug }).await?;
            print_response(resp)
        }
        Commands::Rollback {
            slug,
            release_id,
            restore_data,
        } => {
            let resp = send_ipc(
                &paths,
                &IpcRequest::Rollback {
                    slug,
                    release_id,
                    restore_data,
                },
            )
            .await?;
            print_response(resp)
        }
        Commands::Logs {
            slug,
            follow,
            lines,
        } => logs::show_logs(&paths.app_log_file(&slug), lines, follow).await,
        Commands::Backup { action } => match action {
            BackupAction::Create { slug } => {
                let resp = send_ipc(&paths, &IpcRequest::BackupCreate { slug }).await?;
                print_response(resp)
            }
            BackupAction::List { slug } => {
                let resp = send_ipc(&paths, &IpcRequest::BackupList { slug }).await?;
                print_response(resp)
            }
            BackupAction::Restore { slug, backup_id } => {
                let resp = send_ipc(&paths, &IpcRequest::BackupRestore { slug, backup_id }).await?;
                print_response(resp)
            }
        },
        Commands::User { action } => match action {
            UserAction::Create { admin } => {
                let resp = send_ipc(&paths, &IpcRequest::UserCreate { admin }).await?;
                print_response(resp)
            }
            UserAction::ResetPassword { username } => {
                let resp = send_ipc(&paths, &IpcRequest::UserResetPassword { username }).await?;
                print_response(resp)
            }
            UserAction::Delete { username } => {
                let resp = send_ipc(&paths, &IpcRequest::UserDelete { username }).await?;
                print_response(resp)
            }
            UserAction::List => {
                let resp = send_ipc(&paths, &IpcRequest::UserList).await?;
                print_response(resp)
            }
            UserAction::SetAdmin { username, admin } => {
                let resp = send_ipc(&paths, &IpcRequest::UserSetAdmin { username, admin }).await?;
                print_response(resp)
            }
        },
        Commands::Access { action } => match action {
            AccessAction::Grant { slug, username } => {
                let resp = send_ipc(&paths, &IpcRequest::AccessGrant { slug, username }).await?;
                print_response(resp)
            }
            AccessAction::Revoke { slug, username } => {
                let resp = send_ipc(&paths, &IpcRequest::AccessRevoke { slug, username }).await?;
                print_response(resp)
            }
            AccessAction::List { slug } => {
                let resp = send_ipc(&paths, &IpcRequest::AccessList { slug }).await?;
                print_response(resp)
            }
        },
    }
}

fn print_response(resp: IpcResponse) -> Result<()> {
    match resp {
        IpcResponse::Ok { message } => {
            println!("{message}");
            Ok(())
        }
        IpcResponse::Error { message } => bail!("{message}"),
        IpcResponse::SystemStatus(s) => {
            println!(
                "nisse {} — {}/{} apps running (https://{})",
                s.version, s.running_apps, s.total_apps, s.domain
            );
            Ok(())
        }
        IpcResponse::App(a) => {
            println!("slug:           {}", a.slug);
            println!("status:         {}", a.status.as_str());
            println!("access:         {}", a.access.as_str());
            println!(
                "active_release: {}",
                a.active_release_id.as_deref().unwrap_or("-")
            );
            println!("memory_mb:      {}", a.memory_mb);
            println!("cpu_millicores: {}", a.cpu_millicores);
            Ok(())
        }
        IpcResponse::Apps(apps) => {
            if apps.is_empty() {
                println!("No apps registered. Create one with: nisse app create <slug>");
                return Ok(());
            }
            println!(
                "{:<16} {:<10} {:<8} {:<24} {:<10} {:<8} {}",
                "SLUG", "STATUS", "ACCESS", "RELEASE", "RAM", "REQS", "URL"
            );
            for item in apps {
                let ram = item
                    .metrics
                    .as_ref()
                    .map(|m| format!("{:.1} MiB", m.memory_bytes as f64 / (1024.0 * 1024.0)))
                    .unwrap_or_else(|| "-".into());
                let reqs = item
                    .metrics
                    .as_ref()
                    .map(|m| m.req_count.to_string())
                    .unwrap_or_else(|| "-".into());
                println!(
                    "{:<16} {:<10} {:<8} {:<24} {:<10} {:<8} {}",
                    item.app.slug,
                    item.app.status.as_str(),
                    item.app.access.as_str(),
                    item.app.active_release_id.as_deref().unwrap_or("-"),
                    ram,
                    reqs,
                    item.url
                );
            }
            Ok(())
        }
        IpcResponse::Release(r) => {
            println!(
                "Release {} for '{}' is {} (sha256: {}...)",
                r.id,
                r.slug,
                r.status,
                &r.binary_sha256[..12.min(r.binary_sha256.len())]
            );
            Ok(())
        }
        IpcResponse::Releases(rels) => {
            if rels.is_empty() {
                println!("No releases yet.");
                return Ok(());
            }
            println!(
                "{:<24} {:<12} {:<14} {:<24} {}",
                "RELEASE", "STATUS", "SHA256", "BACKUP", "CREATED"
            );
            for r in rels {
                println!(
                    "{:<24} {:<12} {:<14} {:<24} {}",
                    r.id,
                    r.status,
                    &r.binary_sha256[..12.min(r.binary_sha256.len())],
                    r.pre_deploy_backup_id.as_deref().unwrap_or("-"),
                    fmt_ts(r.created_at)
                );
            }
            Ok(())
        }
        IpcResponse::Backup(b) => {
            println!(
                "Backup {} created for '{}' ({} bytes) -> {}",
                b.id, b.slug, b.size_bytes, b.file_path
            );
            Ok(())
        }
        IpcResponse::Backups(list) => {
            if list.is_empty() {
                println!("No backups yet.");
                return Ok(());
            }
            println!(
                "{:<24} {:<12} {:<12} {:<24} {}",
                "BACKUP", "TRIGGER", "SIZE", "RELEASE", "CREATED"
            );
            for b in list {
                println!(
                    "{:<24} {:<12} {:<12} {:<24} {}",
                    b.id,
                    b.trigger,
                    format!("{:.1} KiB", b.size_bytes as f64 / 1024.0),
                    b.release_id.as_deref().unwrap_or("-"),
                    fmt_ts(b.created_at)
                );
            }
            Ok(())
        }
        IpcResponse::TokenLink(link) => {
            println!("One-time link (expires {}):", fmt_ts(link.expires_at));
            println!("  {}", link.url);
            Ok(())
        }
        IpcResponse::User(u) => {
            println!("id:       {}", u.id);
            println!("username: {}", u.username);
            println!("role:     {}", if u.is_admin { "admin" } else { "user" });
            println!("sessions: {}", u.active_sessions);
            Ok(())
        }
        IpcResponse::Users(users) => {
            if users.is_empty() {
                println!("No users yet. Generate an invite link with: nisse user create --admin");
                return Ok(());
            }
            println!(
                "{:<20} {:<8} {:<10} {}",
                "USERNAME", "ROLE", "SESSIONS", "CREATED"
            );
            for u in users {
                println!(
                    "{:<20} {:<8} {:<10} {}",
                    u.username,
                    if u.is_admin { "admin" } else { "user" },
                    u.active_sessions,
                    fmt_ts(u.created_at)
                );
            }
            Ok(())
        }
        IpcResponse::AccessList {
            slug,
            access,
            users,
        } => {
            println!("app:    {slug}");
            println!("access: {}", access.as_str());
            if access == AppAccess::Public {
                println!("users:  (public — accessible to everyone)");
            } else if users.is_empty() {
                println!("users:  (admins only)");
            } else {
                println!("users:  {} (+ all admins)", users.join(", "));
            }
            Ok(())
        }
    }
}

fn fmt_ts(ts: i64) -> String {
    DateTime::<Utc>::from_timestamp(ts, 0)
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| ts.to_string())
}

fn yn(v: bool) -> &'static str {
    if v { "ok" } else { "missing" }
}

async fn spawn_daemon(
    paths: &DataPaths,
    domain: &str,
    bind: IpAddr,
    acme_staging: bool,
) -> Result<()> {
    // Reject if a live daemon is already listening on nisse.sock
    if send_ipc(paths, &IpcRequest::Status).await.is_ok() {
        bail!("nisse daemon is already running (use `nisse shutdown` to stop it)");
    }

    let exe = std::env::current_exe().context("failed to resolve current nisse binary path")?;
    let log_path = paths.daemon_log_path();
    let log_out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .with_context(|| format!("failed to open daemon log '{}'", log_path.display()))?;
    let log_err = log_out.try_clone()?;

    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--data-dir")
        .arg(paths.root())
        .arg("serve")
        .arg("--domain")
        .arg(domain)
        .arg("--bind")
        .arg(bind.to_string())
        .arg("--foreground");
    if acme_staging {
        cmd.arg("--acme-staging");
    }
    cmd.env("NISSE_DAEMON_CHILD", "1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log_out))
        .stderr(std::process::Stdio::from(log_err));

    // Detach into a new session so closing the SSH shell does not kill the daemon
    use std::os::unix::process::CommandExt;
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }

    let mut child = cmd.spawn().context("failed to spawn nisse daemon")?;
    let pid = child.id();

    for _ in 0..50 {
        if let Some(status) = child.try_wait()? {
            let tail = std::fs::read_to_string(&log_path).unwrap_or_default();
            let last_lines: Vec<&str> = tail.lines().rev().take(15).collect::<Vec<_>>().into_iter().rev().collect();
            bail!(
                "nisse daemon exited immediately ({status}):\n{}",
                last_lines.join("\n")
            );
        }
        if send_ipc(paths, &IpcRequest::Status).await.is_ok() {
            println!("nisse daemon started (pid {pid}, https://{domain})");
            println!("  logs: {}", log_path.display());
            if let Some(warning) = dns::check_domain_dns(domain, bind).await {
                eprint!("{warning}");
            }
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    bail!(
        "timed out waiting for nisse daemon to start; check {}",
        log_path.display()
    )
}

async fn shutdown_daemon(paths: &DataPaths) -> Result<()> {
    let pid_path = paths.daemon_pid_path();
    let pid_str = std::fs::read_to_string(&pid_path).with_context(|| {
        format!(
            "no running daemon PID file at '{}' (is `nisse serve` running?)",
            pid_path.display()
        )
    })?;
    let pid: i32 = pid_str.trim().parse().context("invalid PID in nisse.pid")?;

    let rc = unsafe { libc::kill(pid, libc::SIGTERM) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            let _ = std::fs::remove_file(&pid_path);
            let _ = std::fs::remove_file(paths.ipc_socket_path());
            println!("nisse daemon was not running (cleaned stale PID file)");
            return Ok(());
        }
        return Err(err).context("failed to send SIGTERM to nisse daemon");
    }

    for _ in 0..100 {
        let alive = unsafe { libc::kill(pid, 0) } == 0;
        if !alive {
            println!("nisse daemon stopped (pid {pid})");
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    bail!("nisse daemon (pid {pid}) did not exit within 10s")
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
