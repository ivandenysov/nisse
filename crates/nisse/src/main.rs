mod ipc;
mod logs;
mod proxy;
mod tls;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};
use nisse_core::{DataPaths, Database, IpcRequest, IpcResponse};
use nisse_runtime::{spawn_supervisor, MetricsRegistry, RoutingTable, RuntimeManager};
use nisse_sandbox::gvisor::{run_doctor, GvisorBackend};
use nisse_sandbox::rootfs::{build_distroless_base, ensure_runsc};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tracing::info;

use crate::ipc::{send_ipc, serve_ipc, DaemonMeta};
use crate::proxy::ProxyState;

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
    /// Run the nisse daemon (reverse proxy, healthcheck supervisor, local CLI IPC)
    Serve {
        /// IP address to bind
        #[arg(long, default_value = "0.0.0.0")]
        bind: IpAddr,
        /// TCP port to listen on (defaults to 8080 for HTTP, or 443 when --tls is set)
        #[arg(long)]
        port: Option<u16>,
        /// Base domain for routing <slug>.<domain>
        #[arg(long)]
        domain: Option<String>,
        /// Enable automatic Let's Encrypt TLS via TLS-ALPN-01 (requires --domain)
        #[arg(long)]
        tls: bool,
        /// Companion HTTP -> HTTPS 308 redirect port when --tls is enabled (0 disables redirect)
        #[arg(long, default_value_t = 80)]
        http_port: u16,
        /// Contact email for Let's Encrypt ACME registration
        #[arg(long)]
        acme_email: Option<String>,
        /// Use Let's Encrypt staging directory instead of production
        #[arg(long)]
        acme_staging: bool,
    },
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
    /// Set resource limits using key=value pairs (memory_mb=256 cpu_millicores=500)
    Set {
        slug: String,
        /// Assignments such as memory_mb=256 cpu_millicores=500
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
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "nisse=info,nisse_runtime=info,nisse_sandbox=info".into()),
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
            bind,
            port,
            domain,
            tls,
            http_port,
            acme_email,
            acme_staging,
        } => {
            paths.ensure_base_dirs()?;
            let db = Database::open(&paths.db_path())?;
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

            let listen_port = port.unwrap_or(if tls { 443 } else { 8080 });
            let meta = Arc::new(DaemonMeta {
                domain: domain.clone(),
                port: listen_port,
                tls,
            });

            // Create live ACME SAN domain watch channel when --tls is enabled
            let (cert_domains_tx, cert_domains_rx) = if tls {
                let base = domain
                    .as_deref()
                    .context("--tls requires --domain <domain>")?;
                let slugs: Vec<String> = db
                    .list_apps()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|a| a.slug)
                    .collect();
                let initial = tls::compute_cert_domains(base, &slugs);
                let (tx, rx) = tokio::sync::watch::channel(initial);
                (Some(tx), Some(rx))
            } else {
                (None, None)
            };

            // Spawn local CLI IPC socket server
            let ipc_paths = paths.clone();
            let ipc_runtime = runtime.clone();
            let ipc_metrics = metrics.clone();
            let ipc_meta = meta.clone();
            tokio::spawn(async move {
                if let Err(err) =
                    serve_ipc(ipc_paths, ipc_runtime, ipc_metrics, ipc_meta, cert_domains_tx).await
                {
                    tracing::error!(error = %err, "IPC server terminated");
                }
            });

            let proxy_state = ProxyState {
                routes,
                metrics,
                base_domain: domain.clone(),
                tls,
            };
            let addr = SocketAddr::new(bind, listen_port);

            let shutdown_rt = runtime.clone();
            let sock_to_clean = paths.ipc_socket_path();

            let serve_fut = async move {
                if tls {
                    let base = domain.context("--tls requires --domain <domain>")?;
                    let rx = cert_domains_rx.expect("watch channel initialized for --tls");
                    if http_port != 0 {
                        let redir_addr = SocketAddr::new(bind, http_port);
                        let redir_base = base.clone();
                        tokio::spawn(async move {
                            if let Err(err) =
                                tls::serve_http_redirect(redir_addr, redir_base, listen_port).await
                            {
                                tracing::error!(error = %err, "HTTP redirect server failed");
                            }
                        });
                    }
                    tls::serve_https_acme(addr, rx, acme_email, !acme_staging, &paths, proxy_state)
                        .await
                } else {
                    tls::serve_http(addr, proxy_state).await
                }
            };

            tokio::select! {
                res = serve_fut => {
                    res?;
                }
                _ = shutdown_signal() => {
                    info!("received shutdown signal; stopping app sandboxes");
                    shutdown_rt.shutdown_all().await;
                    let _ = std::fs::remove_file(&sock_to_clean);
                }
            }
            Ok(())
        }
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
                        other => bail!(
                            "unknown config key '{other}' (supported: memory_mb, cpu_millicores)"
                        ),
                    }
                }
                let resp = send_ipc(
                    &paths,
                    &IpcRequest::SetConfig {
                        slug,
                        memory_mb,
                        cpu_millicores,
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
                "nisse {} — {}/{} apps running (port {}, tls={})",
                s.version, s.running_apps, s.total_apps, s.port, s.tls
            );
            Ok(())
        }
        IpcResponse::App(a) => {
            println!("slug:           {}", a.slug);
            println!("status:         {}", a.status.as_str());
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
                "{:<16} {:<10} {:<24} {:<10} {:<8} {}",
                "SLUG", "STATUS", "RELEASE", "RAM", "REQS", "URL"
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
                    "{:<16} {:<10} {:<24} {:<10} {:<8} {}",
                    item.app.slug,
                    item.app.status.as_str(),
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
