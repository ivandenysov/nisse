use anyhow::{bail, Context, Result};
use chrono::Utc;
use nisse_core::{AppStatus, DataPaths, Database, MetricsSample};
use nisse_sandbox::SandboxBackend;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tracing::{debug, error, info, warn};

use crate::deploy::{live_sandbox_id, RuntimeManager};
use crate::routing::MetricsRegistry;

/// Performs a lightweight HTTP/1.1 `GET /health` check over a Unix domain socket.
pub async fn probe_uds_health(socket_path: &Path, timeout: Duration) -> Result<u16> {
    tokio::time::timeout(timeout, async {
        let mut stream = UnixStream::connect(socket_path)
            .await
            .with_context(|| format!("failed to connect to {}", socket_path.display()))?;
        stream
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        let mut buf = [0u8; 512];
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            bail!("empty HTTP response from /health");
        }
        let header = String::from_utf8_lossy(&buf[..n]);
        let status_line = header.lines().next().context("missing HTTP status line")?;
        let code_str = status_line
            .split_whitespace()
            .nth(1)
            .context("malformed HTTP status line")?;
        let code: u16 = code_str.parse().context("invalid HTTP status code")?;
        Ok(code)
    })
    .await
    .context("healthcheck timed out")?
}

/// Waits until the sandbox's `/health` endpoint returns HTTP 2xx, failing early
/// if the sandbox process exits before becoming healthy.
pub async fn wait_for_healthy(
    backend: &dyn SandboxBackend,
    sandbox_id: &str,
    socket_path: &Path,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let mut last_err = String::from("sandbox did not respond in time");

    while Instant::now() < deadline {
        if !backend.is_running(sandbox_id).await {
            bail!("sandbox '{sandbox_id}' exited before /health became ready");
        }
        if socket_path.exists() {
            match probe_uds_health(socket_path, Duration::from_secs(2)).await {
                Ok(code) if (200..300).contains(&code) => return Ok(()),
                Ok(code) => last_err = format!("GET /health returned HTTP {code}"),
                Err(e) => last_err = e.to_string(),
            }
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    bail!("healthcheck failed for '{sandbox_id}': {last_err}")
}

/// Spawns the background health monitor & metrics collector loop.
pub fn spawn_supervisor(
    runtime: Arc<RuntimeManager>,
    db: Database,
    paths: DataPaths,
    backend: Arc<dyn SandboxBackend>,
    metrics: MetricsRegistry,
) {
    tokio::spawn(async move {
        let mut health_tick = tokio::time::interval(Duration::from_secs(15));
        let mut metrics_tick = tokio::time::interval(Duration::from_secs(30));
        let mut restart_attempts: HashMap<String, u32> = HashMap::new();

        loop {
            tokio::select! {
                _ = health_tick.tick() => {
                    let apps = match db.list_apps() {
                        Ok(a) => a,
                        Err(e) => {
                            error!(error = %e, "supervisor failed to list apps");
                            continue;
                        }
                    };
                    for app in apps {
                        if app.status != AppStatus::Running && app.status != AppStatus::Unhealthy {
                            restart_attempts.remove(&app.slug);
                            continue;
                        }
                        let sid = live_sandbox_id(&app.slug);
                        let sock = paths.app_socket_path(&app.slug);
                        let alive = backend.is_running(&sid).await;
                        let healthy = alive
                            && matches!(
                                probe_uds_health(&sock, Duration::from_secs(3)).await,
                                Ok(code) if (200..300).contains(&code)
                            );
                        if healthy {
                            if app.status != AppStatus::Running {
                                let _ = db.set_app_status(&app.slug, AppStatus::Running);
                            }
                            restart_attempts.remove(&app.slug);
                            continue;
                        }

                        let attempts = restart_attempts.entry(app.slug.clone()).or_insert(0);
                        *attempts += 1;
                        if *attempts <= 5 {
                            warn!(
                                slug = %app.slug,
                                attempt = *attempts,
                                alive,
                                "app failed healthcheck; attempting auto-restart"
                            );
                            let _ = db.set_app_status(&app.slug, AppStatus::Unhealthy);
                            if let Err(e) = runtime.restart_app(&app.slug).await {
                                error!(slug = %app.slug, error = %e, "auto-restart failed");
                            } else {
                                info!(slug = %app.slug, "app recovered after restart");
                            }
                        } else {
                            error!(slug = %app.slug, "app exceeded max restart attempts; marking crashed");
                            let _ = db.set_app_status(&app.slug, AppStatus::Crashed);
                        }
                    }
                }
                _ = metrics_tick.tick() => {
                    let apps = match db.list_apps() {
                        Ok(a) => a,
                        Err(_) => continue,
                    };
                    let ts = Utc::now().timestamp();
                    for app in apps {
                        if app.status != AppStatus::Running {
                            continue;
                        }
                        let sid = live_sandbox_id(&app.slug);
                        let stats = backend.stats(&sid).await.unwrap_or_default();
                        let (req_count, req_errors) = metrics.snapshot(&app.slug);
                        let sample = MetricsSample {
                            slug: app.slug.clone(),
                            ts,
                            cpu_millis: stats.cpu_millis,
                            memory_bytes: stats.memory_bytes,
                            req_count,
                            req_errors,
                        };
                        if let Err(e) = db.insert_metrics_sample(&sample) {
                            debug!(slug = %app.slug, error = %e, "failed to persist metrics sample");
                        }
                    }
                }
            }
        }
    });
}
