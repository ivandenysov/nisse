use anyhow::{Context, Result};
use async_trait::async_trait;
use std::collections::HashMap;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

use crate::logs::spawn_log_pump;
use crate::{SandboxBackend, SandboxSpec, SandboxStats};

/// Lightweight process-based mock backend strictly for offline unit tests.
/// Runs the binary directly with `NISSE_TEST_DATA_DIR` / `NISSE_TEST_SOCK` overrides
/// or accepts custom behavior for testing deploy/rollback orchestration.
#[derive(Clone, Default)]
pub struct MockSandboxBackend {
    running: Arc<Mutex<HashMap<String, Child>>>,
}

impl MockSandboxBackend {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl SandboxBackend for MockSandboxBackend {
    async fn start(&self, spec: SandboxSpec) -> Result<()> {
        std::fs::create_dir_all(&spec.data_dir)?;
        std::fs::create_dir_all(&spec.run_dir)?;
        let sock = spec.run_dir.join("app.sock");
        if sock.exists() {
            let _ = std::fs::remove_file(&sock);
        }

        let mut child = Command::new(&spec.binary_path)
            .env("NISSE_MOCK_SOCK", &sock)
            .env("NISSE_MOCK_DB", spec.data_dir.join("app.db"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("mock failed to spawn {}", spec.binary_path.display()))?;

        if let Some(stdout) = child.stdout.take() {
            spawn_log_pump(stdout, spec.log_file.clone(), "stdout");
        }
        if let Some(stderr) = child.stderr.take() {
            spawn_log_pump(stderr, spec.log_file.clone(), "stderr");
        }

        self.running.lock().await.insert(spec.id, child);
        Ok(())
    }

    async fn stop(&self, id: &str, grace: Duration) -> Result<()> {
        if let Some(mut child) = self.running.lock().await.remove(id) {
            if let Some(pid) = child.id() {
                unsafe {
                    libc::kill(pid as i32, libc::SIGTERM);
                }
            }
            if tokio::time::timeout(grace, child.wait()).await.is_err() {
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
        }
        Ok(())
    }

    async fn is_running(&self, id: &str) -> bool {
        let mut guard = self.running.lock().await;
        if let Some(child) = guard.get_mut(id) {
            match child.try_wait() {
                Ok(None) => true,
                _ => {
                    guard.remove(id);
                    false
                }
            }
        } else {
            false
        }
    }

    async fn stats(&self, id: &str) -> Result<SandboxStats> {
        let running = self.is_running(id).await;
        Ok(SandboxStats {
            memory_bytes: if running { 8 * 1024 * 1024 } else { 0 },
            cpu_millis: if running { 10 } else { 0 },
            running,
        })
    }
}
