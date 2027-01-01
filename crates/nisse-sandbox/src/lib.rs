pub mod gvisor;
pub mod logs;
pub mod mock;
pub mod rootfs;

use anyhow::Result;
use async_trait::async_trait;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct SandboxSpec {
    pub id: String,
    pub slug: String,
    pub binary_path: PathBuf,
    pub data_dir: PathBuf,
    pub run_dir: PathBuf,
    pub log_file: PathBuf,
    pub memory_mb: u64,
    pub cpu_millicores: u64,
}

#[derive(Debug, Clone, Default)]
pub struct SandboxStats {
    pub memory_bytes: u64,
    pub cpu_millis: u64,
    pub running: bool,
}

#[derive(Debug, Clone)]
pub struct DoctorReport {
    pub kernel: String,
    pub arch: String,
    pub rootless: bool,
    pub cgroups_v2: bool,
    pub runsc_path: Option<PathBuf>,
    pub runsc_version: Option<String>,
    pub runtime_base_ready: bool,
    pub smoke_test_ok: bool,
    pub smoke_test_detail: String,
}

impl DoctorReport {
    pub fn is_healthy(&self) -> bool {
        self.runsc_path.is_some()
            && self.runtime_base_ready
            && self.smoke_test_ok
    }
}

#[async_trait]
pub trait SandboxBackend: Send + Sync {
    async fn start(&self, spec: SandboxSpec) -> Result<()>;
    async fn stop(&self, id: &str, grace: Duration) -> Result<()>;
    async fn is_running(&self, id: &str) -> bool;
    async fn stats(&self, id: &str) -> Result<SandboxStats>;
}
