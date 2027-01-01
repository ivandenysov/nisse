use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use nisse_core::DataPaths;
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use crate::logs::spawn_log_pump;
use crate::rootfs::{find_runsc, runtime_base_is_ready};
use crate::{DoctorReport, SandboxBackend, SandboxSpec, SandboxStats};

struct RunningSandbox {
    child: Child,
    bundle_dir: PathBuf,
    pid: Option<u32>,
}

/// Hardened gVisor (`runsc`) sandbox manager.
///
/// Runs every app inside an OCI bundle with:
/// - `--platform=systrap`
/// - `--network=none`
/// - `--host-uds=create`
/// - `--directfs=false`
/// - `--oci-seccomp=true`
/// - `--rootless --ignore-cgroups` when invoked as a non-root user
#[derive(Clone)]
pub struct GvisorBackend {
    paths: DataPaths,
    runsc_bin: PathBuf,
    rootless: bool,
    running: Arc<Mutex<HashMap<String, RunningSandbox>>>,
}

impl GvisorBackend {
    pub fn new(paths: DataPaths) -> Result<Self> {
        let runsc_bin = find_runsc(&paths)
            .context("gVisor `runsc` binary not found; run `nisse setup` first")?;
        let rootless = unsafe { libc::geteuid() != 0 };
        Ok(Self {
            paths,
            runsc_bin,
            rootless,
            running: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub fn is_rootless(&self) -> bool {
        self.rootless
    }

    fn base_runsc_args(&self) -> Vec<String> {
        let mut args = vec![
            format!("--root={}", self.paths.runsc_state_dir().display()),
            "--platform=systrap".to_string(),
            "--network=none".to_string(),
            "--host-uds=create".to_string(),
            "--directfs=false".to_string(),
            "--oci-seccomp=true".to_string(),
        ];
        if self.rootless {
            args.push("--rootless".to_string());
            args.push("--ignore-cgroups".to_string());
        }
        args
    }

    /// Writes a hardened OCI `config.json` bundle for `spec`.
    pub fn prepare_bundle(&self, spec: &SandboxSpec) -> Result<PathBuf> {
        if !runtime_base_is_ready(&self.paths) {
            bail!(
                "distroless runtime-base missing at '{}'; run `nisse setup` first",
                self.paths.runtime_base_dir().display()
            );
        }

        let bundle_dir = self.paths.bundles_dir().join(&spec.id);
        if bundle_dir.exists() {
            let _ = fs::remove_dir_all(&bundle_dir);
        }
        fs::create_dir_all(&bundle_dir)?;
        fs::create_dir_all(&spec.data_dir)?;
        fs::create_dir_all(&spec.run_dir)?;

        // Clean up any stale app.sock before starting
        let sock = spec.run_dir.join("app.sock");
        if sock.exists() {
            let _ = fs::remove_file(&sock);
        }

        // In privileged mode, apps run as non-root UID/GID 1000:1000 inside the sandbox.
        // In rootless mode, the user namespace maps only container UID 0 -> invoking host UID.
        let (uid, gid) = if self.rootless { (0u32, 0u32) } else { (1000u32, 1000u32) };

        if !self.rootless {
            chown_recursive(&spec.data_dir, uid, gid)?;
            chown_path(&spec.run_dir, uid, gid)?;
        }

        // Ensure release binary is executable and read-only
        fs::set_permissions(&spec.binary_path, fs::Permissions::from_mode(0o555))?;

        let mem_bytes = spec.memory_mb.saturating_mul(1024 * 1024);
        let cpu_period: u64 = 100_000;
        let cpu_quota: i64 = ((spec.cpu_millicores as u128 * cpu_period as u128) / 1000) as i64;

        let mut linux = json!({
            "namespaces": [
                { "type": "pid" },
                { "type": "ipc" },
                { "type": "uts" },
                { "type": "mount" },
                { "type": "network" }
            ],
            "maskedPaths": [
                "/proc/acpi",
                "/proc/asound",
                "/proc/kcore",
                "/proc/keys",
                "/proc/latency_stats",
                "/proc/timer_list",
                "/proc/timer_stats",
                "/proc/sched_debug",
                "/proc/scsi",
                "/sys/firmware"
            ],
            "readonlyPaths": [
                "/proc/bus",
                "/proc/fs",
                "/proc/irq",
                "/proc/sys",
                "/proc/sysrq-trigger"
            ]
        });

        if !self.rootless {
            linux["resources"] = json!({
                "memory": { "limit": mem_bytes },
                "cpu": { "quota": cpu_quota.max(10_000), "period": cpu_period },
                "pids": { "limit": 64 }
            });
        }

        let config = json!({
            "ociVersion": "1.0.2",
            "process": {
                "terminal": false,
                "user": {
                    "uid": uid,
                    "gid": gid
                },
                "args": ["/app/server"],
                "env": ["PATH=/app"],
                "cwd": "/app",
                "capabilities": {
                    "bounding": [],
                    "effective": [],
                    "inheritable": [],
                    "permitted": [],
                    "ambient": []
                },
                "rlimits": [
                    { "type": "RLIMIT_NOFILE", "hard": 1024, "soft": 1024 },
                    { "type": "RLIMIT_FSIZE", "hard": 536870912u64, "soft": 536870912u64 }
                ],
                "noNewPrivileges": true
            },
            "root": {
                "path": self.paths.runtime_base_dir().to_string_lossy(),
                "readonly": true
            },
            "hostname": spec.slug,
            "mounts": [
                {
                    "destination": "/proc",
                    "type": "proc",
                    "source": "proc"
                },
                {
                    "destination": "/dev",
                    "type": "tmpfs",
                    "source": "tmpfs",
                    "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]
                },
                {
                    "destination": "/tmp",
                    "type": "tmpfs",
                    "source": "tmpfs",
                    "options": ["nosuid", "nodev", "noexec", "mode=1777", "size=32m"]
                },
                {
                    "destination": "/app/server",
                    "type": "bind",
                    "source": spec.binary_path.to_string_lossy(),
                    "options": ["bind", "ro"]
                },
                {
                    "destination": "/data",
                    "type": "bind",
                    "source": spec.data_dir.to_string_lossy(),
                    "options": ["bind", "rw", "nosuid", "nodev", "noexec"]
                },
                {
                    "destination": "/run/nisse",
                    "type": "bind",
                    "source": spec.run_dir.to_string_lossy(),
                    "options": ["bind", "rw", "nosuid", "nodev", "noexec"]
                }
            ],
            "linux": linux
        });

        let config_path = bundle_dir.join("config.json");
        fs::write(&config_path, serde_json::to_vec_pretty(&config)?)?;
        debug!(bundle = %bundle_dir.display(), id = %spec.id, "generated hardened OCI bundle");
        Ok(bundle_dir)
    }

    async fn runsc_delete_force(&self, id: &str) {
        let mut cmd = Command::new(&self.runsc_bin);
        cmd.args(self.base_runsc_args());
        cmd.args(["delete", "--force", id]);
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
        let _ = cmd.status().await;
    }

    async fn runsc_kill(&self, id: &str, signal: &str) -> Result<()> {
        let mut cmd = Command::new(&self.runsc_bin);
        cmd.args(self.base_runsc_args());
        cmd.args(["kill", id, signal]);
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
        let _ = cmd.status().await;
        Ok(())
    }
}

#[async_trait]
impl SandboxBackend for GvisorBackend {
    async fn start(&self, spec: SandboxSpec) -> Result<()> {
        fs::create_dir_all(self.paths.runsc_state_dir())?;
        // Ensure no leftover container state with the same ID
        self.runsc_delete_force(&spec.id).await;

        let bundle_dir = self.prepare_bundle(&spec)?;

        let mut cmd = Command::new(&self.runsc_bin);
        cmd.args(self.base_runsc_args());
        cmd.arg("run");
        cmd.arg("--bundle");
        cmd.arg(&bundle_dir);
        cmd.arg(&spec.id);
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn runsc for sandbox '{}'", spec.id))?;
        let pid = child.id();

        if let Some(stdout) = child.stdout.take() {
            spawn_log_pump(stdout, spec.log_file.clone(), "stdout");
        }
        if let Some(stderr) = child.stderr.take() {
            spawn_log_pump(stderr, spec.log_file.clone(), "stderr");
        }

        info!(id = %spec.id, slug = %spec.slug, pid = ?pid, rootless = self.rootless, "started gVisor sandbox");
        self.running.lock().await.insert(
            spec.id,
            RunningSandbox {
                child,
                bundle_dir,
                pid,
            },
        );
        Ok(())
    }

    async fn stop(&self, id: &str, grace: Duration) -> Result<()> {
        // Send graceful SIGTERM via runsc so the app closes SQLite cleanly
        let _ = self.runsc_kill(id, "SIGTERM").await;

        let entry = self.running.lock().await.remove(id);
        if let Some(mut running) = entry {
            let exited = tokio::time::timeout(grace, running.child.wait()).await;
            match exited {
                Ok(Ok(status)) => {
                    debug!(id = %id, status = %status, "gVisor sandbox exited gracefully");
                }
                _ => {
                    warn!(id = %id, "gVisor sandbox did not exit in grace period; sending SIGKILL");
                    let _ = self.runsc_kill(id, "SIGKILL").await;
                    let _ = running.child.kill().await;
                    let _ = running.child.wait().await;
                }
            }
            let _ = fs::remove_dir_all(&running.bundle_dir);
        }

        self.runsc_delete_force(id).await;
        Ok(())
    }

    async fn is_running(&self, id: &str) -> bool {
        let mut guard = self.running.lock().await;
        if let Some(entry) = guard.get_mut(id) {
            match entry.child.try_wait() {
                Ok(Some(_)) => {
                    // Process already exited
                    guard.remove(id);
                    false
                }
                Ok(None) => true,
                Err(_) => false,
            }
        } else {
            false
        }
    }

    async fn stats(&self, id: &str) -> Result<SandboxStats> {
        let pid = {
            let mut guard = self.running.lock().await;
            if let Some(entry) = guard.get_mut(id) {
                match entry.child.try_wait() {
                    Ok(None) => entry.pid,
                    _ => {
                        guard.remove(id);
                        return Ok(SandboxStats::default());
                    }
                }
            } else {
                return Ok(SandboxStats::default());
            }
        };

        // Prefer cgroups v2 memory/cpu if available, else sum RSS/CPU from /proc tree
        if let Some(cg) = read_cgroup_stats(id) {
            return Ok(SandboxStats {
                memory_bytes: cg.0,
                cpu_millis: cg.1,
                running: true,
            });
        }

        if let Some(p) = pid {
            let (mem, cpu) = read_proc_tree_stats(p);
            return Ok(SandboxStats {
                memory_bytes: mem,
                cpu_millis: cpu,
                running: true,
            });
        }

        Ok(SandboxStats {
            running: true,
            ..Default::default()
        })
    }
}

/// Runs diagnostic checks for `nisse doctor`, including verifying `runsc --version`
/// and running a live gVisor sandbox check.
pub async fn run_doctor(paths: &DataPaths) -> DoctorReport {
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let arch = std::env::consts::ARCH.to_string();
    let rootless = unsafe { libc::geteuid() != 0 };
    let cgroups_v2 = Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
    let runsc_path = find_runsc(paths);
    let runtime_base_ready = runtime_base_is_ready(paths);

    let runsc_version = if let Some(ref bin) = runsc_path {
        Command::new(bin)
            .arg("--version")
            .output()
            .await
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.lines().next().unwrap_or("").trim().to_string())
    } else {
        None
    };

    let (smoke_test_ok, smoke_test_detail) = if let Some(ref bin) = runsc_path {
        // Test runsc systrap with a minimal `runsc do` invocation (or validate flags)
        let mut cmd = Command::new(bin);
        cmd.args([
            &format!("--root={}", paths.runsc_state_dir().display()),
            "--platform=systrap",
            "--network=none",
            "--host-uds=create",
            "--directfs=false",
            "--oci-seccomp=true",
        ]);
        if rootless {
            cmd.args(["--rootless", "--ignore-cgroups"]);
        }
        cmd.args(["do", "--", "/bin/true"]);
        match cmd.output().await {
            Ok(out) if out.status.success() => (true, "systrap sandbox executed cleanly".to_string()),
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                (false, format!("runsc do failed ({}): {err}", out.status))
            }
            Err(e) => (false, format!("failed to execute runsc: {e}")),
        }
    } else {
        (false, "runsc not installed (run `nisse setup`)".to_string())
    };

    DoctorReport {
        kernel,
        arch,
        rootless,
        cgroups_v2,
        runsc_path,
        runsc_version,
        runtime_base_ready,
        smoke_test_ok,
        smoke_test_detail,
    }
}

fn chown_path(path: &Path, uid: u32, gid: u32) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let cpath = CString::new(path.as_os_str().as_bytes())?;
    let rc = unsafe { libc::chown(cpath.as_ptr(), uid, gid) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("chown failed for {}", path.display()));
    }
    Ok(())
}

fn chown_recursive(dir: &Path, uid: u32, gid: u32) -> Result<()> {
    chown_path(dir, uid, gid)?;
    if dir.is_dir() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                chown_recursive(&path, uid, gid)?;
            } else {
                chown_path(&path, uid, gid)?;
            }
        }
    }
    Ok(())
}

fn read_cgroup_stats(container_id: &str) -> Option<(u64, u64)> {
    // Check common cgroups v2 locations where runsc places containers
    let candidates = [
        PathBuf::from("/sys/fs/cgroup").join(container_id),
        PathBuf::from("/sys/fs/cgroup/nisse").join(container_id),
    ];
    for cg in candidates {
        if cg.join("memory.current").exists() {
            let mem = fs::read_to_string(cg.join("memory.current"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            let cpu_usec = fs::read_to_string(cg.join("cpu.stat"))
                .ok()
                .and_then(|s| {
                    s.lines()
                        .find(|l| l.starts_with("usage_usec "))
                        .and_then(|l| l.split_whitespace().nth(1))
                        .and_then(|v| v.parse::<u64>().ok())
                })
                .unwrap_or(0);
            return Some((mem, cpu_usec / 1000));
        }
    }
    None
}

fn read_proc_tree_stats(root_pid: u32) -> (u64, u64) {
    // Sum VmRSS and utime+stime across root_pid and its direct children (runsc + sentry + gofer)
    let mut pids = vec![root_pid];
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            if let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() {
                if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
                    if let Some(after_comm) = stat.rfind(')') {
                        let fields: Vec<&str> = stat[after_comm + 2..].split_whitespace().collect();
                        // field[1] is ppid
                        if let Some(ppid_str) = fields.get(1) {
                            if ppid_str.parse::<u32>().ok() == Some(root_pid) {
                                pids.push(pid);
                            }
                        }
                    }
                }
            }
        }
    }

    let mut total_rss_bytes = 0u64;
    let mut total_cpu_ticks = 0u64;
    for pid in pids {
        if let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(kb) = rest.split_whitespace().next().and_then(|v| v.parse::<u64>().ok()) {
                        total_rss_bytes += kb * 1024;
                    }
                }
            }
        }
        if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
            if let Some(after_comm) = stat.rfind(')') {
                let fields: Vec<&str> = stat[after_comm + 2..].split_whitespace().collect();
                // utime is field[11], stime is field[12] (0-indexed after state)
                let utime = fields.get(11).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                let stime = fields.get(12).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                total_cpu_ticks += utime + stime;
            }
        }
    }
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
    let cpu_millis = (total_cpu_ticks * 1000) / hz;
    (total_rss_bytes, cpu_millis)
}
