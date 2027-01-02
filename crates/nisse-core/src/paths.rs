use std::path::{Path, PathBuf};

/// Resolves all host-side directories and files under `<data_root>`.
#[derive(Debug, Clone)]
pub struct DataPaths {
    root: PathBuf,
}

impl DataPaths {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Default data directory:
    /// - `$NISSE_DATA_DIR` if set
    /// - `/var/lib/nisse` when running as root (uid 0)
    /// - `$HOME/.local/share/nisse` otherwise
    pub fn default_root() -> PathBuf {
        if let Ok(env_dir) = std::env::var("NISSE_DATA_DIR") {
            if !env_dir.is_empty() {
                return PathBuf::from(env_dir);
            }
        }
        // Check effective uid without pulling in libc in core by reading /proc/self/status
        if is_root_user() {
            return PathBuf::from("/var/lib/nisse");
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(".local/share/nisse");
        }
        PathBuf::from("/tmp/nisse")
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn db_path(&self) -> PathBuf {
        self.root.join("nisse.db")
    }

    pub fn auth_key_path(&self) -> PathBuf {
        self.root.join("auth.key")
    }

    pub fn ipc_socket_path(&self) -> PathBuf {
        self.root.join("nisse.sock")
    }

    pub fn daemon_pid_path(&self) -> PathBuf {
        self.root.join("nisse.pid")
    }

    pub fn daemon_log_path(&self) -> PathBuf {
        self.root.join("nisse.log")
    }

    pub fn bin_dir(&self) -> PathBuf {
        self.root.join("bin")
    }

    pub fn runsc_path(&self) -> PathBuf {
        self.bin_dir().join("runsc")
    }

    pub fn certs_dir(&self) -> PathBuf {
        self.root.join("certs")
    }

    pub fn runtime_base_dir(&self) -> PathBuf {
        self.root.join("runtime-base")
    }

    pub fn runsc_state_dir(&self) -> PathBuf {
        self.root.join("runsc-state")
    }

    pub fn bundles_dir(&self) -> PathBuf {
        self.root.join("bundles")
    }

    pub fn run_dir(&self) -> PathBuf {
        self.root.join("run")
    }

    pub fn app_run_dir(&self, slug: &str) -> PathBuf {
        self.run_dir().join(slug)
    }

    pub fn app_socket_path(&self, slug: &str) -> PathBuf {
        self.app_run_dir(slug).join("app.sock")
    }

    pub fn apps_dir(&self) -> PathBuf {
        self.root.join("apps")
    }

    pub fn app_dir(&self, slug: &str) -> PathBuf {
        self.apps_dir().join(slug)
    }

    pub fn app_releases_dir(&self, slug: &str) -> PathBuf {
        self.app_dir(slug).join("releases")
    }

    pub fn app_release_binary(&self, slug: &str, release_id: &str) -> PathBuf {
        self.app_releases_dir(slug).join(release_id)
    }

    pub fn app_data_dir(&self, slug: &str) -> PathBuf {
        self.app_dir(slug).join("data")
    }

    pub fn app_db_path(&self, slug: &str) -> PathBuf {
        self.app_data_dir(slug).join("app.db")
    }

    pub fn app_backups_dir(&self, slug: &str) -> PathBuf {
        self.app_dir(slug).join("backups")
    }

    pub fn app_logs_dir(&self, slug: &str) -> PathBuf {
        self.app_dir(slug).join("logs")
    }

    pub fn app_log_file(&self, slug: &str) -> PathBuf {
        self.app_logs_dir(slug).join("app.log")
    }

    /// Ensures the base host directories exist.
    pub fn ensure_base_dirs(&self) -> std::io::Result<()> {
        for dir in [
            self.root(),
            &self.bin_dir(),
            &self.certs_dir(),
            &self.runsc_state_dir(),
            &self.bundles_dir(),
            &self.run_dir(),
            &self.apps_dir(),
        ] {
            std::fs::create_dir_all(dir)?;
        }
        Ok(())
    }

    /// Ensures all host directories for a specific app exist.
    pub fn ensure_app_dirs(&self, slug: &str) -> std::io::Result<()> {
        for dir in [
            self.app_dir(slug),
            self.app_releases_dir(slug),
            self.app_data_dir(slug),
            self.app_backups_dir(slug),
            self.app_logs_dir(slug),
            self.app_run_dir(slug),
        ] {
            std::fs::create_dir_all(dir)?;
        }
        Ok(())
    }
}

fn is_root_user() -> bool {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                // Fields: real, effective, saved, fs
                let mut parts = rest.split_whitespace();
                let _real = parts.next();
                if let Some(eff) = parts.next() {
                    return eff == "0";
                }
            }
        }
    }
    false
}
