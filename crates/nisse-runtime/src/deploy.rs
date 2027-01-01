use anyhow::{bail, Context, Result};
use chrono::Utc;
use nisse_core::{
    sha256_file, validate_elf_for_host, AppRecord, AppStatus, BackupRecord, DataPaths, Database,
    ReleaseRecord,
};
use nisse_sandbox::{SandboxBackend, SandboxSpec};
use rand::Rng;
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tracing::{error, info, warn};

use crate::backup::{clone_db_for_test, create_backup, restore_backup};
use crate::health::wait_for_healthy;
use crate::routing::{RouteEntry, RouteState, RoutingTable};

const STOP_GRACE: Duration = Duration::from_secs(5);
const HEALTH_TIMEOUT: Duration = Duration::from_secs(15);

pub fn live_sandbox_id(slug: &str) -> String {
    format!("nisse-app-{slug}")
}

/// Coordinates app lifecycle: deploy, pre-deploy health test on cloned DB,
/// stop-and-swap cutover, rollback, start/stop/restart, and backups.
pub struct RuntimeManager {
    paths: DataPaths,
    db: Database,
    backend: Arc<dyn SandboxBackend>,
    routes: RoutingTable,
    app_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl RuntimeManager {
    pub fn new(
        paths: DataPaths,
        db: Database,
        backend: Arc<dyn SandboxBackend>,
        routes: RoutingTable,
    ) -> Self {
        Self {
            paths,
            db,
            backend,
            routes,
            app_locks: Mutex::new(HashMap::new()),
        }
    }

    pub fn db(&self) -> &Database {
        &self.db
    }

    pub fn paths(&self) -> &DataPaths {
        &self.paths
    }

    pub fn routes(&self) -> &RoutingTable {
        &self.routes
    }

    pub fn backend(&self) -> &Arc<dyn SandboxBackend> {
        &self.backend
    }

    async fn lock_app(&self, slug: &str) -> Arc<Mutex<()>> {
        let mut guard = self.app_locks.lock().await;
        guard
            .entry(slug.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    pub async fn create_app(&self, slug: &str) -> Result<AppRecord> {
        let app = self.db.create_app(slug)?;
        self.paths.ensure_app_dirs(slug)?;
        Ok(app)
    }

    pub async fn delete_app(&self, slug: &str) -> Result<()> {
        let app_lock = self.lock_app(slug).await;
        let _guard = app_lock.lock().await;

        self.routes.remove_route(slug);
        let _ = self.backend.stop(&live_sandbox_id(slug), STOP_GRACE).await;
        self.db.delete_app(slug)?;

        let _ = fs::remove_dir_all(self.paths.app_dir(slug));
        let _ = fs::remove_dir_all(self.paths.app_run_dir(slug));
        Ok(())
    }

    /// Deploys a single Linux binary for `slug`:
    /// 1. Validates ELF header & copies immutable release binary.
    /// 2. Snapshots live `app.db` (`VACUUM INTO -> .db.zst`).
    /// 3. Boots ephemeral gVisor test sandbox with cloned `app.db` and checks `GET /health`.
    /// 4. On pass: marks route deploying (`503`), stops v1, starts v2 on live `app.db`,
    ///    verifies `GET /health`, and switches route (auto-reverting to v1 on failure).
    pub async fn deploy(&self, slug: &str, source_binary: &Path) -> Result<ReleaseRecord> {
        let app_lock = self.lock_app(slug).await;
        let _guard = app_lock.lock().await;

        let app = self
            .db
            .get_app(slug)?
            .with_context(|| format!("app '{slug}' does not exist; run `nisse app create {slug}` first"))?;
        self.paths.ensure_app_dirs(slug)?;

        validate_elf_for_host(source_binary)?;
        let sha = sha256_file(source_binary)?;

        let now = Utc::now();
        let rand_part: u32 = rand::rng().random_range(1000..9999);
        let rel_id = format!("rel_{}_{}", now.format("%Y%m%d%H%M%S"), rand_part);
        let rel_binary = self.paths.app_release_binary(slug, &rel_id);

        fs::copy(source_binary, &rel_binary).with_context(|| {
            format!(
                "failed to copy binary '{}' to '{}'",
                source_binary.display(),
                rel_binary.display()
            )
        })?;
        fs::set_permissions(&rel_binary, fs::Permissions::from_mode(0o555))?;

        // Snapshot current DB before deploying so rollback can restore pre-deploy state
        let pre_backup = create_backup(
            &self.db,
            &self.paths,
            slug,
            app.active_release_id.as_deref(),
            "pre_deploy",
        )?;

        let mut release = ReleaseRecord {
            id: rel_id.clone(),
            slug: slug.to_string(),
            binary_sha256: sha,
            status: "testing".to_string(),
            test_log: String::new(),
            pre_deploy_backup_id: pre_backup.as_ref().map(|b| b.id.clone()),
            created_at: now.timestamp(),
        };
        self.db.insert_release(&release)?;

        // Phase A: Pre-deploy health check in an isolated test sandbox against cloned app.db
        info!(slug = %slug, release = %rel_id, "running pre-deploy health check on cloned DB");
        if let Err(test_err) = self.run_pre_deploy_test(&app, &rel_id, &rel_binary).await {
            let msg = test_err.to_string();
            warn!(slug = %slug, release = %rel_id, error = %msg, "pre-deploy check failed; aborting deploy");
            self.db
                .update_release_status(&rel_id, "failed", Some(&msg))?;
            bail!("pre-deploy check failed (live app untouched): {msg}");
        }
        self.db
            .update_release_status(&rel_id, "tested", Some("GET /health 2xx on cloned DB"))?;

        // Phase B: Stop-and-swap cutover
        let prev_release_id = app.active_release_id.clone();
        let live_sock = self.paths.app_socket_path(slug);
        self.routes.set_route(
            slug,
            RouteEntry {
                state: RouteState::Deploying,
                socket_path: live_sock.clone(),
            },
        );
        self.db.set_app_status(slug, AppStatus::Deploying)?;

        let sid = live_sandbox_id(slug);
        let _ = self.backend.stop(&sid, STOP_GRACE).await;

        let live_spec = self.make_live_spec(&app, &rel_binary);
        if let Err(start_err) = self.start_and_verify(&live_spec, &live_sock).await {
            error!(slug = %slug, release = %rel_id, error = %start_err, "live cutover failed; reverting");
            let _ = self.backend.stop(&sid, STOP_GRACE).await;
            self.db
                .update_release_status(&rel_id, "failed", Some(&start_err.to_string()))?;

            // Auto-revert to previous release if one existed
            if let Some(prev_id) = prev_release_id {
                let prev_bin = self.paths.app_release_binary(slug, &prev_id);
                if prev_bin.is_file() {
                    let prev_spec = self.make_live_spec(&app, &prev_bin);
                    if self.start_and_verify(&prev_spec, &live_sock).await.is_ok() {
                        self.routes.set_route(
                            slug,
                            RouteEntry {
                                state: RouteState::Active,
                                socket_path: live_sock,
                            },
                        );
                        self.db
                            .set_active_release(slug, Some(&prev_id), AppStatus::Running)?;
                        bail!("live startup failed (auto-reverted to {prev_id}): {start_err}");
                    }
                }
            }
            self.routes.remove_route(slug);
            self.db.set_app_status(slug, AppStatus::Crashed)?;
            bail!("live startup failed: {start_err}");
        }

        if let Some(prev_id) = prev_release_id {
            let _ = self.db.update_release_status(&prev_id, "superseded", None);
        }
        self.db.update_release_status(&rel_id, "active", None)?;
        self.db
            .set_active_release(slug, Some(&rel_id), AppStatus::Running)?;
        self.routes.set_route(
            slug,
            RouteEntry {
                state: RouteState::Active,
                socket_path: live_sock,
            },
        );

        release.status = "active".to_string();
        release.test_log = "GET /health 2xx on cloned DB".to_string();
        info!(slug = %slug, release = %rel_id, "deploy is live");
        Ok(release)
    }

    async fn run_pre_deploy_test(
        &self,
        app: &AppRecord,
        rel_id: &str,
        rel_binary: &Path,
    ) -> Result<()> {
        let test_tmp = tempfile::Builder::new()
            .prefix(&format!("test-{}-{rel_id}-", app.slug))
            .tempdir_in(self.paths.bundles_dir())?;

        let test_data = test_tmp.path().join("data");
        let test_run = test_tmp.path().join("run");
        let test_log = test_tmp.path().join("test.log");
        fs::create_dir_all(&test_data)?;
        fs::create_dir_all(&test_run)?;

        clone_db_for_test(&self.paths.app_db_path(&app.slug), &test_data)?;

        let test_id = format!("nisse-test-{}-{rel_id}", app.slug);
        let spec = SandboxSpec {
            id: test_id.clone(),
            slug: app.slug.clone(),
            binary_path: rel_binary.to_path_buf(),
            data_dir: test_data,
            run_dir: test_run.clone(),
            log_file: test_log.clone(),
            memory_mb: app.memory_mb,
            cpu_millicores: app.cpu_millicores,
        };

        let sock = test_run.join("app.sock");
        let result = self.start_and_verify(&spec, &sock).await;
        let _ = self.backend.stop(&test_id, Duration::from_secs(3)).await;

        if let Err(err) = result {
            let log_tail = fs::read_to_string(&test_log).unwrap_or_default();
            if log_tail.trim().is_empty() {
                return Err(err);
            }
            bail!("{err}\n--- test sandbox logs ---\n{}", log_tail.trim());
        }
        Ok(())
    }

    async fn start_and_verify(&self, spec: &SandboxSpec, socket_path: &Path) -> Result<()> {
        self.backend.start(spec.clone()).await?;
        wait_for_healthy(self.backend.as_ref(), &spec.id, socket_path, HEALTH_TIMEOUT).await
    }

    fn make_live_spec(&self, app: &AppRecord, binary_path: &Path) -> SandboxSpec {
        SandboxSpec {
            id: live_sandbox_id(&app.slug),
            slug: app.slug.clone(),
            binary_path: binary_path.to_path_buf(),
            data_dir: self.paths.app_data_dir(&app.slug),
            run_dir: self.paths.app_run_dir(&app.slug),
            log_file: self.paths.app_log_file(&app.slug),
            memory_mb: app.memory_mb,
            cpu_millicores: app.cpu_millicores,
        }
    }

    pub async fn rollback(
        &self,
        slug: &str,
        target_release_id: Option<&str>,
        restore_data: bool,
    ) -> Result<ReleaseRecord> {
        let app_lock = self.lock_app(slug).await;
        let _guard = app_lock.lock().await;

        let app = self
            .db
            .get_app(slug)?
            .with_context(|| format!("app '{slug}' not found"))?;
        let releases = self.db.list_releases(slug)?;

        let target = match target_release_id {
            Some(id) => releases
                .iter()
                .find(|r| r.id == id)
                .cloned()
                .with_context(|| format!("release '{id}' not found for app '{slug}'"))?,
            None => releases
                .iter()
                .find(|r| {
                    Some(r.id.as_str()) != app.active_release_id.as_deref()
                        && r.status != "failed"
                })
                .cloned()
                .with_context(|| format!("no previous successful release to roll back to for '{slug}'"))?,
        };

        let target_bin = self.paths.app_release_binary(slug, &target.id);
        if !target_bin.is_file() {
            bail!("release binary missing on disk at '{}'", target_bin.display());
        }

        // Determine backup to restore if `--restore-data` was requested
        let backup_to_restore = if restore_data {
            let current_rel = app
                .active_release_id
                .as_deref()
                .and_then(|cur| releases.iter().find(|r| r.id == cur));

            let bkp_id = current_rel
                .and_then(|r| r.pre_deploy_backup_id.clone())
                .or_else(|| {
                    self.db
                        .list_backups(slug)
                        .ok()
                        .and_then(|list| {
                            list.into_iter()
                                .find(|b| b.release_id.as_deref() == Some(target.id.as_str()))
                                .map(|b| b.id)
                        })
                })
                .with_context(|| {
                    format!(
                        "no matching pre-deploy backup found to restore data for release '{}'",
                        target.id
                    )
                })?;

            Some(
                self.db
                    .get_backup(&bkp_id)?
                    .with_context(|| format!("backup '{bkp_id}' not found"))?,
            )
        } else {
            None
        };

        let live_sock = self.paths.app_socket_path(slug);
        self.routes.set_route(
            slug,
            RouteEntry {
                state: RouteState::Deploying,
                socket_path: live_sock.clone(),
            },
        );
        self.db.set_app_status(slug, AppStatus::Deploying)?;

        let sid = live_sandbox_id(slug);
        let _ = self.backend.stop(&sid, STOP_GRACE).await;

        if let Some(ref bkp) = backup_to_restore {
            restore_backup(&self.paths, slug, bkp)?;
        }

        let spec = self.make_live_spec(&app, &target_bin);
        if let Err(err) = self.start_and_verify(&spec, &live_sock).await {
            let _ = self.backend.stop(&sid, STOP_GRACE).await;
            self.routes.remove_route(slug);
            self.db.set_app_status(slug, AppStatus::Crashed)?;
            bail!("rollback target '{}' failed healthcheck: {err}", target.id);
        }

        if let Some(prev_active) = app.active_release_id.as_deref() {
            if prev_active != target.id {
                let _ = self.db.update_release_status(prev_active, "rolled_back", None);
            }
        }
        self.db.update_release_status(&target.id, "active", None)?;
        self.db
            .set_active_release(slug, Some(&target.id), AppStatus::Running)?;
        self.routes.set_route(
            slug,
            RouteEntry {
                state: RouteState::Active,
                socket_path: live_sock,
            },
        );

        let mut updated = target;
        updated.status = "active".to_string();
        info!(slug = %slug, release = %updated.id, restore_data, "rollback complete");
        Ok(updated)
    }

    pub async fn start_app(&self, slug: &str) -> Result<()> {
        let app_lock = self.lock_app(slug).await;
        let _guard = app_lock.lock().await;
        self.start_app_unlocked(slug).await
    }

    async fn start_app_unlocked(&self, slug: &str) -> Result<()> {
        let app = self
            .db
            .get_app(slug)?
            .with_context(|| format!("app '{slug}' not found"))?;
        let rel_id = app
            .active_release_id
            .as_deref()
            .with_context(|| format!("app '{slug}' has no deployed release"))?;
        let bin = self.paths.app_release_binary(slug, rel_id);
        if !bin.is_file() {
            bail!("active release binary missing at '{}'", bin.display());
        }

        let sid = live_sandbox_id(slug);
        if self.backend.is_running(&sid).await {
            return Ok(());
        }

        let sock = self.paths.app_socket_path(slug);
        let spec = self.make_live_spec(&app, &bin);
        self.start_and_verify(&spec, &sock).await?;
        self.db.set_app_status(slug, AppStatus::Running)?;
        self.routes.set_route(
            slug,
            RouteEntry {
                state: RouteState::Active,
                socket_path: sock,
            },
        );
        Ok(())
    }

    pub async fn stop_app(&self, slug: &str) -> Result<()> {
        let app_lock = self.lock_app(slug).await;
        let _guard = app_lock.lock().await;

        let _ = self
            .db
            .get_app(slug)?
            .with_context(|| format!("app '{slug}' not found"))?;
        self.routes.remove_route(slug);
        self.backend.stop(&live_sandbox_id(slug), STOP_GRACE).await?;
        self.db.set_app_status(slug, AppStatus::Stopped)?;
        Ok(())
    }

    pub async fn restart_app(&self, slug: &str) -> Result<()> {
        let app_lock = self.lock_app(slug).await;
        let _guard = app_lock.lock().await;

        let app = self
            .db
            .get_app(slug)?
            .with_context(|| format!("app '{slug}' not found"))?;
        let rel_id = app
            .active_release_id
            .as_deref()
            .with_context(|| format!("app '{slug}' has no deployed release"))?;
        let bin = self.paths.app_release_binary(slug, rel_id);
        let sock = self.paths.app_socket_path(slug);

        self.routes.set_route(
            slug,
            RouteEntry {
                state: RouteState::Deploying,
                socket_path: sock.clone(),
            },
        );
        let _ = self.backend.stop(&live_sandbox_id(slug), STOP_GRACE).await;

        let spec = self.make_live_spec(&app, &bin);
        if let Err(err) = self.start_and_verify(&spec, &sock).await {
            self.routes.remove_route(slug);
            self.db.set_app_status(slug, AppStatus::Crashed)?;
            return Err(err);
        }

        self.db.set_app_status(slug, AppStatus::Running)?;
        self.routes.set_route(
            slug,
            RouteEntry {
                state: RouteState::Active,
                socket_path: sock,
            },
        );
        Ok(())
    }

    pub async fn create_manual_backup(&self, slug: &str) -> Result<BackupRecord> {
        let app_lock = self.lock_app(slug).await;
        let _guard = app_lock.lock().await;

        let app = self
            .db
            .get_app(slug)?
            .with_context(|| format!("app '{slug}' not found"))?;
        create_backup(
            &self.db,
            &self.paths,
            slug,
            app.active_release_id.as_deref(),
            "manual",
        )?
        .with_context(|| format!("app '{slug}' does not have a database at /data/app.db yet"))
    }

    pub async fn restore_manual_backup(&self, slug: &str, backup_id: &str) -> Result<()> {
        let app_lock = self.lock_app(slug).await;
        let _guard = app_lock.lock().await;

        let app = self
            .db
            .get_app(slug)?
            .with_context(|| format!("app '{slug}' not found"))?;
        let backup = self
            .db
            .get_backup(backup_id)?
            .with_context(|| format!("backup '{backup_id}' not found"))?;
        if backup.slug != slug {
            bail!("backup '{backup_id}' does not belong to app '{slug}'");
        }

        let was_running = app.status == AppStatus::Running;
        if was_running {
            let sock = self.paths.app_socket_path(slug);
            self.routes.set_route(
                slug,
                RouteEntry {
                    state: RouteState::Deploying,
                    socket_path: sock,
                },
            );
            let _ = self.backend.stop(&live_sandbox_id(slug), STOP_GRACE).await;
        }

        restore_backup(&self.paths, slug, &backup)?;

        if was_running {
            self.start_app_unlocked(slug).await?;
        }
        Ok(())
    }

    /// Starts all apps marked as `running` in `nisse.db` when `nisse serve` starts.
    pub async fn restore_running_on_boot(&self) {
        let apps = match self.db.list_apps() {
            Ok(a) => a,
            Err(e) => {
                error!(error = %e, "failed to load apps on boot");
                return;
            }
        };
        for app in apps {
            if app.status == AppStatus::Running && app.active_release_id.is_some() {
                info!(slug = %app.slug, "restoring running app on daemon startup");
                if let Err(e) = self.start_app(&app.slug).await {
                    error!(slug = %app.slug, error = %e, "failed to restore app on boot");
                    let _ = self.db.set_app_status(&app.slug, AppStatus::Crashed);
                }
            }
        }
    }

    pub async fn shutdown_all(&self) {
        if let Ok(apps) = self.db.list_apps() {
            for app in apps {
                let sid = live_sandbox_id(&app.slug);
                if self.backend.is_running(&sid).await {
                    info!(slug = %app.slug, "stopping app sandbox for daemon shutdown");
                    let _ = self.backend.stop(&sid, STOP_GRACE).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use nisse_sandbox::SandboxStats;
    use rusqlite::Connection;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;
    use tokio::task::JoinHandle;

    /// In-process fake sandbox backend that binds a real Unix socket at `spec.run_dir/app.sock`
    /// and responds 200 or 500 to `GET /health` based on a toggle, while touching `app.db`.
    struct FakeBackend {
        healthy: AtomicBool,
        tasks: Mutex<HashMap<String, JoinHandle<()>>>,
    }

    impl FakeBackend {
        fn new(healthy: bool) -> Self {
            Self {
                healthy: AtomicBool::new(healthy),
                tasks: Mutex::new(HashMap::new()),
            }
        }
    }

    #[async_trait]
    impl SandboxBackend for FakeBackend {
        async fn start(&self, spec: SandboxSpec) -> Result<()> {
            fs::create_dir_all(&spec.data_dir)?;
            fs::create_dir_all(&spec.run_dir)?;
            let sock = spec.run_dir.join("app.sock");
            let _ = fs::remove_file(&sock);

            let ok = self.healthy.load(Ordering::SeqCst);
            if ok {
                let conn = Connection::open(spec.data_dir.join("app.db"))?;
                conn.execute_batch(
                    "PRAGMA journal_mode = WAL;
                     CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);",
                )?;
            }

            let listener = UnixListener::bind(&sock)?;
            let handle = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let mut buf = [0u8; 512];
                    let _ = stream.read(&mut buf).await;
                    let resp = if ok {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".as_slice()
                    } else {
                        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\nfail"
                            .as_slice()
                    };
                    let _ = stream.write_all(resp).await;
                }
            });
            self.tasks.lock().await.insert(spec.id, handle);
            Ok(())
        }

        async fn stop(&self, id: &str, _grace: Duration) -> Result<()> {
            if let Some(h) = self.tasks.lock().await.remove(id) {
                h.abort();
            }
            Ok(())
        }

        async fn is_running(&self, id: &str) -> bool {
            self.tasks.lock().await.contains_key(id)
        }

        async fn stats(&self, id: &str) -> Result<SandboxStats> {
            Ok(SandboxStats {
                running: self.is_running(id).await,
                memory_bytes: 1024 * 1024,
                cpu_millis: 5,
            })
        }
    }

    #[tokio::test]
    async fn deploy_abort_on_bad_v2_and_rollback_with_data_restore() {
        let tmp = tempdir().unwrap();
        let paths = DataPaths::new(tmp.path());
        paths.ensure_base_dirs().unwrap();
        let db = Database::open(&paths.db_path()).unwrap();
        let backend = Arc::new(FakeBackend::new(true));
        let routes = RoutingTable::new();
        let rt = RuntimeManager::new(paths.clone(), db.clone(), backend.clone(), routes.clone());

        rt.create_app("notes").await.unwrap();

        // Use current test executable as a valid host-arch ELF binary
        let bin = std::env::current_exe().unwrap();

        // 1. Deploy v1 -> succeeds and becomes active
        let rel1 = rt.deploy("notes", &bin).await.unwrap();
        assert_eq!(rel1.status, "active");
        assert_eq!(
            routes.lookup("notes").unwrap().state,
            RouteState::Active
        );

        // Write v1 data into live app.db
        {
            let conn = Connection::open(paths.app_db_path("notes")).unwrap();
            conn.execute("INSERT INTO kv (k, v) VALUES ('ver', 'v1')", [])
                .unwrap();
        }

        // 2. Deploy broken v2 (pre-deploy health fails) -> aborts, v1 stays active!
        backend.healthy.store(false, Ordering::SeqCst);
        let bad_res = rt.deploy("notes", &bin).await;
        assert!(bad_res.is_err());
        let app_after_bad = db.get_app("notes").unwrap().unwrap();
        assert_eq!(app_after_bad.active_release_id.as_deref(), Some(rel1.id.as_str()));
        assert_eq!(app_after_bad.status, AppStatus::Running);

        // 3. Deploy healthy v2 -> succeeds & takes pre-deploy backup of v1 data
        backend.healthy.store(true, Ordering::SeqCst);
        let rel2 = rt.deploy("notes", &bin).await.unwrap();
        assert_eq!(rel2.status, "active");
        assert!(rel2.pre_deploy_backup_id.is_some());

        // Mutate live app.db under v2
        {
            let conn = Connection::open(paths.app_db_path("notes")).unwrap();
            conn.execute("UPDATE kv SET v = 'v2' WHERE k = 'ver'", [])
                .unwrap();
        }

        // 4. Rollback to v1 with restore_data = true -> restores both binary and v1 DB!
        let rolled = rt.rollback("notes", None, true).await.unwrap();
        assert_eq!(rolled.id, rel1.id);
        {
            let conn = Connection::open(paths.app_db_path("notes")).unwrap();
            let val: String = conn
                .query_row("SELECT v FROM kv WHERE k = 'ver'", [], |r| r.get(0))
                .unwrap();
            assert_eq!(val, "v1");
        }

        rt.shutdown_all().await;
    }
}
