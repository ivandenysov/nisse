use anyhow::{bail, Context, Result};
use chrono::Utc;
use nisse_core::{BackupRecord, DataPaths, Database};
use rand::Rng;
use rusqlite::Connection;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use tracing::info;

const MAX_BACKUPS_PER_APP: usize = 20;

/// Takes a consistent online SQLite snapshot via `VACUUM INTO` and compresses it
/// to `<data_root>/apps/<slug>/backups/<id>.db.zst`.
///
/// Returns `Ok(None)` if the app has no `app.db` file yet.
pub fn create_backup(
    db: &Database,
    paths: &DataPaths,
    slug: &str,
    release_id: Option<&str>,
    trigger: &str,
) -> Result<Option<BackupRecord>> {
    let live_db = paths.app_db_path(slug);
    if !live_db.is_file() {
        return Ok(None);
    }

    let backups_dir = paths.app_backups_dir(slug);
    fs::create_dir_all(&backups_dir)?;

    let now = Utc::now();
    let suffix: u32 = rand::rng().random_range(1000..9999);
    let id = format!("bkp_{}_{}", now.format("%Y%m%d%H%M%S"), suffix);

    let tmp_snapshot = backups_dir.join(format!("{id}.tmp.db"));
    let final_zst = backups_dir.join(format!("{id}.db.zst"));

    vacuum_into(&live_db, &tmp_snapshot)?;

    let compress_res = compress_file_zstd(&tmp_snapshot, &final_zst);
    let _ = fs::remove_file(&tmp_snapshot);
    compress_res?;

    let size_bytes = fs::metadata(&final_zst)?.len();
    let record = BackupRecord {
        id: id.clone(),
        slug: slug.to_string(),
        release_id: release_id.map(str::to_string),
        trigger: trigger.to_string(),
        file_path: final_zst.to_string_lossy().to_string(),
        size_bytes,
        created_at: now.timestamp(),
    };
    db.insert_backup(&record)?;
    prune_old_backups(db, slug)?;

    info!(slug = %slug, backup_id = %id, size_bytes, "created online SQLite backup");
    Ok(Some(record))
}

/// Clones `src_db` consistently into `dst_dir/app.db` using `VACUUM INTO` so an
/// ephemeral pre-deploy test sandbox can exercise migrations/queries safely.
pub fn clone_db_for_test(src_db: &Path, dst_dir: &Path) -> Result<()> {
    fs::create_dir_all(dst_dir)?;
    if !src_db.is_file() {
        return Ok(());
    }
    let dst_db = dst_dir.join("app.db");
    vacuum_into(src_db, &dst_db)
}

/// Restores a `.db.zst` backup into `<data_root>/apps/<slug>/data/app.db`.
/// The caller MUST stop the app sandbox before calling this function.
pub fn restore_backup(paths: &DataPaths, slug: &str, backup: &BackupRecord) -> Result<()> {
    let src_zst = Path::new(&backup.file_path);
    if !src_zst.is_file() {
        bail!("backup archive missing at '{}'", src_zst.display());
    }

    let data_dir = paths.app_data_dir(slug);
    fs::create_dir_all(&data_dir)?;
    let staging = data_dir.join("app.db.restoring");
    decompress_file_zstd(src_zst, &staging)?;

    // Verify SQLite magic header before replacing live DB
    {
        let mut f = File::open(&staging)?;
        let mut magic = [0u8; 16];
        f.read_exact(&mut magic)
            .context("restored backup is too small to be a valid SQLite database")?;
        if &magic != b"SQLite format 3\0" {
            let _ = fs::remove_file(&staging);
            bail!("backup '{}' is not a valid SQLite 3 database", backup.id);
        }
    }

    // Clear stale WAL/SHM files so SQLite opens the restored snapshot cleanly
    let live_db = paths.app_db_path(slug);
    for suffix in ["-wal", "-shm"] {
        let sidecar = data_dir.join(format!("app.db{suffix}"));
        if sidecar.exists() {
            let _ = fs::remove_file(sidecar);
        }
    }

    fs::rename(&staging, &live_db)?;
    info!(slug = %slug, backup_id = %backup.id, "restored SQLite backup");
    Ok(())
}

fn vacuum_into(src_db: &Path, dst_db: &Path) -> Result<()> {
    if dst_db.exists() {
        let _ = fs::remove_file(dst_db);
    }
    let conn = Connection::open(src_db)
        .with_context(|| format!("failed to open source SQLite db '{}'", src_db.display()))?;
    conn.busy_timeout(std::time::Duration::from_secs(10))?;
    let escaped = dst_db
        .to_str()
        .context("non-utf8 snapshot path")?
        .replace('\'', "''");
    conn.execute(&format!("VACUUM INTO '{escaped}'"), [])
        .with_context(|| format!("VACUUM INTO failed for '{}'", src_db.display()))?;
    Ok(())
}

fn compress_file_zstd(src: &Path, dst: &Path) -> Result<()> {
    let mut input = File::open(src)?;
    let output = File::create(dst)?;
    let mut encoder = zstd::stream::Encoder::new(output, 3)?;
    std::io::copy(&mut input, &mut encoder)?;
    let mut out = encoder.finish()?;
    out.flush()?;
    Ok(())
}

fn decompress_file_zstd(src: &Path, dst: &Path) -> Result<()> {
    let input = File::open(src)?;
    let mut decoder = zstd::stream::Decoder::new(input)?;
    let mut output = File::create(dst)?;
    std::io::copy(&mut decoder, &mut output)?;
    output.flush()?;
    Ok(())
}

fn prune_old_backups(db: &Database, slug: &str) -> Result<()> {
    let backups = db.list_backups(slug)?;
    if backups.len() > MAX_BACKUPS_PER_APP {
        for old in &backups[MAX_BACKUPS_PER_APP..] {
            let _ = fs::remove_file(&old.file_path);
            let _ = db.delete_backup_record(&old.id);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn online_vacuum_backup_and_restore_under_wal() {
        let tmp = tempdir().unwrap();
        let paths = DataPaths::new(tmp.path());
        paths.ensure_base_dirs().unwrap();
        paths.ensure_app_dirs("notes").unwrap();
        let control_db = Database::open(&paths.db_path()).unwrap();
        control_db.create_app("notes").unwrap();

        // Simulate an active WAL SQLite app writing rows
        let app_db_path = paths.app_db_path("notes");
        let app_conn = Connection::open(&app_db_path).unwrap();
        app_conn
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);
                 INSERT INTO notes (body) VALUES ('v1 note');",
            )
            .unwrap();

        // Take online backup while app_conn is still open in WAL mode
        let backup = create_backup(&control_db, &paths, "notes", Some("rel_1"), "pre_deploy")
            .unwrap()
            .expect("backup should be created");
        assert!(backup.size_bytes > 0);

        // Mutate DB after backup
        app_conn
            .execute("INSERT INTO notes (body) VALUES ('v2 bad note')", [])
            .unwrap();
        drop(app_conn);

        // Restore v1 backup
        restore_backup(&paths, "notes", &backup).unwrap();

        let check_conn = Connection::open(&app_db_path).unwrap();
        let count: i64 = check_conn
            .query_row("SELECT COUNT(*) FROM notes", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);
    }
}
