use anyhow::Result;
use chrono::Utc;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tracing::warn;

const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024; // 10 MiB before rotation

/// Appends timestamped lines from an async reader (stdout/stderr) into `log_path`,
/// rotating to `app.log.1` when size exceeds `MAX_LOG_BYTES`.
pub fn spawn_log_pump<R>(reader: R, log_path: PathBuf, stream_label: &'static str)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        if let Some(parent) = log_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let mut lines = BufReader::new(reader).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if let Err(err) = append_log_line(&log_path, stream_label, &line) {
                warn!(path = %log_path.display(), error = %err, "failed to write app log line");
            }
        }
    });
}

pub fn append_log_line(log_path: &Path, stream: &str, line: &str) -> Result<()> {
    if let Ok(meta) = std::fs::metadata(log_path) {
        if meta.len() >= MAX_LOG_BYTES {
            let rotated = log_path.with_extension("log.1");
            let _ = std::fs::rename(log_path, rotated);
        }
    }
    let mut file: File = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)?;
    let ts = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    writeln!(file, "{ts} [{stream}] {line}")?;
    Ok(())
}
