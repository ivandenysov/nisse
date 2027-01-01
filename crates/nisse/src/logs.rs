use anyhow::{Context, Result};
use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::Path;
use std::time::Duration;

/// Prints the last `lines` lines of `log_path`, and if `follow` is true, tails new lines.
pub async fn show_logs(log_path: &Path, lines: usize, follow: bool) -> Result<()> {
    if !log_path.exists() {
        if !follow {
            println!("(no logs yet at {})", log_path.display());
            return Ok(());
        }
        while !log_path.exists() {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    let file = File::open(log_path)
        .with_context(|| format!("failed to open log file '{}'", log_path.display()))?;
    let mut reader = BufReader::new(file);
    let mut all_lines = Vec::new();
    let mut buf = String::new();
    while reader.read_line(&mut buf)? > 0 {
        all_lines.push(buf.trim_end_matches('\n').to_string());
        buf.clear();
    }

    let start = all_lines.len().saturating_sub(lines);
    for line in &all_lines[start..] {
        println!("{line}");
    }

    if !follow {
        return Ok(());
    }

    let mut pos = reader.stream_position()?;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tokio::time::sleep(Duration::from_millis(200)) => {
                let meta = match std::fs::metadata(log_path) {
                    Ok(m) => m,
                    Err(_) => continue,
                };
                if meta.len() < pos {
                    // Log file was rotated
                    pos = 0;
                }
                if meta.len() > pos {
                    let mut f = File::open(log_path)?;
                    f.seek(SeekFrom::Start(pos))?;
                    let mut r = BufReader::new(f);
                    let mut line = String::new();
                    while r.read_line(&mut line)? > 0 {
                        print!("{line}");
                        line.clear();
                    }
                    pos = r.stream_position()?;
                }
            }
        }
    }
    Ok(())
}
