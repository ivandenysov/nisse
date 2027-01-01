use anyhow::{bail, Context, Result};
use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, ETAG, IF_NONE_MATCH, LOCATION};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use bytes::Bytes;
use clap::Parser;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::UnixListener;

const SOCKET_PATH: &str = "/run/nisse/app.sock";
const TRAILER_MAGIC: &[u8; 16] = b"NISSE_STATIC_V1\0";
const TRAILER_SIZE: usize = 8 + TRAILER_MAGIC.len();

/// Pack a directory of static files (HTML, CSS, JS, images, nested folders) into a
/// single self-contained Linux binary compatible with `nisse`.
#[derive(Parser)]
#[command(
    name = "nisse-static-site-wrapper",
    version,
    about = "Pack a directory of static assets into a single nisse-compatible web server binary"
)]
struct Cli {
    /// Directory containing static site files (index.html, CSS, JS, subfolders)
    site_dir: PathBuf,

    /// Output path for the generated standalone binary
    #[arg(short = 'o', long = "output", default_value = "server")]
    output: PathBuf,

    /// Optional base wrapper binary to clone (defaults to this executable)
    #[arg(long)]
    base_binary: Option<PathBuf>,
}

#[derive(Clone)]
struct Asset {
    bytes: Bytes,
    content_type: HeaderValue,
    etag: HeaderValue,
    cache_control: HeaderValue,
}

type AssetMap = Arc<HashMap<String, Asset>>;

#[tokio::main]
async fn main() -> Result<()> {
    let exe_path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/app/server"));

    // If this binary has an embedded static-site trailer, run directly in nisse server mode.
    if let Some(assets) = load_embedded_assets(&exe_path)? {
        return serve_assets(Arc::new(assets)).await;
    }

    // Otherwise run in CLI packing mode.
    let cli = Cli::parse();
    let base_bin = cli.base_binary.unwrap_or(exe_path);
    let summary = pack_directory(&base_bin, &cli.site_dir, &cli.output)?;
    println!(
        "Packed {} files ({:.1} KiB compressed) into {}",
        summary.file_count,
        summary.compressed_bytes as f64 / 1024.0,
        cli.output.display()
    );
    Ok(())
}

struct PackSummary {
    file_count: usize,
    compressed_bytes: u64,
}

fn pack_directory(base_binary: &Path, site_dir: &Path, output: &Path) -> Result<PackSummary> {
    if !site_dir.is_dir() {
        bail!("site directory '{}' does not exist or is not a directory", site_dir.display());
    }

    // Build zstd-compressed tar archive in memory
    let mut compressed = Vec::new();
    let file_count = {
        let encoder = zstd::stream::Encoder::new(&mut compressed, 6)?;
        let mut tar_builder = tar::Builder::new(encoder);
        let count = append_dir_recursive(&mut tar_builder, site_dir, site_dir)?;
        let encoder = tar_builder.into_inner()?;
        encoder.finish()?;
        count
    };

    if file_count == 0 {
        bail!("site directory '{}' contains no files", site_dir.display());
    }

    // Strip any pre-existing trailer if base_binary itself was somehow packed
    let base_len = stripped_base_len(base_binary)?;

    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let tmp_output = output.with_extension("nisse-tmp");
    {
        let src = File::open(base_binary)
            .with_context(|| format!("failed to open base binary '{}'", base_binary.display()))?;
        let mut dst = File::create(&tmp_output)
            .with_context(|| format!("failed to create '{}'", tmp_output.display()))?;

        let mut limited = Read::take(src, base_len);
        std::io::copy(&mut limited, &mut dst)?;
        dst.write_all(&compressed)?;
        dst.write_all(&(compressed.len() as u64).to_le_bytes())?;
        dst.write_all(TRAILER_MAGIC)?;
        dst.flush()?;
    }

    fs::set_permissions(&tmp_output, fs::Permissions::from_mode(0o755))?;
    fs::rename(&tmp_output, output)?;

    Ok(PackSummary {
        file_count,
        compressed_bytes: compressed.len() as u64,
    })
}

fn append_dir_recursive<W: Write>(
    builder: &mut tar::Builder<W>,
    root: &Path,
    dir: &Path,
) -> Result<usize> {
    let mut count = 0usize;
    let mut entries: Vec<_> = fs::read_dir(dir)
        .with_context(|| format!("failed to read directory '{}'", dir.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name = entry.file_name();
        if name == ".git" || name == ".DS_Store" {
            continue;
        }
        let path = entry.path();
        let meta = fs::metadata(&path)?;
        if meta.is_dir() {
            count += append_dir_recursive(builder, root, &path)?;
        } else if meta.is_file() {
            let rel = path.strip_prefix(root)?;
            builder.append_path_with_name(&path, rel)?;
            count += 1;
        }
    }
    Ok(count)
}

fn stripped_base_len(path: &Path) -> Result<u64> {
    let mut f = File::open(path)?;
    let total = f.metadata()?.len();
    if let Some(payload_len) = read_trailer_len(&mut f, total)? {
        let trailer_total = payload_len + TRAILER_SIZE as u64;
        if trailer_total <= total {
            return Ok(total - trailer_total);
        }
    }
    Ok(total)
}

fn read_trailer_len(file: &mut File, total_len: u64) -> Result<Option<u64>> {
    if total_len < TRAILER_SIZE as u64 {
        return Ok(None);
    }
    file.seek(SeekFrom::End(-(TRAILER_SIZE as i64)))?;
    let mut footer = [0u8; TRAILER_SIZE];
    file.read_exact(&mut footer)?;
    if &footer[8..] != TRAILER_MAGIC {
        return Ok(None);
    }
    let payload_len = u64::from_le_bytes(footer[0..8].try_into().unwrap());
    if payload_len + TRAILER_SIZE as u64 > total_len {
        bail!("corrupted embedded static-site trailer (payload exceeds binary size)");
    }
    Ok(Some(payload_len))
}

fn load_embedded_assets(binary_path: &Path) -> Result<Option<HashMap<String, Asset>>> {
    let mut file = File::open(binary_path)
        .with_context(|| format!("failed to open executable '{}'", binary_path.display()))?;
    let total_len = file.metadata()?.len();
    let Some(payload_len) = read_trailer_len(&mut file, total_len)? else {
        return Ok(None);
    };

    let payload_start = total_len - TRAILER_SIZE as u64 - payload_len;
    file.seek(SeekFrom::Start(payload_start))?;
    let mut compressed = vec![0u8; payload_len as usize];
    file.read_exact(&mut compressed)?;

    let decoder = zstd::stream::Decoder::new(Cursor::new(compressed))?;
    let mut archive = tar::Archive::new(decoder);
    let mut assets = HashMap::new();

    for entry in archive.entries()? {
        let mut entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let rel_path = entry.path()?.into_owned();
        let key = normalize_key(&rel_path);
        let mut data = Vec::new();
        entry.read_to_end(&mut data)?;

        let digest = Sha256::digest(&data);
        let etag_str = format!(
            "\"{}\"",
            digest
                .iter()
                .take(16)
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let mime = mime_guess::from_path(&key).first_or_octet_stream();
        let cache = if key.ends_with(".html") {
            "public, max-age=300"
        } else {
            "public, max-age=86400"
        };

        assets.insert(
            key,
            Asset {
                bytes: Bytes::from(data),
                content_type: HeaderValue::from_str(mime.as_ref())
                    .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
                etag: HeaderValue::from_str(&etag_str)
                    .unwrap_or_else(|_| HeaderValue::from_static("\"0\"")),
                cache_control: HeaderValue::from_static(cache),
            },
        );
    }

    Ok(Some(assets))
}

fn normalize_key(path: &Path) -> String {
    path.components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

async fn serve_assets(assets: AssetMap) -> Result<()> {
    let count = assets.len();
    let app = Router::new()
        .route("/health", get(health))
        .fallback(get(static_handler))
        .with_state(assets);

    let sock_path = PathBuf::from(SOCKET_PATH);
    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if sock_path.exists() {
        let _ = fs::remove_file(&sock_path);
    }

    let listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("failed to bind Unix socket at {}", sock_path.display()))?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o660))?;
    println!("nisse-static-site-wrapper serving {count} embedded files on unix://{SOCKET_PATH}");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    let _ = fs::remove_file(&sock_path);
    println!("nisse-static-site-wrapper shut down cleanly");
    Ok(())
}

async fn health() -> &'static str {
    "ok"
}

async fn static_handler(
    State(assets): State<AssetMap>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let if_none_match = headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok());
    resolve_static_response(&assets, uri.path(), if_none_match)
}

fn resolve_static_response(
    assets: &HashMap<String, Asset>,
    raw_path: &str,
    if_none_match: Option<&str>,
) -> Response {
    let trimmed = raw_path.trim_start_matches('/');

    // 1. Root path -> index.html
    if trimmed.is_empty() {
        return serve_asset(assets, "index.html", if_none_match);
    }

    // 2. Trailing slash -> <dir>/index.html
    if trimmed.ends_with('/') {
        let index_key = format!("{trimmed}index.html");
        if assets.contains_key(&index_key) {
            return serve_asset(assets, &index_key, if_none_match);
        }
        return not_found(assets);
    }

    // 3. Exact file match (e.g. /style.css, /images/logo.png)
    if assets.contains_key(trimmed) {
        return serve_asset(assets, trimmed, if_none_match);
    }

    // 4. Folder without trailing slash -> 308 redirect to /<dir>/
    let dir_index = format!("{trimmed}/index.html");
    if assets.contains_key(&dir_index) {
        return (
            StatusCode::PERMANENT_REDIRECT,
            [(LOCATION, format!("/{trimmed}/"))],
        )
            .into_response();
    }

    // 5. Clean URL .html fallback
    let html_fallback = format!("{trimmed}.html");
    if assets.contains_key(&html_fallback) {
        return serve_asset(assets, &html_fallback, if_none_match);
    }

    not_found(assets)
}

fn serve_asset(
    assets: &HashMap<String, Asset>,
    key: &str,
    if_none_match: Option<&str>,
) -> Response {
    let Some(asset) = assets.get(key) else {
        return not_found(assets);
    };

    if let (Some(req_etag), Ok(cur_etag)) = (if_none_match, asset.etag.to_str()) {
        if req_etag == cur_etag {
            return (StatusCode::NOT_MODIFIED, [(ETAG, asset.etag.clone())]).into_response();
        }
    }

    let mut resp = Response::new(axum::body::Body::from(asset.bytes.clone()));
    *resp.status_mut() = StatusCode::OK;
    let h = resp.headers_mut();
    h.insert(CONTENT_TYPE, asset.content_type.clone());
    h.insert(ETAG, asset.etag.clone());
    h.insert(CACHE_CONTROL, asset.cache_control.clone());
    resp
}

fn not_found(assets: &HashMap<String, Asset>) -> Response {
    if let Some(asset) = assets.get("404.html") {
        let mut resp = Response::new(axum::body::Body::from(asset.bytes.clone()));
        *resp.status_mut() = StatusCode::NOT_FOUND;
        resp.headers_mut()
            .insert(CONTENT_TYPE, asset.content_type.clone());
        return resp;
    }
    (StatusCode::NOT_FOUND, "404 Not Found\n").into_response()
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn pack_and_load_embedded_assets_roundtrip() {
        let tmp = tempdir().unwrap();
        let site = tmp.path().join("site");
        fs::create_dir_all(site.join("about")).unwrap();
        fs::write(site.join("index.html"), "<h1>Home</h1>").unwrap();
        fs::write(site.join("style.css"), "body { color: #111; }").unwrap();
        fs::write(site.join("about/index.html"), "<h1>About</h1>").unwrap();

        let out = tmp.path().join("packed-server");
        let base = std::env::current_exe().unwrap();

        let summary = pack_directory(&base, &site, &out).unwrap();
        assert_eq!(summary.file_count, 3);
        assert!(summary.compressed_bytes > 0);

        let assets = load_embedded_assets(&out)
            .unwrap()
            .expect("trailer should be detected");
        assert_eq!(assets.len(), 3);

        // Root & ETag
        let root = resolve_static_response(&assets, "/", None);
        assert_eq!(root.status(), StatusCode::OK);
        assert!(root.headers()[CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/html"));
        let etag = root.headers()[ETAG].to_str().unwrap().to_string();
        assert_eq!(
            resolve_static_response(&assets, "/", Some(&etag)).status(),
            StatusCode::NOT_MODIFIED
        );

        // CSS MIME
        let css = resolve_static_response(&assets, "/style.css", None);
        assert_eq!(css.status(), StatusCode::OK);
        assert!(css.headers()[CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/css"));

        // Nested folder redirect & index
        let redir = resolve_static_response(&assets, "/about", None);
        assert_eq!(redir.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(redir.headers()[LOCATION], "/about/");
        assert_eq!(
            resolve_static_response(&assets, "/about/", None).status(),
            StatusCode::OK
        );

        // Missing -> 404
        assert_eq!(
            resolve_static_response(&assets, "/missing", None).status(),
            StatusCode::NOT_FOUND
        );
    }
}
