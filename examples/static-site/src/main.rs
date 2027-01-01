use anyhow::{Context, Result};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, ETAG, IF_NONE_MATCH, LOCATION};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use rust_embed::Embed;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use tokio::net::UnixListener;

const SOCKET_PATH: &str = "/run/nisse/app.sock";

/// Embeds all files under `site/` (including nested folders) into this binary at compile time.
#[derive(Embed)]
#[folder = "site/"]
struct Assets;

#[tokio::main]
async fn main() -> Result<()> {
    let app = Router::new()
        .route("/health", get(health))
        .fallback(get(static_handler));

    let sock_path = PathBuf::from(SOCKET_PATH);
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if sock_path.exists() {
        let _ = std::fs::remove_file(&sock_path);
    }

    let listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("failed to bind Unix socket at {}", sock_path.display()))?;
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o660))?;
    println!("static-site listening on unix://{SOCKET_PATH}");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    let _ = std::fs::remove_file(&sock_path);
    println!("static-site shut down cleanly");
    Ok(())
}

async fn health() -> &'static str {
    "ok"
}

async fn static_handler(uri: Uri, headers: HeaderMap) -> Response {
    let if_none_match = headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok());
    resolve_static_response(uri.path(), if_none_match)
}

fn resolve_static_response(raw_path: &str, if_none_match: Option<&str>) -> Response {
    let trimmed = raw_path.trim_start_matches('/');

    // 1. Root path -> index.html
    if trimmed.is_empty() {
        return serve_embedded("index.html", if_none_match);
    }

    // 2. Trailing slash -> <dir>/index.html
    if trimmed.ends_with('/') {
        let index_key = format!("{trimmed}index.html");
        if Assets::get(&index_key).is_some() {
            return serve_embedded(&index_key, if_none_match);
        }
        return not_found();
    }

    // 3. Exact file match (e.g. /style.css, /images/logo.png)
    if Assets::get(trimmed).is_some() {
        return serve_embedded(trimmed, if_none_match);
    }

    // 4. Directory without trailing slash (e.g. /about -> 308 redirect to /about/)
    let dir_index = format!("{trimmed}/index.html");
    if Assets::get(&dir_index).is_some() {
        let location = format!("/{trimmed}/");
        return (
            StatusCode::PERMANENT_REDIRECT,
            [(LOCATION, location)],
        )
            .into_response();
    }

    // 5. Clean URL .html fallback (e.g. /page -> page.html)
    let html_fallback = format!("{trimmed}.html");
    if Assets::get(&html_fallback).is_some() {
        return serve_embedded(&html_fallback, if_none_match);
    }

    not_found()
}

fn serve_embedded(key: &str, if_none_match: Option<&str>) -> Response {
    let Some(file) = Assets::get(key) else {
        return not_found();
    };

    let etag = format!("\"{}\"", hex_digest(&file.metadata.sha256_hash()));
    if if_none_match == Some(etag.as_str()) {
        return (StatusCode::NOT_MODIFIED, [(ETAG, etag)]).into_response();
    }

    let mime = mime_guess::from_path(key).first_or_octet_stream();
    let cache = if key.ends_with(".html") {
        "public, max-age=300"
    } else {
        "public, max-age=86400"
    };

    let mut resp = Response::new(axum::body::Body::from(file.data.into_owned()));
    *resp.status_mut() = StatusCode::OK;
    let h = resp.headers_mut();
    if let Ok(ct) = HeaderValue::from_str(mime.as_ref()) {
        h.insert(CONTENT_TYPE, ct);
    }
    if let Ok(et) = HeaderValue::from_str(&etag) {
        h.insert(ETAG, et);
    }
    h.insert(CACHE_CONTROL, HeaderValue::from_static(cache));
    resp
}

fn not_found() -> Response {
    if let Some(file) = Assets::get("404.html") {
        return (
            StatusCode::NOT_FOUND,
            [(CONTENT_TYPE, "text/html; charset=utf-8")],
            file.data.into_owned(),
        )
            .into_response();
    }
    (StatusCode::NOT_FOUND, "404 Not Found\n").into_response()
}

fn hex_digest(bytes: &[u8]) -> String {
    bytes.iter().take(16).map(|b| format!("{b:02x}")).collect()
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

    #[test]
    fn static_routes_mime_redirects_etag_and_404() {
        let root = resolve_static_response("/", None);
        assert_eq!(root.status(), StatusCode::OK);
        assert!(root.headers()[CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/html"));
        let etag = root.headers()[ETAG].to_str().unwrap().to_string();

        // Matching ETag returns 304 Not Modified
        let cached = resolve_static_response("/", Some(&etag));
        assert_eq!(cached.status(), StatusCode::NOT_MODIFIED);

        // CSS asset serves text/css
        let css = resolve_static_response("/style.css", None);
        assert_eq!(css.status(), StatusCode::OK);
        assert!(css.headers()[CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/css"));

        // Subfolder without trailing slash redirects 308 -> /about/
        let redir = resolve_static_response("/about", None);
        assert_eq!(redir.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(redir.headers()[LOCATION], "/about/");

        // Subfolder with trailing slash serves about/index.html
        let about = resolve_static_response("/about/", None);
        assert_eq!(about.status(), StatusCode::OK);

        // Missing file returns 404
        let missing = resolve_static_response("/does-not-exist", None);
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }
}
