use anyhow::Result;
use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{HeaderValue, CONNECTION, HOST, RETRY_AFTER, UPGRADE};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use nisse_runtime::{MetricsRegistry, RouteState, RoutingTable};
use std::convert::Infallible;
use std::path::Path;
use tokio::net::UnixStream;
use tracing::{debug, warn};

pub type ProxyBody = BoxBody<Bytes, hyper::Error>;

#[derive(Clone)]
pub struct ProxyState {
    pub routes: RoutingTable,
    pub metrics: MetricsRegistry,
    pub base_domain: Option<String>,
}

impl ProxyState {
    /// Extracts the app slug from the HTTP `Host` header:
    /// - `<slug>.<base_domain>` when `base_domain` is configured
    /// - `<slug>.localhost` (with optional `:port`) for local development
    pub fn resolve_slug(&self, host_header: &str) -> Option<String> {
        let host = host_header
            .split(':')
            .next()
            .unwrap_or(host_header)
            .trim()
            .to_ascii_lowercase();

        if let Some(ref domain) = self.base_domain {
            let suffix = format!(".{}", domain.to_ascii_lowercase());
            if let Some(prefix) = host.strip_suffix(&suffix) {
                if !prefix.is_empty() && !prefix.contains('.') {
                    return Some(prefix.to_string());
                }
            }
        }

        if let Some(prefix) = host.strip_suffix(".localhost") {
            if !prefix.is_empty() && !prefix.contains('.') {
                return Some(prefix.to_string());
            }
        }

        None
    }
}

pub async fn handle_request(
    req: Request<Incoming>,
    state: ProxyState,
) -> std::result::Result<Response<ProxyBody>, Infallible> {
    let host = req
        .headers()
        .get(HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");

    let Some(slug) = state.resolve_slug(host) else {
        return Ok(text_response(
            StatusCode::NOT_FOUND,
            "nisse: unknown host (expected <slug>.<domain> or <slug>.localhost)\n",
        ));
    };

    let Some(route) = state.routes.lookup(&slug) else {
        return Ok(text_response(
            StatusCode::NOT_FOUND,
            &format!("nisse: app '{slug}' is not running\n"),
        ));
    };

    if route.state == RouteState::Deploying {
        let mut resp = text_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &format!("nisse: app '{slug}' is deploying, please retry shortly\n"),
        );
        resp.headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("1"));
        return Ok(resp);
    }

    match forward_to_uds(req, &route.socket_path).await {
        Ok(resp) => {
            let is_err = resp.status().is_server_error();
            state.metrics.record_request(&slug, is_err);
            Ok(resp)
        }
        Err(err) => {
            warn!(slug = %slug, error = %err, "upstream UDS proxy error");
            state.metrics.record_request(&slug, true);
            Ok(text_response(
                StatusCode::BAD_GATEWAY,
                &format!("nisse: upstream error for '{slug}'\n"),
            ))
        }
    }
}

async fn forward_to_uds(
    mut req: Request<Incoming>,
    socket_path: &Path,
) -> Result<Response<ProxyBody>> {
    let stream = UnixStream::connect(socket_path).await?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;

    let is_upgrade = req
        .headers()
        .get(CONNECTION)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase().contains("upgrade"))
        .unwrap_or(false)
        && req.headers().contains_key(UPGRADE);

    tokio::spawn(async move {
        if let Err(err) = conn.with_upgrades().await {
            debug!(error = %err, "upstream UDS connection closed");
        }
    });

    if is_upgrade {
        // Capture client upgrade handle before sending the request upstream
        let client_upgrade = hyper::upgrade::on(&mut req);
        let mut upstream_resp = sender.send_request(req).await?;

        if upstream_resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            let upstream_upgrade = hyper::upgrade::on(&mut upstream_resp);
            tokio::spawn(async move {
                if let (Ok(client_io), Ok(upstream_io)) =
                    (client_upgrade.await, upstream_upgrade.await)
                {
                    let mut c = TokioIo::new(client_io);
                    let mut u = TokioIo::new(upstream_io);
                    let _ = tokio::io::copy_bidirectional(&mut c, &mut u).await;
                }
            });
        }

        let (parts, body) = upstream_resp.into_parts();
        return Ok(Response::from_parts(parts, body.boxed()));
    }

    let resp = sender.send_request(req).await?;
    let (parts, body) = resp.into_parts();
    Ok(Response::from_parts(parts, body.boxed()))
}

fn text_response(status: StatusCode, body: &str) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(
            Full::new(Bytes::from(body.to_string()))
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_slug_resolution() {
        let state = ProxyState {
            routes: RoutingTable::new(),
            metrics: MetricsRegistry::new(),
            base_domain: Some("example.com".to_string()),
        };

        assert_eq!(state.resolve_slug("notes.example.com"), Some("notes".into()));
        assert_eq!(
            state.resolve_slug("notes.example.com:443"),
            Some("notes".into())
        );
        assert_eq!(state.resolve_slug("notes.localhost:8080"), Some("notes".into()));
        assert_eq!(state.resolve_slug("a.b.example.com"), None);
        assert_eq!(state.resolve_slug("example.com"), None);
        assert_eq!(state.resolve_slug("localhost:8080"), None);
    }
}
