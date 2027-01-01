use anyhow::Result;
use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{HeaderValue, CONNECTION, HOST, LOCATION, RETRY_AFTER, UPGRADE};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use nisse_runtime::{MetricsRegistry, RouteState, RoutingTable};
use std::convert::Infallible;
use std::path::Path;
use tokio::net::UnixStream;
use tracing::{debug, warn};

pub type ProxyBody = BoxBody<Bytes, hyper::Error>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostTarget {
    App(String),
    RedirectApex { location_host: String },
}

#[derive(Clone)]
pub struct ProxyState {
    pub routes: RoutingTable,
    pub metrics: MetricsRegistry,
    pub base_domain: Option<String>,
    pub tls: bool,
}

impl ProxyState {
    /// Resolves the HTTP `Host` header into either a target app slug or a `308` redirect
    /// from `www.<domain>` to the canonical apex `<domain>`.
    ///
    /// Rules (`app name === subdomain`, with `www` as the sole special case):
    /// - `<base_domain>` -> app `www`
    /// - `www.<base_domain>` -> 308 redirect to `<base_domain>`
    /// - `<slug>.<base_domain>` -> app `<slug>`
    /// - `localhost[:port]` -> app `www`
    /// - `www.localhost[:port]` -> 308 redirect to `localhost[:port]`
    /// - `<slug>.localhost[:port]` -> app `<slug>`
    pub fn resolve_host(&self, host_header: &str) -> Option<HostTarget> {
        let trimmed = host_header.trim();
        let (host_part, port_part) = match trimmed.split_once(':') {
            Some((h, p)) => (h.to_ascii_lowercase(), Some(p)),
            None => (trimmed.to_ascii_lowercase(), None),
        };

        if let Some(ref domain) = self.base_domain {
            let base = domain.to_ascii_lowercase();
            if host_part == base {
                return Some(HostTarget::App("www".to_string()));
            }
            if host_part == format!("www.{base}") {
                let location_host = match port_part {
                    Some(p) if !((self.tls && p == "443") || (!self.tls && p == "80")) => {
                        format!("{base}:{p}")
                    }
                    _ => base,
                };
                return Some(HostTarget::RedirectApex { location_host });
            }
            let suffix = format!(".{base}");
            if let Some(prefix) = host_part.strip_suffix(&suffix) {
                if !prefix.is_empty() && !prefix.contains('.') {
                    return Some(HostTarget::App(prefix.to_string()));
                }
            }
        }

        if host_part == "localhost" {
            return Some(HostTarget::App("www".to_string()));
        }
        if host_part == "www.localhost" {
            let location_host = match port_part {
                Some(p) => format!("localhost:{p}"),
                None => "localhost".to_string(),
            };
            return Some(HostTarget::RedirectApex { location_host });
        }
        if let Some(prefix) = host_part.strip_suffix(".localhost") {
            if !prefix.is_empty() && !prefix.contains('.') {
                return Some(HostTarget::App(prefix.to_string()));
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

    let target = match state.resolve_host(host) {
        Some(t) => t,
        None => {
            return Ok(text_response(
                StatusCode::NOT_FOUND,
                "nisse: unknown host (expected <domain>, <slug>.<domain>, or <slug>.localhost)\n",
            ));
        }
    };

    let slug = match target {
        HostTarget::App(s) => s,
        HostTarget::RedirectApex { location_host } => {
            let scheme = if state.tls { "https" } else { "http" };
            let path_and_query = req
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or("/");
            let location = format!("{scheme}://{location_host}{path_and_query}");
            return Ok(redirect_response(StatusCode::PERMANENT_REDIRECT, &location));
        }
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

pub fn redirect_response(status: StatusCode, location: &str) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(LOCATION, location)
        .body(
            Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap()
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
    fn host_target_resolution_domain_and_www() {
        let state = ProxyState {
            routes: RoutingTable::new(),
            metrics: MetricsRegistry::new(),
            base_domain: Some("ivand.net".to_string()),
            tls: true,
        };

        assert_eq!(
            state.resolve_host("ivand.net"),
            Some(HostTarget::App("www".into()))
        );
        assert_eq!(
            state.resolve_host("ivand.net:443"),
            Some(HostTarget::App("www".into()))
        );
        assert_eq!(
            state.resolve_host("www.ivand.net"),
            Some(HostTarget::RedirectApex {
                location_host: "ivand.net".into()
            })
        );
        assert_eq!(
            state.resolve_host("www.ivand.net:443"),
            Some(HostTarget::RedirectApex {
                location_host: "ivand.net".into()
            })
        );
        assert_eq!(
            state.resolve_host("notes.ivand.net"),
            Some(HostTarget::App("notes".into()))
        );
        assert_eq!(state.resolve_host("a.b.ivand.net"), None);
        assert_eq!(state.resolve_host("other.com"), None);
    }

    #[test]
    fn host_target_resolution_localhost() {
        let state = ProxyState {
            routes: RoutingTable::new(),
            metrics: MetricsRegistry::new(),
            base_domain: None,
            tls: false,
        };

        assert_eq!(
            state.resolve_host("localhost:8080"),
            Some(HostTarget::App("www".into()))
        );
        assert_eq!(
            state.resolve_host("www.localhost:8080"),
            Some(HostTarget::RedirectApex {
                location_host: "localhost:8080".into()
            })
        );
        assert_eq!(
            state.resolve_host("notes.localhost:8080"),
            Some(HostTarget::App("notes".into()))
        );
        assert_eq!(state.resolve_host("a.b.localhost:8080"), None);
    }
}
