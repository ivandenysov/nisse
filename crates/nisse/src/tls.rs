use anyhow::{bail, Context, Result};
use arc_swap::ArcSwap;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::Router;
use futures_util::StreamExt;
use hyper::body::Incoming;
use hyper::header::HOST;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use nisse_core::DataPaths;
use rustls_acme::acme::ACME_TLS_ALPN_NAME;
use rustls_acme::caches::DirCache;
use rustls_acme::futures_rustls::rustls::crypto::aws_lc_rs::default_provider;
use rustls_acme::futures_rustls::rustls::server::{Acceptor, ClientHello, ResolvesServerCert};
use rustls_acme::futures_rustls::rustls::sign::CertifiedKey;
use rustls_acme::futures_rustls::rustls::ServerConfig;
use rustls_acme::futures_rustls::LazyConfigAcceptor;
use rustls_acme::{is_tls_alpn_challenge, AcmeConfig, EventOk, ResolvesServerCertAcme};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::BTreeSet;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tower::ServiceExt;
use tracing::{error, info, warn};

use crate::proxy::redirect_response;

/// Computes the deterministic sorted list of SAN domains for Let's Encrypt.
///
/// Always includes `<base_domain>` and `auth.<base_domain>`. When app `www` exists,
/// also includes `www.<base_domain>`. Every other app `<slug>` adds `<slug>.<base_domain>`.
pub fn compute_cert_domains(base_domain: &str, app_slugs: &[String]) -> Vec<String> {
    let base = base_domain.trim().to_ascii_lowercase();
    let mut set = BTreeSet::new();
    set.insert(base.clone());
    set.insert(format!("auth.{base}"));
    for slug in app_slugs {
        if slug == "www" {
            set.insert(format!("www.{base}"));
        } else {
            set.insert(format!("{slug}.{base}"));
        }
    }
    set.into_iter().collect()
}

/// Computes the target `https://...` redirect URL for an incoming HTTP request on port 80,
/// collapsing `http://www.<base_domain>/...` directly to `https://<base_domain>/...`.
pub fn build_https_redirect_location(
    host_header: &str,
    path_and_query: &str,
    base_domain: &str,
) -> String {
    let raw_host = host_header
        .split(':')
        .next()
        .unwrap_or(base_domain)
        .trim()
        .to_ascii_lowercase();
    let base = base_domain.trim().to_ascii_lowercase();
    let canonical_host = if raw_host.is_empty() || raw_host == format!("www.{base}") {
        base
    } else {
        raw_host
    };
    let pq = if path_and_query.starts_with('/') {
        path_and_query
    } else {
        "/"
    };
    format!("https://{canonical_host}{pq}")
}

/// Binds a TCP listener; for `[::]:port`, enables dual-stack (`IPV6_V6ONLY=false`)
/// so a single listener accepts both IPv4 and IPv6 traffic, falling back to `0.0.0.0`
/// only if IPv6 is disabled in the host kernel.
pub fn bind_tcp_listener(addr: SocketAddr) -> Result<TcpListener> {
    if let SocketAddr::V6(v6) = addr {
        if v6.ip().is_unspecified() {
            match bind_dual_stack_v6(v6.port()) {
                Ok(listener) => return Ok(listener),
                Err(err) => {
                    warn!(
                        port = v6.port(),
                        error = %err,
                        "IPv6 dual-stack bind failed; falling back to IPv4 0.0.0.0"
                    );
                    let v4_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), v6.port());
                    let std_listener = std::net::TcpListener::bind(v4_addr)
                        .with_context(|| format!("failed to bind IPv4 listener on {v4_addr}"))?;
                    std_listener.set_nonblocking(true)?;
                    return Ok(TcpListener::from_std(std_listener)?);
                }
            }
        }
    }

    let std_listener = std::net::TcpListener::bind(addr)
        .with_context(|| format!("failed to bind listener on {addr}"))?;
    std_listener.set_nonblocking(true)?;
    Ok(TcpListener::from_std(std_listener)?)
}

fn bind_dual_stack_v6(port: u16) -> Result<TcpListener> {
    let sock = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_only_v6(false)?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    let v6_addr = SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), port);
    sock.bind(&v6_addr.into())?;
    sock.listen(1024)?;
    let std_listener: std::net::TcpListener = sock.into();
    Ok(TcpListener::from_std(std_listener)?)
}

/// Companion HTTP listener on port 80 returning `308 Permanent Redirect` to HTTPS.
pub async fn serve_http_redirect(addr: SocketAddr, base_domain: String) -> Result<()> {
    let listener = bind_tcp_listener(addr)
        .with_context(|| format!("failed to bind HTTP redirect listener on {addr}"))?;
    info!(%addr, %base_domain, "listening for HTTP -> HTTPS 308 redirects");

    loop {
        let (stream, peer) = listener.accept().await?;
        let base_domain = base_domain.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req: Request<Incoming>| {
                let base_domain = base_domain.clone();
                async move {
                    let host = req
                        .headers()
                        .get(HOST)
                        .and_then(|h| h.to_str().ok())
                        .unwrap_or("");
                    let pq = req
                        .uri()
                        .path_and_query()
                        .map(|pq| pq.as_str())
                        .unwrap_or("/");
                    let location = build_https_redirect_location(host, pq, &base_domain);
                    Ok::<Response<Body>, Infallible>(redirect_response(
                        StatusCode::PERMANENT_REDIRECT,
                        &location,
                    ))
                }
            });
            if let Err(err) = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, svc)
                .await
            {
                tracing::debug!(%peer, error = %err, "HTTP redirect connection error");
            }
        });
    }
}

/// Holds separate challenge and serving resolvers so existing domains keep
/// serving valid TLS certificates with zero downtime while an updated SAN cert is ordered.
#[derive(Debug)]
struct DynamicCertResolver {
    challenge: ArcSwap<Option<Arc<ResolvesServerCertAcme>>>,
    serving: ArcSwap<Option<Arc<ResolvesServerCertAcme>>>,
}

impl DynamicCertResolver {
    fn new() -> Self {
        Self {
            challenge: ArcSwap::from_pointee(None),
            serving: ArcSwap::from_pointee(None),
        }
    }

    fn set_challenge(&self, next: Arc<ResolvesServerCertAcme>) {
        self.challenge.store(Arc::new(Some(next.clone())));
        if self.serving.load().is_none() {
            self.serving.store(Arc::new(Some(next)));
        }
    }

    fn promote_serving(&self, next: Arc<ResolvesServerCertAcme>) {
        self.serving.store(Arc::new(Some(next)));
    }
}

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if is_tls_alpn_challenge(&client_hello) {
            return self
                .challenge
                .load()
                .as_ref()
                .as_ref()
                .and_then(|r| r.resolve(client_hello));
        }

        self.serving
            .load()
            .as_ref()
            .as_ref()
            .and_then(|r| r.resolve(client_hello))
    }
}

pub async fn serve_https_acme(
    addr: SocketAddr,
    mut domains_rx: watch::Receiver<Vec<String>>,
    production: bool,
    paths: &DataPaths,
    app: Router,
) -> Result<()> {
    let initial_domains = domains_rx.borrow().clone();
    if initial_domains.is_empty() {
        bail!("--domain is required to issue Let's Encrypt certificates");
    }

    let listener = bind_tcp_listener(addr)
        .with_context(|| format!("failed to bind HTTPS listener on {addr}"))?;

    let resolver = Arc::new(DynamicCertResolver::new());
    let provider = Arc::new(default_provider());

    let mut challenge_cfg = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .context("failed to configure TLS versions for ACME challenge")?
        .with_no_client_auth()
        .with_cert_resolver(resolver.clone());
    challenge_cfg.alpn_protocols = vec![ACME_TLS_ALPN_NAME.to_vec()];
    let challenge_cfg = Arc::new(challenge_cfg);

    let mut app_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed to configure TLS versions")?
        .with_no_client_auth()
        .with_cert_resolver(resolver.clone());
    app_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let app_cfg = Arc::new(app_cfg);

    let certs_dir = paths.certs_dir();
    let resolver_driver = resolver.clone();
    tokio::spawn(async move {
        let mut current_domains = domains_rx.borrow_and_update().clone();
        loop {
            info!(domains = ?current_domains, production, "starting ACME certificate manager");

            let mut acme_state = AcmeConfig::new(current_domains.clone())
                .cache(DirCache::new(certs_dir.clone()))
                .directory_lets_encrypt(production)
                .state();
            let next_resolver = acme_state.resolver();
            resolver_driver.set_challenge(next_resolver.clone());

            let promote_target = resolver_driver.clone();
            let driver_task = tokio::spawn(async move {
                while let Some(ev) = acme_state.next().await {
                    match ev {
                        Ok(ok) => {
                            if matches!(
                                ok,
                                EventOk::DeployedCachedCert | EventOk::DeployedNewCert
                            ) {
                                promote_target.promote_serving(next_resolver.clone());
                            }
                            info!(event = ?ok, "ACME event");
                        }
                        Err(err) => error!(error = ?err, "ACME error"),
                    }
                }
            });

            loop {
                if domains_rx.changed().await.is_err() {
                    return;
                }
                let next_domains = domains_rx.borrow_and_update().clone();
                if next_domains != current_domains && !next_domains.is_empty() {
                    current_domains = next_domains;
                    driver_task.abort();
                    break;
                }
            }
        }
    });

    info!(%addr, production, "listening for HTTPS (ACME TLS-ALPN-01 with dynamic SAN reload)");

    loop {
        let (tcp, peer) = listener.accept().await?;
        let challenge_cfg = challenge_cfg.clone();
        let app_cfg = app_cfg.clone();
        let app = app.clone();

        tokio::spawn(async move {
            let acceptor = LazyConfigAcceptor::new(Acceptor::default(), tcp.compat());
            match acceptor.await {
                Ok(handshake) => {
                    if is_tls_alpn_challenge(&handshake.client_hello()) {
                        if let Err(err) = handshake.into_stream(challenge_cfg).await {
                            tracing::debug!(%peer, error = %err, "TLS-ALPN-01 validation handshake ended");
                        }
                        return;
                    }
                    match handshake.into_stream(app_cfg).await {
                        Ok(tls_stream) => {
                            let io = TokioIo::new(tls_stream.compat());
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let app = app.clone();
                                async move {
                                    let mut axum_req = req.map(Body::new);
                                    axum_req.extensions_mut().insert(ConnectInfo(peer));
                                    app.oneshot(axum_req).await
                                }
                            });
                            if let Err(err) = hyper::server::conn::http1::Builder::new()
                                .serve_connection(io, svc)
                                .with_upgrades()
                                .await
                            {
                                tracing::debug!(%peer, error = %err, "HTTPS connection error");
                            }
                        }
                        Err(err) => warn!(%peer, error = %err, "TLS handshake failed"),
                    }
                }
                Err(err) => warn!(%peer, error = %err, "TLS accept error"),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_domains_cover_apex_auth_www_and_subdomains() {
        assert_eq!(
            compute_cert_domains("example.com", &[]),
            vec!["auth.example.com", "example.com"]
        );
        assert_eq!(
            compute_cert_domains("example.com", &["www".into()]),
            vec!["auth.example.com", "example.com", "www.example.com"]
        );
        assert_eq!(
            compute_cert_domains("example.com", &["notes".into(), "www".into()]),
            vec![
                "auth.example.com",
                "example.com",
                "notes.example.com",
                "www.example.com"
            ]
        );
    }

    #[test]
    fn http_redirect_collapses_www_to_apex_in_one_hop() {
        assert_eq!(
            build_https_redirect_location("www.example.com", "/posts/hello?x=1", "example.com"),
            "https://example.com/posts/hello?x=1"
        );
        assert_eq!(
            build_https_redirect_location("example.com:80", "/", "example.com"),
            "https://example.com/"
        );
        assert_eq!(
            build_https_redirect_location("notes.example.com", "/api/notes", "example.com"),
            "https://notes.example.com/api/notes"
        );
    }

    #[tokio::test]
    async fn dual_stack_ipv6_listener_accepts_ipv4_and_ipv6() {
        let addr = SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0);
        let listener = bind_tcp_listener(addr).unwrap();
        let port = listener.local_addr().unwrap().port();

        let c4 = tokio::net::TcpStream::connect(("127.0.0.1", port)).await;
        assert!(c4.is_ok(), "dual-stack [::] listener should accept IPv4");

        if let Ok(c6) = tokio::net::TcpStream::connect(("::1", port)).await {
            drop(c6);
        }
    }
}
