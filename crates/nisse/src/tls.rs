use anyhow::{bail, Context, Result};
use arc_swap::ArcSwap;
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
use std::collections::BTreeSet;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tracing::{error, info, warn};

use crate::proxy::{handle_request, redirect_response, ProxyBody, ProxyState};

/// Computes the deterministic sorted list of SAN domains for Let's Encrypt.
///
/// Always includes `<base_domain>`. When app `www` exists, also includes `www.<base_domain>`
/// (so `https://www.<base_domain>` presents a valid certificate while returning `308` to apex).
/// Every other app `<slug>` adds `<slug>.<base_domain>`.
pub fn compute_cert_domains(base_domain: &str, app_slugs: &[String]) -> Vec<String> {
    let base = base_domain.trim().to_ascii_lowercase();
    let mut set = BTreeSet::new();
    set.insert(base.clone());
    for slug in app_slugs {
        if slug == "www" {
            set.insert(format!("www.{base}"));
        } else {
            set.insert(format!("{slug}.{base}"));
        }
    }
    set.into_iter().collect()
}

/// Computes the target `https://...` redirect URL for an incoming plain HTTP request on port 80,
/// collapsing `http://www.<base_domain>/...` directly to `https://<base_domain>/...`.
pub fn build_https_redirect_location(
    host_header: &str,
    path_and_query: &str,
    base_domain: &str,
    https_port: u16,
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
    let authority = if https_port == 443 {
        canonical_host
    } else {
        format!("{canonical_host}:{https_port}")
    };
    let pq = if path_and_query.starts_with('/') {
        path_and_query
    } else {
        "/"
    };
    format!("https://{authority}{pq}")
}

pub async fn serve_http(addr: SocketAddr, state: ProxyState) -> Result<()> {
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind HTTP listener on {addr}"))?;
    info!(%addr, "listening for public HTTP traffic");

    loop {
        let (stream, peer) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req| handle_request(req, state.clone()));
            if let Err(err) = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, svc)
                .with_upgrades()
                .await
            {
                tracing::debug!(%peer, error = %err, "HTTP connection error");
            }
        });
    }
}

/// Companion HTTP listener (typically port 80) returning `308 Permanent Redirect` to HTTPS.
pub async fn serve_http_redirect(
    addr: SocketAddr,
    base_domain: String,
    https_port: u16,
) -> Result<()> {
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind HTTP redirect listener on {addr}"))?;
    info!(%addr, %base_domain, https_port, "listening for HTTP -> HTTPS 308 redirects");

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
                    let location = build_https_redirect_location(host, pq, &base_domain, https_port);
                    Ok::<Response<ProxyBody>, Infallible>(redirect_response(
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
        // On initial startup before any cert has been deployed, also wire serving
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
    acme_email: Option<String>,
    production: bool,
    paths: &DataPaths,
    state: ProxyState,
) -> Result<()> {
    let initial_domains = domains_rx.borrow().clone();
    if initial_domains.is_empty() {
        bail!("--tls requires --domain (at least one domain to issue certificates for)");
    }

    let listener = TcpListener::bind(addr)
        .await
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

    // Background supervisor driving the ACME state machine and reloading on domain list changes
    let certs_dir = paths.certs_dir();
    let resolver_driver = resolver.clone();
    tokio::spawn(async move {
        let mut current_domains = domains_rx.borrow_and_update().clone();
        loop {
            info!(domains = ?current_domains, production, "starting ACME certificate manager");
            let contact: Vec<String> = acme_email
                .iter()
                .map(|e| format!("mailto:{e}"))
                .collect();

            let mut acme_state = AcmeConfig::new(current_domains.clone())
                .contact(contact)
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

            // Wait until the domain list actually changes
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
        let state = state.clone();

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
                            let svc = service_fn(move |req| handle_request(req, state.clone()));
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
    fn cert_domains_cover_apex_www_and_subdomains() {
        assert_eq!(
            compute_cert_domains("ivand.net", &[]),
            vec!["ivand.net"]
        );
        assert_eq!(
            compute_cert_domains("ivand.net", &["www".into()]),
            vec!["ivand.net", "www.ivand.net"]
        );
        assert_eq!(
            compute_cert_domains("ivand.net", &["notes".into(), "www".into()]),
            vec!["ivand.net", "notes.ivand.net", "www.ivand.net"]
        );
    }

    #[test]
    fn http_redirect_collapses_www_to_apex_in_one_hop() {
        assert_eq!(
            build_https_redirect_location("www.ivand.net", "/german-mortgage-calculator?x=1", "ivand.net", 443),
            "https://ivand.net/german-mortgage-calculator?x=1"
        );
        assert_eq!(
            build_https_redirect_location("ivand.net:80", "/", "ivand.net", 443),
            "https://ivand.net/"
        );
        assert_eq!(
            build_https_redirect_location("notes.ivand.net", "/api/notes", "ivand.net", 443),
            "https://notes.ivand.net/api/notes"
        );
        assert_eq!(
            build_https_redirect_location("notes.ivand.net", "/", "ivand.net", 8443),
            "https://notes.ivand.net:8443/"
        );
    }
}
