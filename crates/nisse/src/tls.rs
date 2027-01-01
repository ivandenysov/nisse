use anyhow::{bail, Context, Result};
use futures_util::StreamExt;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use nisse_core::DataPaths;
use rustls_acme::caches::DirCache;
use rustls_acme::AcmeConfig;
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tracing::{info, warn};

use crate::proxy::{handle_request, ProxyState};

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

pub async fn serve_https_acme(
    addr: SocketAddr,
    domains: Vec<String>,
    acme_email: Option<String>,
    production: bool,
    paths: &DataPaths,
    state: ProxyState,
) -> Result<()> {
    if domains.is_empty() {
        bail!("--tls requires --domain (and at least one domain to issue certificates for)");
    }

    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind HTTPS listener on {addr}"))?;

    let contact: Vec<String> = acme_email
        .into_iter()
        .map(|e| format!("mailto:{e}"))
        .collect();

    let mut incoming = AcmeConfig::new(domains.clone())
        .contact(contact)
        .cache(DirCache::new(paths.certs_dir()))
        .directory_lets_encrypt(production)
        .state()
        .tokio_incoming(
            TcpListenerStream::new(listener),
            vec![b"http/1.1".to_vec()],
        );

    info!(%addr, ?domains, production, "listening for HTTPS (ACME TLS-ALPN-01)");

    while let Some(res) = incoming.next().await {
        match res {
            Ok(tls_stream) => {
                let state = state.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(tls_stream);
                    let svc = service_fn(move |req| handle_request(req, state.clone()));
                    if let Err(err) = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .with_upgrades()
                        .await
                    {
                        tracing::debug!(error = %err, "HTTPS connection error");
                    }
                });
            }
            Err(err) => {
                warn!(error = ?err, "HTTPS accept/TLS error");
            }
        }
    }
    Ok(())
}
