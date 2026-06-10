//! Listener setup for `axum-server`.
//!
//! Four modes, picked in order of priority:
//!
//! 1. **Plain HTTP** when `tls.enabled = false`.
//! 2. **ACME** via `rustls-acme` (`tls.acme.enabled = true`), in-memory cert
//!    rotation with an on-disk cache under `tls.acme.cache_dir`. Uses the
//!    TLS-ALPN-01 challenge so no plaintext `:80` is required.
//! 3. **Static PEM** when `tls.cert_path` / `tls.key_path` are both set.
//! 4. **Self-signed** fallback for dev runs where neither of the above is
//!    configured.

use anyhow::{anyhow, Context};
use axum_server::tls_rustls::RustlsConfig;
use nsp_core::config::{HttpConfig, TlsConfig};
use nsp_quic_tun::tls::build_quic_server_config;
use rustls::server::ResolvesServerCert;
use rustls_acme::axum::AxumAcceptor;
use std::sync::Arc;
use tokio::task::JoinHandle;

pub mod acme;
pub mod static_pem;

/// Returned from [`build`]; server.rs dispatches based on the variant.
pub enum Acceptor {
    /// Plain HTTP listener. Useful for local development and reverse-proxy TLS
    /// termination.
    Plain,
    /// Static PEM or self-signed cert. `axum_server::bind_rustls` accepts this
    /// directly.
    Static(RustlsConfig),
    /// ACME mode. The `AxumAcceptor` is consumed by `axum_server::bind(..)
    /// .acceptor(acc)`; the `JoinHandle` keeps the renewal loop alive for as
    /// long as the server runs.
    Acme(AxumAcceptor, JoinHandle<()>),
}

pub struct TlsBundle {
    pub acceptor: Acceptor,
    pub tls_quic: Option<Arc<rustls::ServerConfig>>,
    pub cert_source: CertSource,
    pub pin: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertSource {
    Plain,
    Acme,
    Static,
    SelfSigned,
}

impl CertSource {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Acme => "acme",
            Self::Static => "static",
            Self::SelfSigned => "self-signed",
        }
    }
}

impl Acceptor {
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Static(_) => "static",
            Self::Acme(_, _) => "acme",
        }
    }

    #[must_use]
    pub fn protocol(&self) -> &'static str {
        match self {
            Self::Plain => "HTTP",
            Self::Static(_) | Self::Acme(_, _) => "HTTPS",
        }
    }
}

/// Install the default rustls `ring` crypto provider. Idempotent.
pub fn install_default_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Build the TLS acceptor from config.
pub async fn build(http: &HttpConfig, tls: &TlsConfig) -> anyhow::Result<TlsBundle> {
    if !tls.enabled {
        if tls.acme.enabled || tls.cert_path.is_some() || tls.key_path.is_some() {
            return Err(anyhow!(
                "tls.enabled=false cannot be combined with ACME or static TLS certs"
            ));
        }
        return Ok(TlsBundle {
            acceptor: Acceptor::Plain,
            tls_quic: None,
            cert_source: CertSource::Plain,
            pin: None,
        });
    }

    install_default_crypto_provider();

    if tls.acme.enabled {
        let started = acme::start(http, &tls.acme)
            .await
            .context("start ACME acceptor")?;
        let tls_quic =
            build_quic_server_config(started.resolver).context("build ACME QUIC TLS config")?;
        return Ok(TlsBundle {
            acceptor: Acceptor::Acme(started.acceptor, started.renewal),
            tls_quic: Some(Arc::new(tls_quic)),
            cert_source: CertSource::Acme,
            pin: None,
        });
    }

    // Static PEM takes priority over self-signed when configured.
    let (resolver, cert_source, pin) = match (&tls.cert_path, &tls.key_path) {
        (Some(cert), Some(key)) => {
            tracing::info!(
                cert = %cert.display(),
                key  = %key.display(),
                "using static TLS cert"
            );
            let loaded = static_pem::load_resolver(cert, key).await?;
            (loaded.resolver, CertSource::Static, Some(loaded.pin))
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(anyhow!(
                "tls.cert_path and tls.key_path must be set together"
            ));
        }
        (None, None) => {
            let loaded = static_pem::self_signed_resolver(http).await?;
            (loaded.resolver, CertSource::SelfSigned, Some(loaded.pin))
        }
    };
    let tcp = Arc::new(build_tcp_server_config(resolver.clone()));
    let quic = Arc::new(build_quic_server_config(resolver).context("build QUIC TLS config")?);
    Ok(TlsBundle {
        acceptor: Acceptor::Static(RustlsConfig::from_config(tcp)),
        tls_quic: Some(quic),
        cert_source,
        pin,
    })
}

pub(super) fn build_tcp_server_config(
    resolver: Arc<dyn ResolvesServerCert>,
) -> rustls::ServerConfig {
    install_default_crypto_provider();
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config
}

/// Small convenience wrapper used by server.rs to bind the listener.
#[allow(clippy::missing_errors_doc)]
pub async fn serve(
    addr: std::net::SocketAddr,
    acceptor: Acceptor,
    handle: axum_server::Handle,
    router: axum::Router,
) -> anyhow::Result<()> {
    match acceptor {
        Acceptor::Plain => axum_server::bind(addr)
            .handle(handle)
            .serve(router.into_make_service_with_connect_info::<std::net::SocketAddr>())
            .await
            .context("http server (plain HTTP)"),
        Acceptor::Static(cfg) => axum_server::bind_rustls(addr, cfg)
            .handle(handle)
            .serve(router.into_make_service_with_connect_info::<std::net::SocketAddr>())
            .await
            .context("http server (static TLS)"),
        Acceptor::Acme(acc, _renewal) => axum_server::bind(addr)
            .handle(handle)
            .acceptor(acc)
            .serve(router.into_make_service_with_connect_info::<std::net::SocketAddr>())
            .await
            .context("http server (ACME)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{server::ClientHello, sign::CertifiedKey};

    #[derive(Debug)]
    struct EmptyResolver;

    impl ResolvesServerCert for EmptyResolver {
        fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            None
        }
    }

    #[test]
    fn tcp_and_quic_alpn_lists_are_separate_and_pinned() {
        let resolver: Arc<dyn ResolvesServerCert> = Arc::new(EmptyResolver);
        let tcp = build_tcp_server_config(resolver.clone());
        let quic = build_quic_server_config(resolver).expect("quic tls config");

        assert_eq!(
            tcp.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        assert_eq!(quic.alpn_protocols, vec![b"nspwg/1".to_vec()]);
    }
}
