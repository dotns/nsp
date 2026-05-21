use std::sync::Arc;

use rustls::server::ResolvesServerCert;

use crate::proto::ALPN_NSPWG;

pub fn install_ring_provider_once() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Build the QUIC-side TLS config.
///
/// This helper deliberately installs only the `nspwg/1` ALPN. The TCP-side
/// admin/ACME config is built in `crates/nsp/src/tls/` and may share this
/// same certificate resolver, but it must use a separate `ServerConfig`.
///
/// Callers must not mutate `alpn_protocols` after this helper returns. The
/// server entrypoint repeats the ALPN check as defense in depth.
pub fn build_quic_server_config(
    resolver: Arc<dyn ResolvesServerCert>,
) -> Result<rustls::ServerConfig, TlsError> {
    install_ring_provider_once();
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    config.alpn_protocols = vec![ALPN_NSPWG.to_vec()];
    Ok(config)
}

#[derive(thiserror::Error, Debug)]
pub enum TlsError {}
