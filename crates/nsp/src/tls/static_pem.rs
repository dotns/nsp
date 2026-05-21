//! Static-PEM and self-signed TLS loaders.

use std::{path::Path, sync::Arc};

use anyhow::Context;
use nsp_core::config::HttpConfig;
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer},
    server::ResolvesServerCert,
    sign::{CertifiedKey, SingleCertAndKey},
};
use sha2::{Digest, Sha256};

pub struct LoadedCertResolver {
    pub resolver: Arc<dyn ResolvesServerCert>,
    pub pin: String,
}

pub async fn load_resolver(cert: &Path, key: &Path) -> anyhow::Result<LoadedCertResolver> {
    let cert = tokio::fs::read(cert).await.context("read pem cert")?;
    let key = tokio::fs::read(key).await.context("read pem key")?;
    resolver_from_pem(cert, key).context("load pem cert/key")
}

pub async fn self_signed_resolver(cfg: &HttpConfig) -> anyhow::Result<LoadedCertResolver> {
    let domain = cfg.domain.clone().unwrap_or_else(|| "localhost".to_owned());
    tracing::warn!(domain = %domain, "no TLS cert configured; generating self-signed (dev only)");

    let cert = rcgen::generate_simple_self_signed(vec![domain.clone(), "localhost".to_owned()])
        .context("generate self-signed cert")?;
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::try_from(cert.key_pair.serialize_der())
        .map_err(anyhow::Error::msg)
        .context("convert self-signed private key")?;

    resolver_from_der(vec![cert_der], key_der).context("load self-signed cert into rustls")
}

fn resolver_from_pem(cert: Vec<u8>, key: Vec<u8>) -> anyhow::Result<LoadedCertResolver> {
    let certs = rustls_pemfile::certs(&mut cert.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .context("parse cert chain")?;
    let key = rustls_pemfile::private_key(&mut key.as_slice())
        .context("parse private key")?
        .ok_or_else(|| anyhow::anyhow!("private key format not supported"))?;
    resolver_from_der(certs, key)
}

fn resolver_from_der(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> anyhow::Result<LoadedCertResolver> {
    let pin = leaf_cert_pin(&certs)?;
    let provider = rustls::crypto::ring::default_provider();
    let certified =
        CertifiedKey::from_der(certs, key, &provider).context("build rustls certified key")?;
    Ok(LoadedCertResolver {
        resolver: Arc::new(SingleCertAndKey::from(certified)),
        pin,
    })
}

fn leaf_cert_pin(certs: &[CertificateDer<'static>]) -> anyhow::Result<String> {
    let leaf = certs
        .first()
        .ok_or_else(|| anyhow::anyhow!("cert chain must contain a leaf certificate"))?;
    Ok(hex::encode(Sha256::digest(leaf.as_ref())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    #[test]
    fn resolver_from_der_sets_leaf_sha256_pin() {
        super::super::install_default_crypto_provider();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .expect("certificate params");
        let key_pair = rcgen::KeyPair::generate().expect("key pair");
        let cert = params.self_signed(&key_pair).expect("self signed cert");
        let cert_der = cert.der().clone();
        let expected = hex::encode(Sha256::digest(cert_der.as_ref()));
        let key_der: PrivateKeyDer<'static> =
            PrivatePkcs8KeyDer::from(key_pair.serialize_der()).into();

        let loaded = resolver_from_der(vec![cert_der], key_der).expect("resolver");

        assert_eq!(loaded.pin, expected);
        assert_eq!(loaded.pin.len(), 64);
    }
}
