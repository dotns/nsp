//! DoT (DNS-over-TLS) upstream transport.
//!
//! RFC 7858: TLS over TCP with the same length-prefixed framing as plain TCP
//! (RFC 1035 §4.2.2). One TCP+TLS handshake per query — no connection pooling
//! in P4; pooling is a future optimisation if it ever becomes necessary.
//!
//! Trust model:
//! - Default: validate against the Mozilla CA bundle via `webpki-roots`.
//! - `tls_insecure = true`: operator-opted bypass that accepts any presented
//!   cert. Intended for self-hosted DoT servers on LANs / dev rigs where the
//!   resolver presents a self-signed cert. Logged at WARN on every use.
//!
//! Shares the `ring` `CryptoProvider` installed elsewhere in the binary
//! (see `crates/nsp/src/tls/mod.rs::install_default_crypto_provider`).
//! No additional install here.

use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::warn;

use crate::error::DnsError;

/// Send `query` to `addr` over DoT and return the raw response bytes.
///
/// `addr` is socket form (`host:port` or `[v6]:port`).
/// `server_name` overrides the SNI / cert-verification host; falls back to
/// the host portion of `addr` when `None`.
/// `tls_insecure == true` accepts any server cert (and IP-literal SNI).
pub async fn query_dot(
    addr: &str,
    server_name: Option<&str>,
    tls_insecure: bool,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, DnsError> {
    let len: u16 = query
        .len()
        .try_into()
        .map_err(|_| DnsError::Unsupported("dns query exceeds 65535 bytes"))?;

    let sni_str = server_name
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| host_from_addr(addr));
    // Shared with the startup-time validator so the two sites cannot drift.
    crate::upstream::url::require_valid_dot_sni(sni_str, tls_insecure)?;
    let sni: ServerName<'static> = ServerName::try_from(sni_str.to_owned())
        .map_err(|_| DnsError::InvalidUrl(sni_str.to_owned()))?;

    let client_config = build_client_config(tls_insecure, addr);
    let connector = TlsConnector::from(Arc::new(client_config));

    let addr_owned = addr.to_owned();
    let query_owned = query.to_vec();
    let fut = async move {
        let tcp = TcpStream::connect(&addr_owned).await?;
        let mut tls = connector.connect(sni, tcp).await?;
        tls.write_all(&len.to_be_bytes()).await?;
        tls.write_all(&query_owned).await?;
        tls.flush().await?;

        let mut len_buf = [0u8; 2];
        tls.read_exact(&mut len_buf).await?;
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        let mut buf = vec![0u8; resp_len];
        tls.read_exact(&mut buf).await?;
        Ok::<Vec<u8>, DnsError>(buf)
    };

    match tokio::time::timeout(timeout, fut).await {
        Ok(res) => res,
        Err(_) => Err(DnsError::Timeout),
    }
}

fn build_client_config(tls_insecure: bool, addr: &str) -> ClientConfig {
    if tls_insecure {
        warn!(
            target: "dns_driver::upstream::tls",
            addr = addr,
            "DoT upstream using tls_insecure=true; server cert verification disabled"
        );
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyVerifier))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    }
}

/// Extract the host portion from a socket-form address. Accepts both
/// `host:port` and bracketed `[v6]:port` forms; returns the host without
/// brackets.
fn host_from_addr(addr: &str) -> &str {
    if let Some(stripped) = addr.strip_prefix('[') {
        if let Some(end) = stripped.find(']') {
            return &stripped[..end];
        }
    }
    addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr)
}

/// Cert verifier that accepts any server cert. Used only when the operator
/// has explicitly set `tls_insecure = true` on the upstream.
#[derive(Debug)]
struct AcceptAnyVerifier;

impl ServerCertVerifier for AcceptAnyVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::{Name, RecordType};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::ServerConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;

    const QID: u16 = 0xBEEF;

    fn build_query() -> Vec<u8> {
        let mut q = Message::new();
        q.set_id(QID)
            .set_message_type(MessageType::Query)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true);
        let name = Name::from_ascii("example.com.").expect("name");
        q.add_query(Query::query(name, RecordType::A));
        q.to_vec().expect("serialize query")
    }

    fn build_noerror_response(query: &[u8]) -> Vec<u8> {
        let mut m = Message::from_vec(query).expect("parse query");
        m.set_message_type(MessageType::Response)
            .set_recursion_available(true)
            .set_response_code(ResponseCode::NoError);
        m.to_vec().expect("serialize response")
    }

    fn self_signed_acceptor() -> (TlsAcceptor, &'static str) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("rcgen self-signed");
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
        let server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], PrivateKeyDer::Pkcs8(key_der))
            .expect("server config");
        (TlsAcceptor::from(Arc::new(server_config)), "localhost")
    }

    #[tokio::test]
    async fn dot_upstream_smoke_tls_insecure() {
        // Ensure the ring provider is installed for the test binary
        // (in production it's installed by the binary's startup hook).
        let _ = rustls::crypto::ring::default_provider().install_default();

        let (acceptor, sni) = self_signed_acceptor();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr").to_string();

        let server = tokio::spawn(async move {
            let (tcp, _peer) = listener.accept().await.expect("accept");
            let mut tls = acceptor.accept(tcp).await.expect("tls accept");
            let mut len_buf = [0u8; 2];
            tls.read_exact(&mut len_buf).await.expect("read len");
            let n = u16::from_be_bytes(len_buf) as usize;
            let mut buf = vec![0u8; n];
            tls.read_exact(&mut buf).await.expect("read query");
            let reply = build_noerror_response(&buf);
            let rlen: u16 = reply.len().try_into().expect("reply len fits");
            tls.write_all(&rlen.to_be_bytes()).await.expect("write len");
            tls.write_all(&reply).await.expect("write reply");
            tls.flush().await.expect("flush");
        });

        let query = build_query();
        let resp = query_dot(&addr, Some(sni), true, &query, Duration::from_secs(3))
            .await
            .expect("dot query");
        let parsed = Message::from_vec(&resp).expect("parse resp");
        assert_eq!(parsed.id(), QID);
        assert_eq!(parsed.response_code(), ResponseCode::NoError);
        assert_eq!(parsed.message_type(), MessageType::Response);

        server.await.expect("server task");
    }

    #[tokio::test]
    async fn ip_literal_sni_rejected_when_secure() {
        let q = build_query();
        let err = query_dot(
            "127.0.0.1:8530",
            Some("127.0.0.1"),
            false,
            &q,
            Duration::from_millis(200),
        )
        .await
        .expect_err("must reject IP-literal SNI in secure mode");
        match err {
            DnsError::InvalidUrl(_) => {}
            other => panic!("expected InvalidUrl, got {other:?}"),
        }
    }

    #[test]
    fn host_from_addr_extracts_v4_and_v6() {
        assert_eq!(host_from_addr("1.1.1.1:853"), "1.1.1.1");
        assert_eq!(
            host_from_addr("[2606:4700:4700::1111]:853"),
            "2606:4700:4700::1111"
        );
        assert_eq!(host_from_addr("dns.example:853"), "dns.example");
    }
}
