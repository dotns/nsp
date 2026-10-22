//! DoT (DNS-over-TLS) upstream transport.
//!
//! RFC 7858: TLS over TCP with the same length-prefixed framing as plain TCP
//! (RFC 1035 §4.2.2). Connections are kept in a per-upstream pool and reused
//! for later queries, one query at a time per connection; a pooled
//! connection the server has closed is replaced by a new one.
//!
//! Trust model:
//! - Default: validate against the Mozilla CA bundle via `webpki-roots`.
//! - `tls_ca`: validate against that PEM bundle only, for resolvers with a
//!   private CA.
//! - `tls_insecure = true`: operator-opted bypass that accepts any presented
//!   cert. Intended for self-hosted DoT servers on LANs / dev rigs where the
//!   resolver presents a self-signed cert. Logged at WARN on every use.
//!
//! `tls_client_cert` / `tls_client_key` add a client certificate for
//! resolvers that require one. The files are read for every query, so a
//! rotated file takes effect without a reload.
//!
//! Shares the `ring` `CryptoProvider` installed elsewhere in the binary
//! (see `crates/nsp/src/tls/mod.rs::install_default_crypto_provider`).
//! No additional install here.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tracing::warn;

use crate::error::DnsError;

/// PEM files of a DoT upstream: the CAs that verify the server and the
/// client certificate with its key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct TlsFiles {
    pub ca: Option<PathBuf>,
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
}

/// Send `query` to `addr` over DoT and return the raw response bytes.
///
/// `addr` is socket form (`host:port` or `[v6]:port`).
/// `server_name` overrides the SNI / cert-verification host; falls back to
/// the host portion of `addr` when `None`.
/// `tls_insecure == true` accepts any server cert (and IP-literal SNI).
/// `files` supplies a private CA and a client certificate.
pub async fn query_dot(
    addr: &str,
    server_name: Option<&str>,
    tls_insecure: bool,
    files: &TlsFiles,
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

    let key = PoolKey {
        addr: addr.to_owned(),
        sni: sni_str.to_owned(),
        insecure: tls_insecure,
        files: files.clone(),
    };
    let exchange = async {
        if let Some(stream) = take_idle(&key) {
            // The server may have closed it since; fall back to a new one.
            if let Ok((resp, stream)) = exchange(stream, len, query).await {
                put_idle(key.clone(), stream);
                return Ok(resp);
            }
        }
        let connector = TlsConnector::from(Arc::new(client_config(tls_insecure, files, addr)?));
        let tcp = TcpStream::connect(addr).await?;
        let stream = connector.connect(sni, tcp).await?;
        let (resp, stream) = exchange(stream, len, query).await?;
        put_idle(key.clone(), stream);
        Ok(resp)
    };
    match tokio::time::timeout(timeout, exchange).await {
        Ok(res) => res,
        Err(_) => Err(DnsError::Timeout),
    }
}

/// Idle connections are dropped after this long.
const IDLE_TTL: Duration = Duration::from_secs(20);
/// Idle connections kept per upstream.
const MAX_IDLE: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PoolKey {
    addr: String,
    sni: String,
    insecure: bool,
    files: TlsFiles,
}

type Stream = TlsStream<TcpStream>;

/// Idle connections of one upstream with the time each was put back.
type Idle = Vec<(Stream, Instant)>;

static POOL: LazyLock<Mutex<HashMap<PoolKey, Idle>>> = LazyLock::new(Default::default);

/// The most recently used idle connection of `key` that is still fresh.
fn take_idle(key: &PoolKey) -> Option<Stream> {
    let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
    let idle = pool.get_mut(key)?;
    idle.retain(|(_, since)| since.elapsed() < IDLE_TTL);
    idle.pop().map(|(stream, _)| stream)
}

fn put_idle(key: PoolKey, stream: Stream) {
    let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
    let idle = pool.entry(key).or_default();
    idle.retain(|(_, since)| since.elapsed() < IDLE_TTL);
    if idle.len() < MAX_IDLE {
        idle.push((stream, Instant::now()));
    }
}

/// One length-prefixed query and response on `stream`. The response must
/// carry the query's ID, otherwise the stream is out of step and dropped.
async fn exchange(
    mut stream: Stream,
    len: u16,
    query: &[u8],
) -> Result<(Vec<u8>, Stream), DnsError> {
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(query).await?;
    stream.flush().await?;
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let mut buf = vec![0u8; u16::from_be_bytes(len_buf) as usize];
    stream.read_exact(&mut buf).await?;
    if buf.get(..2) != query.get(..2) {
        return Err(DnsError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "DoT response ID does not match the query",
        )));
    }
    Ok((buf, stream))
}

/// Build the client config of one DoT upstream, reading its PEM files.
pub fn client_config(
    tls_insecure: bool,
    files: &TlsFiles,
    addr: &str,
) -> Result<ClientConfig, DnsError> {
    let builder = if tls_insecure {
        warn!(
            target: "dns_driver::upstream::tls",
            addr = addr,
            "DoT upstream using tls_insecure=true; server cert verification disabled"
        );
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyVerifier))
    } else {
        let mut roots = RootCertStore::empty();
        match &files.ca {
            Some(path) => {
                for cert in read_certs(path)? {
                    roots
                        .add(cert)
                        .map_err(|err| invalid_file("tls_ca", path, err))?;
                }
            }
            None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        }
        ClientConfig::builder().with_root_certificates(roots)
    };
    match (&files.client_cert, &files.client_key) {
        (None, None) => Ok(builder.with_no_client_auth()),
        (Some(cert), Some(key)) => {
            let chain = read_certs(cert)?;
            let key_der = rustls_pemfile::private_key(&mut read_file(key)?.as_slice())
                .map_err(|err| invalid_file("tls_client_key", key, err))?
                .ok_or_else(|| invalid_file("tls_client_key", key, "no private key"))?;
            builder
                .with_client_auth_cert(chain, key_der)
                .map_err(|err| invalid_file("tls_client_cert", cert, err))
        }
        _ => Err(DnsError::InvalidUrl(
            "tls_client_cert and tls_client_key must be set together".into(),
        )),
    }
}

fn read_file(path: &Path) -> Result<Vec<u8>, DnsError> {
    std::fs::read(path).map_err(|err| invalid_file("file", path, err))
}

/// Every certificate in a PEM file; an empty file is an error.
fn read_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, DnsError> {
    let certs = rustls_pemfile::certs(&mut read_file(path)?.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| invalid_file("certificate", path, err))?;
    if certs.is_empty() {
        return Err(invalid_file("certificate", path, "no certificate"));
    }
    Ok(certs)
}

fn invalid_file(what: &str, path: &Path, err: impl std::fmt::Display) -> DnsError {
    DnsError::InvalidUrl(format!("{what} {}: {err}", path.display()))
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
pub(crate) mod tests {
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
        let mut q = Message::new(QID, MessageType::Query, OpCode::Query);
        q.metadata.recursion_desired = true;
        let name = Name::from_ascii("example.com.").expect("name");
        q.add_query(Query::query(name, RecordType::A));
        q.to_vec().expect("serialize query")
    }

    fn build_noerror_response(query: &[u8]) -> Vec<u8> {
        let mut m = Message::from_vec(query).expect("parse query");
        m.metadata.message_type = MessageType::Response;
        m.metadata.recursion_available = true;
        m.metadata.response_code = ResponseCode::NoError;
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
        let resp = query_dot(
            &addr,
            Some(sni),
            true,
            &TlsFiles::default(),
            &query,
            Duration::from_secs(3),
        )
        .await
        .expect("dot query");
        let parsed = Message::from_vec(&resp).expect("parse resp");
        assert_eq!(parsed.id, QID);
        assert_eq!(parsed.response_code, ResponseCode::NoError);
        assert_eq!(parsed.message_type, MessageType::Response);

        server.await.expect("server task");
    }

    #[tokio::test]
    async fn ip_literal_sni_rejected_when_secure() {
        let q = build_query();
        let err = query_dot(
            "127.0.0.1:8530",
            Some("127.0.0.1"),
            false,
            &TlsFiles::default(),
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

    /// A private CA, a server certificate for `www.example.net` and a
    /// client certificate, as PEM files in `dir`.
    struct PrivatePki {
        server: (CertificateDer<'static>, PrivateKeyDer<'static>),
        ca_der: CertificateDer<'static>,
        files: TlsFiles,
    }

    fn private_pki(dir: &std::path::Path) -> PrivatePki {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let server_key = KeyPair::generate().unwrap();
        let server = CertificateParams::new(vec!["www.example.net".to_owned()])
            .unwrap()
            .signed_by(&server_key, &ca, &ca_key)
            .unwrap();
        let client_key = KeyPair::generate().unwrap();
        let client = CertificateParams::new(vec!["client".to_owned()])
            .unwrap()
            .signed_by(&client_key, &ca, &ca_key)
            .unwrap();
        std::fs::write(dir.join("ca.pem"), ca.pem()).unwrap();
        std::fs::write(dir.join("client.pem"), client.pem()).unwrap();
        std::fs::write(dir.join("client-key.pem"), client_key.serialize_pem()).unwrap();
        PrivatePki {
            server: (
                CertificateDer::from(server.der().to_vec()),
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
            ),
            ca_der: CertificateDer::from(ca.der().to_vec()),
            files: TlsFiles {
                ca: Some(dir.join("ca.pem")),
                client_cert: Some(dir.join("client.pem")),
                client_key: Some(dir.join("client-key.pem")),
            },
        }
    }

    /// A one-shot DoT server that requires a client certificate from the
    /// private CA and answers NOERROR.
    async fn mtls_server(pki: &PrivatePki) -> (String, tokio::task::JoinHandle<()>) {
        let mut roots = RootCertStore::empty();
        roots.add(pki.ca_der.clone()).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .unwrap();
        let config = ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![pki.server.0.clone()], pki.server.1.clone_key())
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                return;
            };
            let mut len_buf = [0u8; 2];
            if tls.read_exact(&mut len_buf).await.is_err() {
                return;
            }
            let mut buf = vec![0u8; u16::from_be_bytes(len_buf) as usize];
            tls.read_exact(&mut buf).await.unwrap();
            let reply = build_noerror_response(&buf);
            tls.write_all(&(reply.len() as u16).to_be_bytes())
                .await
                .unwrap();
            tls.write_all(&reply).await.unwrap();
            tls.flush().await.unwrap();
        });
        (addr, server)
    }

    #[tokio::test]
    async fn dot_presents_a_client_certificate_and_trusts_the_private_ca() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = tempfile::tempdir().unwrap();
        let pki = private_pki(dir.path());
        let (addr, server) = mtls_server(&pki).await;

        let resp = query_dot(
            &addr,
            Some("www.example.net"),
            false,
            &pki.files,
            &build_query(),
            Duration::from_secs(3),
        )
        .await
        .expect("mTLS DoT query");

        assert_eq!(Message::from_vec(&resp).unwrap().id, QID);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn dot_without_the_client_certificate_is_refused() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = tempfile::tempdir().unwrap();
        let pki = private_pki(dir.path());
        let (addr, server) = mtls_server(&pki).await;
        let ca_only = TlsFiles {
            ca: pki.files.ca.clone(),
            ..TlsFiles::default()
        };

        let result = query_dot(
            &addr,
            Some("www.example.net"),
            false,
            &ca_only,
            &build_query(),
            Duration::from_secs(3),
        )
        .await;

        assert!(result.is_err(), "{result:?}");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn dot_with_a_ca_rejects_servers_it_did_not_sign() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = tempfile::tempdir().unwrap();
        let pki = private_pki(dir.path());
        let other_dir = tempfile::tempdir().unwrap();
        let other = private_pki(other_dir.path());
        let (addr, server) = mtls_server(&pki).await;

        let result = query_dot(
            &addr,
            Some("www.example.net"),
            false,
            &other.files,
            &build_query(),
            Duration::from_secs(3),
        )
        .await;

        assert!(result.is_err(), "{result:?}");
        server.await.unwrap();
    }

    #[test]
    fn client_config_rejects_unreadable_or_unpaired_files() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = tempfile::tempdir().unwrap();
        let pki = private_pki(dir.path());

        assert!(client_config(false, &pki.files, "x:853").is_ok());
        let missing = TlsFiles {
            ca: Some(dir.path().join("nope.pem")),
            ..TlsFiles::default()
        };
        assert!(client_config(false, &missing, "x:853").is_err());
        let key_as_cert = TlsFiles {
            client_cert: pki.files.client_key.clone(),
            client_key: pki.files.client_key.clone(),
            ..TlsFiles::default()
        };
        assert!(client_config(false, &key_as_cert, "x:853").is_err());
    }

    /// A DoT server answering every query on a connection until the client
    /// closes it, or only the first when `close_after_answer`. Returns its
    /// address and the number of connections it accepted.
    pub(crate) async fn counting_server(
        close_after_answer: bool,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        delayed_server(close_after_answer, Duration::ZERO).await
    }

    /// As [`counting_server`], answering each query after `delay`.
    pub(crate) async fn delayed_server(
        close_after_answer: bool,
        delay: Duration,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (acceptor, _) = self_signed_acceptor();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&accepted);
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                count.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    loop {
                        let mut len_buf = [0u8; 2];
                        if tls.read_exact(&mut len_buf).await.is_err() {
                            return;
                        }
                        let mut buf = vec![0u8; u16::from_be_bytes(len_buf) as usize];
                        if tls.read_exact(&mut buf).await.is_err() {
                            return;
                        }
                        tokio::time::sleep(delay).await;
                        let reply = build_noerror_response(&buf);
                        let _ = tls.write_all(&(reply.len() as u16).to_be_bytes()).await;
                        let _ = tls.write_all(&reply).await;
                        let _ = tls.flush().await;
                        if close_after_answer {
                            let _ = tls.shutdown().await;
                            return;
                        }
                    }
                });
            }
        });
        (addr, accepted)
    }

    async fn ask(addr: &str) -> Result<Vec<u8>, DnsError> {
        query_dot(
            addr,
            Some("localhost"),
            true,
            &TlsFiles::default(),
            &build_query(),
            Duration::from_secs(3),
        )
        .await
    }

    #[tokio::test]
    async fn consecutive_queries_share_one_connection() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (addr, accepted) = counting_server(false).await;

        for _ in 0..3 {
            let resp = ask(&addr).await.expect("query");
            assert_eq!(Message::from_vec(&resp).unwrap().id, QID);
        }

        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_connection_closed_by_the_server_is_replaced() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (addr, accepted) = counting_server(true).await;

        ask(&addr).await.expect("first query");
        // Let the server's close reach the pooled stream.
        tokio::time::sleep(Duration::from_millis(50)).await;
        ask(&addr).await.expect("second query on a new connection");

        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 2);
    }
}
