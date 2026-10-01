#![allow(dead_code)]

use std::{collections::HashMap, error::Error, net::SocketAddr, sync::Arc, time::Duration};

use nsp_quic_tun::{
    proto::{write_control_preamble, ControlMsg, ProtoMode, ALPN_NSPWG},
    server::{
        BridgeReap, BridgeSlotKey, InMemoryPskResolver, PskIdentity, RunningServer, ServerArgs,
    },
    ClientArgs, ClientError, ModeOverride,
};
use quinn::{ClientConfig, Connection, Endpoint, RecvStream, SendStream, TransportConfig};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
    RootCertStore,
};
use sha2::{Digest, Sha256};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

pub type TestResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

pub type TestTls = (Arc<rustls::ServerConfig>, ClientConfig);
pub type TestServer = RunningServer;
pub type TestClient = (SocketAddr, JoinHandle<Result<(), ClientError>>);
pub type ClientConn = (Endpoint, Connection, SendStream, RecvStream, ProtoMode);
pub type EchoServer = (SocketAddr, CancellationToken, JoinHandle<TestResult<()>>);

pub fn psk(byte: u8) -> [u8; 32] {
    [byte; 32]
}

pub fn bridge_key(byte: u8) -> BridgeSlotKey {
    BridgeSlotKey([byte; 32])
}

pub fn identity(byte: u8) -> PskIdentity {
    PskIdentity {
        peer_id: format!("peer-{byte}"),
        bridge_slot_key: bridge_key(byte),
    }
}

pub fn resolver(entries: Vec<([u8; 32], PskIdentity)>) -> Arc<InMemoryPskResolver> {
    Arc::new(InMemoryPskResolver::new(HashMap::from_iter(entries)))
}

pub async fn spawn_client(args: ClientArgs) -> TestResult<TestClient> {
    let (ready, bound) = oneshot::channel();
    let handle = tokio::spawn(nsp_quic_tun::client::run_with_ready(args, ready));
    match bound.await {
        Ok(address) => Ok((address, handle)),
        Err(_) => {
            handle.await??;
            Err("client exited before publishing its bound address".into())
        }
    }
}

pub fn test_tls(alpn: Vec<Vec<u8>>) -> TestResult<TestTls> {
    nsp_quic_tun::install_ring_provider_once();
    let (cert_der, key_der) = generate_cert()?;

    let mut server = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der.clone_key())?;
    server.alpn_protocols = vec![ALPN_NSPWG.to_vec()];

    Ok((Arc::new(server), client_config(cert_der, alpn)?))
}

pub fn test_server_tls_with_pin() -> TestResult<(Arc<rustls::ServerConfig>, [u8; 32])> {
    nsp_quic_tun::install_ring_provider_once();
    let (cert_der, key_der) = generate_cert()?;
    let pin = Sha256::digest(cert_der.as_ref()).into();
    let mut server = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)?;
    server.alpn_protocols = vec![ALPN_NSPWG.to_vec()];
    Ok((Arc::new(server), pin))
}

pub fn generate_cert() -> TestResult<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let params = rcgen::CertificateParams::new(vec!["localhost".to_string()])?;
    let key_pair = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;
    let cert_der = cert.der().clone();
    let key_der: PrivateKeyDer<'static> = PrivatePkcs8KeyDer::from(key_pair.serialize_der()).into();
    Ok((cert_der, key_der))
}

pub fn client_config(
    cert_der: CertificateDer<'static>,
    alpn: Vec<Vec<u8>>,
) -> TestResult<ClientConfig> {
    nsp_quic_tun::install_ring_provider_once();
    let mut roots = RootCertStore::empty();
    roots.add(cert_der)?;
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = alpn;
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
    let mut config = ClientConfig::new(Arc::new(quic));
    let mut transport = TransportConfig::default();
    transport.initial_mtu(1500);
    transport.datagram_receive_buffer_size(Some(1024 * 1024));
    transport.datagram_send_buffer_size(1024 * 1024);
    config.transport_config(Arc::new(transport));
    Ok(config)
}

pub fn static_resolver(
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
) -> TestResult<Arc<dyn ResolvesServerCert>> {
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key_der)?;
    let certified_key = Arc::new(CertifiedKey::new(vec![cert_der], signing_key));
    Ok(Arc::new(StaticResolver { certified_key }))
}

struct StaticResolver {
    certified_key: Arc<CertifiedKey>,
}

impl core::fmt::Debug for StaticResolver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("StaticResolver")
    }
}

impl ResolvesServerCert for StaticResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.certified_key.clone())
    }
}

pub async fn spawn_server(
    listen: SocketAddr,
    upstream: SocketAddr,
    tls: Arc<rustls::ServerConfig>,
    psk_resolver: Arc<InMemoryPskResolver>,
) -> TestResult<TestServer> {
    let (_bridge_reap_tx, bridge_reap_rx) = mpsc::channel(8);
    spawn_server_inner(
        listen,
        upstream,
        tls,
        psk_resolver,
        bridge_reap_rx,
        ModeOverride::Auto,
        None,
    )
    .await
}

pub async fn spawn_server_with_reap(
    listen: SocketAddr,
    upstream: SocketAddr,
    tls: Arc<rustls::ServerConfig>,
    psk_resolver: Arc<InMemoryPskResolver>,
) -> TestResult<(TestServer, mpsc::Sender<BridgeReap>)> {
    let (bridge_reap_tx, bridge_reap_rx) = mpsc::channel(8);
    Ok((
        spawn_server_inner(
            listen,
            upstream,
            tls,
            psk_resolver,
            bridge_reap_rx,
            ModeOverride::Auto,
            None,
        )
        .await?,
        bridge_reap_tx,
    ))
}

pub async fn spawn_server_with_datagram_size_override(
    listen: SocketAddr,
    upstream: SocketAddr,
    tls: Arc<rustls::ServerConfig>,
    psk_resolver: Arc<InMemoryPskResolver>,
    datagram_size_override: Arc<dyn Fn() -> Option<usize> + Send + Sync>,
) -> TestResult<TestServer> {
    let (_bridge_reap_tx, bridge_reap_rx) = mpsc::channel(8);
    spawn_server_inner(
        listen,
        upstream,
        tls,
        psk_resolver,
        bridge_reap_rx,
        ModeOverride::Auto,
        Some(datagram_size_override),
    )
    .await
}

pub async fn spawn_server_with_mode_override(
    listen: SocketAddr,
    upstream: SocketAddr,
    tls: Arc<rustls::ServerConfig>,
    psk_resolver: Arc<InMemoryPskResolver>,
    mode_override: ModeOverride,
    datagram_size_override: Arc<dyn Fn() -> Option<usize> + Send + Sync>,
) -> TestResult<TestServer> {
    let (_bridge_reap_tx, bridge_reap_rx) = mpsc::channel(8);
    spawn_server_inner(
        listen,
        upstream,
        tls,
        psk_resolver,
        bridge_reap_rx,
        mode_override,
        Some(datagram_size_override),
    )
    .await
}

async fn spawn_server_inner(
    listen: SocketAddr,
    upstream: SocketAddr,
    tls: Arc<rustls::ServerConfig>,
    psk_resolver: Arc<InMemoryPskResolver>,
    bridge_reap: mpsc::Receiver<BridgeReap>,
    mode_override: ModeOverride,
    datagram_size_override: Option<Arc<dyn Fn() -> Option<usize> + Send + Sync>>,
) -> TestResult<TestServer> {
    let cancel = CancellationToken::new();
    let mut args = ServerArgs::new(
        listen,
        upstream,
        tls,
        psk_resolver,
        bridge_reap,
        cancel.clone(),
    )
    .with_mode_override(mode_override);
    if let Some(datagram_size_override) = datagram_size_override {
        args = args.with_datagram_size_override(datagram_size_override);
    }
    Ok(nsp_quic_tun::server::spawn(args, Duration::from_secs(5)).await?)
}

pub async fn dial_with_psk(
    server_addr: SocketAddr,
    config: ClientConfig,
    psk: [u8; 32],
) -> TestResult<ClientConn> {
    let mut endpoint = Endpoint::client("127.0.0.1:0".parse()?)?;
    endpoint.set_default_client_config(config);
    let conn = endpoint.connect(server_addr, "localhost")?.await?;
    let (mut control_send, mut control_recv) = conn.open_bi().await?;
    write_control_preamble(&mut control_send).await?;
    ControlMsg::Hello { psk }.write(&mut control_send).await?;
    let ack = ControlMsg::read(&mut control_recv).await?;
    let mode = match ack {
        ControlMsg::HelloAck { mode, .. } => mode,
        other => return Err(format!("expected HelloAck, got {other:?}").into()),
    };
    Ok((endpoint, conn, control_send, control_recv, mode))
}

pub async fn shutdown(server: TestServer) -> TestResult<()> {
    server.cancel.cancel();
    let result = tokio::time::timeout(Duration::from_secs(2), server.handle).await??;
    result?;
    Ok(())
}

pub async fn spawn_echo_upstream() -> TestResult<EchoServer> {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let addr = socket.local_addr()?;
    let cancel = CancellationToken::new();
    let task_cancel = cancel.clone();
    let task = tokio::spawn(async move {
        let mut buf = [0_u8; 2048];
        loop {
            tokio::select! {
                _ = task_cancel.cancelled() => return Ok(()),
                recv = socket.recv_from(&mut buf) => {
                    let (n, peer) = recv?;
                    socket.send_to(&buf[..n], peer).await?;
                }
            }
        }
    });
    Ok((addr, cancel, task))
}

pub async fn shutdown_echo(echo: EchoServer) -> TestResult<()> {
    echo.1.cancel();
    let result = tokio::time::timeout(Duration::from_secs(2), echo.2).await??;
    result?;
    Ok(())
}

pub async fn assert_loopback_echo(
    local_addr: SocketAddr,
    payload: &[u8],
    timeout: Duration,
) -> TestResult<()> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = [0_u8; 2048];
    loop {
        socket.send_to(payload, local_addr).await?;
        match tokio::time::timeout(Duration::from_millis(200), socket.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) if &buf[..n] == payload => return Ok(()),
            Ok(Ok(_) | Err(_)) | Err(_) if tokio::time::Instant::now() < deadline => {}
            Ok(Err(err)) => return Err(err.into()),
            _ => {
                return Err(format!(
                    "timed out waiting for loopback echo for {}",
                    String::from_utf8_lossy(payload)
                )
                .into());
            }
        }
    }
}
