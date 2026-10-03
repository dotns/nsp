use std::{
    fs::File,
    io::BufReader,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use quinn::{
    ClientConfig, Connection, Endpoint, IdleTimeout, RecvStream, SendStream, TransportConfig,
    VarInt,
};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
    CertificateError, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::{
    net::UdpSocket,
    sync::oneshot,
    time::{self, Instant, MissedTickBehavior},
};
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::proto::{
    read_stream_frame, write_control_preamble, write_stream_frame, ControlMsg, DenyReason,
    ProtoError, ProtoMode, ALPN_NSPWG,
};

const UDP_BUFFER_BYTES: usize = 65_536;
const INITIAL_BACKOFF: Duration = Duration::from_millis(200);
const MAX_BACKOFF: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(1);
const IDLE_TIMEOUT_MS: u32 = 5_000;
const CONTROL_PING_INTERVAL: Duration = Duration::from_secs(1);
const CONTROL_PONG_TIMEOUT: Duration = Duration::from_secs(3);
const CONTROL_PING_WRITE_TIMEOUT: Duration = Duration::from_millis(500);
const DATAGRAM_BUFFER_BYTES: usize = 1024 * 1024;
const NORMAL_CLOSE_CODE: u32 = 0;
const FATAL_HELLO_DENY_GRACE_RETRIES: usize = 1;

pub struct ClientArgs {
    pub remote: SocketAddr,
    pub sni: String,
    pub trust: ClientTrust,
    pub psk: [u8; 32],
    pub local: SocketAddr,
    pub mode: ClientMode,
    pub cancel: CancellationToken,
}

pub enum ClientTrust {
    Pin([u8; 32]),
    Ca(PathBuf),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientMode {
    Auto,
    ForceDatagram,
    ForceStream,
}

#[derive(thiserror::Error, Debug)]
pub enum ClientError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("QUIC connect error: {0}")]
    Connect(#[from] quinn::ConnectError),
    #[error("timed out connecting to {0}")]
    ConnectTimeout(SocketAddr),
    #[error("QUIC connection error: {0}")]
    Connection(#[from] quinn::ConnectionError),
    #[error("QUIC datagram send error: {0}")]
    DatagramSend(String),
    #[error("TLS config error: {0}")]
    TlsConfig(String),
    #[error("CA file contains no usable certificates: {0}")]
    EmptyCa(PathBuf),
    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),
    #[error("server denied Hello: {0:?}")]
    HelloDenied(DenyReason),
    #[error("unexpected control message: {0:?}")]
    UnexpectedControl(ControlMsg),
    #[error("server selected {server:?}, but client mode requires {requested:?}")]
    ModeMismatch {
        requested: ClientMode,
        server: ProtoMode,
    },
}

pub async fn run(args: ClientArgs) -> Result<(), ClientError> {
    let config = client_config(&args.trust)?;
    run_with_config(args, config, None).await
}

/// Run the client and report its bound local UDP address after binding.
/// The socket remains owned by the client across reconnects until this call exits.
///
/// # Errors
/// Returns the same configuration, bind, and terminal authentication errors as [`run`].
pub async fn run_with_ready(
    args: ClientArgs,
    ready: oneshot::Sender<SocketAddr>,
) -> Result<(), ClientError> {
    let config = client_config(&args.trust)?;
    run_with_config(args, config, Some(ready)).await
}

#[cfg(feature = "insecure-skip-verify")]
pub(crate) async fn run_insecure(args: InsecureClientArgs) -> Result<(), ClientError> {
    let config = client_config_with_verifier(SkipServerVerification::new())?;
    run_with_config(
        ClientArgs {
            remote: args.remote,
            sni: args.sni,
            trust: ClientTrust::Pin([0; 32]),
            psk: args.psk,
            local: args.local,
            mode: args.mode,
            cancel: args.cancel,
        },
        config,
        None,
    )
    .await
}

#[cfg(feature = "insecure-skip-verify")]
pub(crate) struct InsecureClientArgs {
    pub remote: SocketAddr,
    pub sni: String,
    pub psk: [u8; 32],
    pub local: SocketAddr,
    pub mode: ClientMode,
    pub cancel: CancellationToken,
}

async fn run_with_config(
    args: ClientArgs,
    config: ClientConfig,
    ready: Option<oneshot::Sender<SocketAddr>>,
) -> Result<(), ClientError> {
    let local = UdpSocket::bind(args.local).await?;
    if let Some(ready) = ready {
        let _ = ready.send(local.local_addr()?);
    }
    let mut backoff = INITIAL_BACKOFF;
    let mut local_peer = None;
    let mut consecutive_auth_failures = 0_usize;
    let mut consecutive_rate_limited = 0_usize;
    let mut consecutive_mode_mismatches = 0_usize;

    loop {
        tokio::select! {
            biased;
            _ = args.cancel.cancelled() => return Ok(()),
            result = run_one_connection(&args, &config, &local, &mut local_peer) => {
                match result {
                    Ok(()) => {
                        backoff = INITIAL_BACKOFF;
                        consecutive_auth_failures = 0;
                        consecutive_rate_limited = 0;
                        consecutive_mode_mismatches = 0;
                    }
                    Err(ClientError::HelloDenied(reason @ DenyReason::AuthFailed)) => {
                        warn!(reason = ?reason, remote = %args.remote, "QUIC tunnel Hello denied");
                        backoff = INITIAL_BACKOFF;
                        consecutive_auth_failures += 1;
                        consecutive_rate_limited = 0;
                        consecutive_mode_mismatches = 0;
                        if consecutive_auth_failures > FATAL_HELLO_DENY_GRACE_RETRIES {
                            return Err(ClientError::HelloDenied(reason));
                        }
                    }
                    Err(ClientError::HelloDenied(reason @ DenyReason::RateLimited)) => {
                        warn!(reason = ?reason, remote = %args.remote, "QUIC tunnel Hello denied");
                        backoff = INITIAL_BACKOFF;
                        consecutive_auth_failures = 0;
                        consecutive_rate_limited += 1;
                        consecutive_mode_mismatches = 0;
                        if consecutive_rate_limited > FATAL_HELLO_DENY_GRACE_RETRIES {
                            return Err(ClientError::HelloDenied(reason));
                        }
                    }
                    Err(ClientError::HelloDenied(reason @ DenyReason::ServerBusy)) => {
                        warn!(reason = ?reason, remote = %args.remote, "QUIC tunnel Hello denied");
                        consecutive_auth_failures = 0;
                        consecutive_rate_limited = 0;
                        consecutive_mode_mismatches = 0;
                    }
                    Err(err @ ClientError::ModeMismatch { .. }) => {
                        warn!(error = %err, remote = %args.remote, "QUIC tunnel mode mismatch");
                        backoff = INITIAL_BACKOFF;
                        consecutive_auth_failures = 0;
                        consecutive_rate_limited = 0;
                        consecutive_mode_mismatches += 1;
                        if consecutive_mode_mismatches > FATAL_HELLO_DENY_GRACE_RETRIES {
                            return Err(err);
                        }
                    }
                    Err(err) => {
                        warn!(error = ?err, remote = %args.remote, "QUIC tunnel connection ended");
                        consecutive_auth_failures = 0;
                        consecutive_rate_limited = 0;
                        consecutive_mode_mismatches = 0;
                    }
                }
            }
        }

        if args.cancel.is_cancelled() {
            return Ok(());
        }

        tokio::select! {
            biased;
            _ = args.cancel.cancelled() => return Ok(()),
            _ = time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

async fn run_one_connection(
    args: &ClientArgs,
    config: &ClientConfig,
    local: &UdpSocket,
    local_peer: &mut Option<SocketAddr>,
) -> Result<(), ClientError> {
    let mut endpoint = Endpoint::client(quic_bind_addr(args.remote))?;
    endpoint.set_default_client_config(config.clone());

    let connecting = endpoint.connect(args.remote, &args.sni)?;
    let conn = tokio::select! {
        biased;
        _ = args.cancel.cancelled() => return Ok(()),
        connected = time::timeout(CONNECT_TIMEOUT, connecting) => {
            connected.map_err(|_| ClientError::ConnectTimeout(args.remote))??
        },
    };

    let result = bridge_connection(args, local, local_peer, conn.clone()).await;
    conn.close(VarInt::from_u32(NORMAL_CLOSE_CODE), b"reconnect");
    endpoint.close(VarInt::from_u32(NORMAL_CLOSE_CODE), b"reconnect");
    result
}

async fn bridge_connection(
    args: &ClientArgs,
    local: &UdpSocket,
    local_peer: &mut Option<SocketAddr>,
    conn: Connection,
) -> Result<(), ClientError> {
    let (mut control_send, mut control_recv) = conn.open_bi().await?;
    write_control_preamble(&mut control_send).await?;
    ControlMsg::Hello { psk: args.psk }
        .write(&mut control_send)
        .await?;

    let ack = tokio::select! {
        biased;
        _ = args.cancel.cancelled() => return Ok(()),
        msg = ControlMsg::read(&mut control_recv) => msg?,
    };
    let server_mode = match ack {
        ControlMsg::HelloAck { mode, .. } => mode,
        ControlMsg::HelloDeny { reason } => return Err(ClientError::HelloDenied(reason)),
        other => return Err(ClientError::UnexpectedControl(other)),
    };
    let mode = checked_mode(args.mode, server_mode)?;

    match mode {
        ProtoMode::Datagram => {
            bridge_datagram(args, local, local_peer, conn, control_send, control_recv).await
        }
        ProtoMode::Stream => {
            let (stream_send, stream_recv) = conn.open_bi().await?;
            bridge_stream(
                args,
                local,
                local_peer,
                StreamBridge {
                    _conn: conn,
                    control_send,
                    control_recv,
                    stream_send,
                    stream_recv,
                },
            )
            .await
        }
    }
}

async fn bridge_datagram(
    args: &ClientArgs,
    local: &UdpSocket,
    local_peer: &mut Option<SocketAddr>,
    conn: Connection,
    mut control_send: SendStream,
    mut control_recv: RecvStream,
) -> Result<(), ClientError> {
    let mut udp_buf = vec![0_u8; UDP_BUFFER_BYTES];
    let mut ping_tick = time::interval(CONTROL_PING_INTERVAL);
    ping_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut last_pong = Instant::now();
    loop {
        tokio::select! {
            biased;
            _ = args.cancel.cancelled() => return Ok(()),
            _ = conn.closed() => return Ok(()),
            _ = ping_tick.tick() => {
                if last_pong.elapsed() > CONTROL_PONG_TIMEOUT {
                    return Ok(());
                }
                if !write_control_ping(&mut control_send).await? {
                    return Ok(());
                }
            }
            msg = ControlMsg::read(&mut control_recv) => {
                match handle_control_msg(msg).await? {
                    ControlAction::Continue => {}
                    ControlAction::Pong => last_pong = Instant::now(),
                    ControlAction::DowngradeToStream => {
                        let (stream_send, stream_recv) = conn.accept_bi().await?;
                        return bridge_stream(args, local, local_peer, StreamBridge {
                            _conn: conn,
                            control_send,
                            control_recv,
                            stream_send,
                            stream_recv,
                        })
                        .await;
                    }
                    ControlAction::Closed => return Ok(()),
                }
            }
            recv = local.recv_from(&mut udp_buf) => {
                let (n, peer) = recv?;
                *local_peer = Some(peer);
                conn.send_datagram(Bytes::copy_from_slice(&udp_buf[..n]))
                    .map_err(|err| ClientError::DatagramSend(err.to_string()))?;
            }
            datagram = conn.read_datagram() => {
                let data = datagram?;
                if let Some(peer) = *local_peer {
                    local.send_to(&data, peer).await?;
                }
            }
        }
    }
}

async fn bridge_stream(
    args: &ClientArgs,
    local: &UdpSocket,
    local_peer: &mut Option<SocketAddr>,
    mut bridge: StreamBridge,
) -> Result<(), ClientError> {
    let mut udp_buf = vec![0_u8; UDP_BUFFER_BYTES];
    let mut ping_tick = time::interval(CONTROL_PING_INTERVAL);
    ping_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut last_pong = Instant::now();
    loop {
        tokio::select! {
            biased;
            _ = args.cancel.cancelled() => return Ok(()),
            _ = bridge._conn.closed() => return Ok(()),
            _ = ping_tick.tick() => {
                if last_pong.elapsed() > CONTROL_PONG_TIMEOUT {
                    return Ok(());
                }
                if !write_control_ping(&mut bridge.control_send).await? {
                    return Ok(());
                }
            }
            msg = ControlMsg::read(&mut bridge.control_recv) => {
                match handle_control_msg(msg).await? {
                    ControlAction::Continue | ControlAction::DowngradeToStream => {}
                    ControlAction::Pong => last_pong = Instant::now(),
                    ControlAction::Closed => return Ok(()),
                }
            }
            recv = local.recv_from(&mut udp_buf) => {
                let (n, peer) = recv?;
                *local_peer = Some(peer);
                write_stream_frame(&mut bridge.stream_send, &udp_buf[..n]).await?;
            }
            frame = read_stream_frame(&mut bridge.stream_recv) => {
                match frame {
                    Ok(data) => {
                        if let Some(peer) = *local_peer {
                            local.send_to(&data, peer).await?;
                        }
                    }
                    Err(ProtoError::Io(err)) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                    Err(err) => return Err(err.into()),
                }
            }
        }
    }
}

struct StreamBridge {
    _conn: Connection,
    control_send: SendStream,
    control_recv: RecvStream,
    stream_send: SendStream,
    stream_recv: RecvStream,
}

enum ControlAction {
    Continue,
    Pong,
    DowngradeToStream,
    Closed,
}

async fn handle_control_msg(
    msg: Result<ControlMsg, ProtoError>,
) -> Result<ControlAction, ClientError> {
    match msg {
        Ok(ControlMsg::Ping) => Ok(ControlAction::Pong),
        Ok(ControlMsg::ModeDowngrade {
            mode: ProtoMode::Stream,
        }) => Ok(ControlAction::DowngradeToStream),
        Ok(ControlMsg::HelloDeny { reason }) => Err(ClientError::HelloDenied(reason)),
        Ok(_) => Ok(ControlAction::Continue),
        Err(ProtoError::Io(err)) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
            Ok(ControlAction::Closed)
        }
        Err(err) => Err(err.into()),
    }
}

async fn write_control_ping(control_send: &mut SendStream) -> Result<bool, ClientError> {
    match time::timeout(
        CONTROL_PING_WRITE_TIMEOUT,
        ControlMsg::Ping.write(control_send),
    )
    .await
    {
        Ok(result) => {
            result?;
            Ok(true)
        }
        Err(_) => Ok(false),
    }
}

fn checked_mode(requested: ClientMode, server: ProtoMode) -> Result<ProtoMode, ClientError> {
    match (requested, server) {
        (ClientMode::Auto, mode)
        | (ClientMode::ForceDatagram, mode @ ProtoMode::Datagram)
        | (ClientMode::ForceStream, mode @ ProtoMode::Stream) => Ok(mode),
        (requested, server) => Err(ClientError::ModeMismatch { requested, server }),
    }
}

fn client_config(trust: &ClientTrust) -> Result<ClientConfig, ClientError> {
    match trust {
        ClientTrust::Pin(pin) => client_config_with_verifier(PinServerVerifier::new(*pin)),
        ClientTrust::Ca(path) => {
            crate::tls::install_ring_provider_once();
            let roots = load_ca_roots(path)?;
            let mut tls = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            tls.alpn_protocols = vec![ALPN_NSPWG.to_vec()];
            let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
                .map_err(|err| ClientError::TlsConfig(err.to_string()))?;
            Ok(client_config_from_quic(quic))
        }
    }
}

fn client_config_with_verifier(
    verifier: Arc<dyn ServerCertVerifier>,
) -> Result<ClientConfig, ClientError> {
    crate::tls::install_ring_provider_once();
    let mut tls = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN_NSPWG.to_vec()];
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|err| ClientError::TlsConfig(err.to_string()))?;
    Ok(client_config_from_quic(quic))
}

fn client_config_from_quic(quic: quinn::crypto::rustls::QuicClientConfig) -> ClientConfig {
    let mut config = ClientConfig::new(Arc::new(quic));
    let mut transport = TransportConfig::default();
    transport.initial_mtu(1500);
    transport.keep_alive_interval(Some(KEEP_ALIVE_INTERVAL));
    transport.max_idle_timeout(Some(IdleTimeout::from(VarInt::from_u32(IDLE_TIMEOUT_MS))));
    transport.datagram_receive_buffer_size(Some(DATAGRAM_BUFFER_BYTES));
    transport.datagram_send_buffer_size(DATAGRAM_BUFFER_BYTES);
    config.transport_config(Arc::new(transport));
    config
}

fn load_ca_roots(path: &PathBuf) -> Result<RootCertStore, ClientError> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| ClientError::TlsConfig(err.to_string()))?;
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(ClientError::EmptyCa(path.clone()));
    }
    Ok(roots)
}

fn quic_bind_addr(remote: SocketAddr) -> SocketAddr {
    match remote {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

#[derive(Debug)]
struct PinServerVerifier {
    pin: [u8; 32],
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl PinServerVerifier {
    fn new(pin: [u8; 32]) -> Arc<Self> {
        Arc::new(Self {
            pin,
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        })
    }
}

impl ServerCertVerifier for PinServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        if got.as_slice().ct_eq(self.pin.as_slice()).unwrap_u8() == 1 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_verifier_rejects_one_byte_mismatch() -> Result<(), Box<dyn std::error::Error>> {
        crate::tls::install_ring_provider_once();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_owned()])?;
        let key_pair = rcgen::KeyPair::generate()?;
        let cert_der = params.self_signed(&key_pair)?.der().clone();
        let mut pin: [u8; 32] = Sha256::digest(cert_der.as_ref()).into();
        pin[0] ^= 0x01;

        let verifier = PinServerVerifier::new(pin);
        let server_name = ServerName::try_from("localhost")?;
        let result =
            verifier.verify_server_cert(&cert_der, &[], &server_name, &[], UnixTime::now());

        assert!(matches!(
            result,
            Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure
            ))
        ));
        Ok(())
    }
}

#[cfg(feature = "insecure-skip-verify")]
#[derive(Debug)]
struct SkipServerVerification(Arc<rustls::crypto::CryptoProvider>);

#[cfg(feature = "insecure-skip-verify")]
impl SkipServerVerification {
    fn new() -> Arc<Self> {
        Arc::new(Self(Arc::new(rustls::crypto::ring::default_provider())))
    }
}

#[cfg(feature = "insecure-skip-verify")]
impl ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
