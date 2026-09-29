// Enabled in CI: the scenario uses ephemeral loopback UDP sockets and one
// gateway/client pair, so it avoids the broad port fan-out that made older CLI
// E2E suites scarce-port sensitive.

use std::{
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use metrics_exporter_prometheus::PrometheusBuilder;
use nsp_api::{state::ObfuscationApiState, AppState};
use nsp_core::{
    auth,
    crypto::{JwtKey, MasterKey},
};
use nsp_quic_tun::{
    proto::ALPN_NSPWG, AcceptResult, ClientArgs, ClientMode, ClientTrust, CloseReason, Direction,
    DropReason, HandshakeFailureKind, MetricsHandle, MetricsSink, ServerArgs,
};
use nsp_wg_driver::{BackendKind, SqlitePskResolver, WgConfig, WgDriver};
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use secrecy::SecretString;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::{net::UdpSocket, task::JoinHandle};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt as _;

type TestResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[tokio::test(flavor = "current_thread")]
async fn api_psk_drives_companion_roundtrip_and_metrics() -> TestResult<()> {
    let recorder = PrometheusBuilder::new().build_recorder();
    let metrics_handle = recorder.handle();
    let _local_recorder = metrics::set_default_local_recorder(&recorder);

    let dir = std::env::temp_dir().join(format!(
        "nsp-api-wg-quic-e2e-{}-{}",
        std::process::id(),
        uuid::Uuid::now_v7()
    ));
    std::fs::create_dir_all(&dir)?;
    let db = nsp_db::open(&dir.join("test.db")).await?;
    let master_key = master_key();
    let (tls_quic, pin) = test_tls()?;
    let echo = spawn_echo_upstream().await?;
    let gateway_addr = reserve_udp_addr()?;
    let local_addr = reserve_udp_addr()?;

    let wg = WgDriver::new(
        wg_config(echo.addr.port()),
        db.clone(),
        master_key.clone(),
        None,
    );
    wg.prepare().await?;
    wg.set_tunnel_cert_metadata("self-signed", Some(hex_lower(&pin)))
        .await;

    let state = Arc::new(
        AppState::new(db.clone(), master_key.clone(), 60, "test")
            .with_wg(wg)
            .with_obfuscation(ObfuscationApiState {
                policy: Arc::new(std::sync::RwLock::new(
                    nsp_core::config::ObfuscationConfig {
                        enabled: true,
                        listen: gateway_addr,
                        upstream: echo.addr,
                        ..Default::default()
                    },
                )),
                cert_source: "self-signed",
            }),
    );

    let gateway = spawn_gateway(
        db.clone(),
        master_key.clone(),
        tls_quic,
        gateway_addr,
        echo.addr,
    )
    .await?;
    let token = token(&state.jwt_key);
    let status = send_json(
        state.clone(),
        Method::GET,
        "/api/wg/quic/status",
        &token,
        None,
        StatusCode::OK,
    )
    .await?;
    assert_eq!(status["enabled"], true);
    assert_eq!(status["mode"], "auto");
    assert_eq!(status["max_conns"], 1024);
    {
        let mut policy = state.obfuscation.policy.write().expect("policy lock");
        policy.mode = nsp_core::config::ObfuscationMode::Stream;
        policy.max_conns = 7;
    }
    let status = send_json(
        state.clone(),
        Method::GET,
        "/api/wg/quic/status",
        &token,
        None,
        StatusCode::OK,
    )
    .await?;
    assert_eq!(status["mode"], "stream");
    assert_eq!(status["max_conns"], 7);
    {
        let mut policy = state.obfuscation.policy.write().expect("policy lock");
        policy.mode = nsp_core::config::ObfuscationMode::Auto;
        policy.max_conns = 1024;
    }
    let user = send_json(
        state.clone(),
        Method::POST,
        "/api/users",
        &token,
        Some(json!({"name":"alice"})),
        StatusCode::CREATED,
    )
    .await?;
    let user_id = user["id"].as_str().expect("user id");
    let peer = send_json(
        state.clone(),
        Method::POST,
        &format!("/api/users/{user_id}/wg/peers"),
        &token,
        None,
        StatusCode::CREATED,
    )
    .await?;
    let peer_id = peer["peer"]["id"].as_str().expect("peer id");
    let tunnel = send_json(
        state,
        Method::POST,
        &format!("/api/users/{user_id}/wg/peers/{peer_id}/tunnel"),
        &token,
        None,
        StatusCode::CREATED,
    )
    .await?;
    assert_eq!(tunnel["profile"]["pin"], hex_lower(&pin));
    let psk = decode_psk(tunnel["psk"].as_str().expect("psk"))?;

    let client_cancel = CancellationToken::new();
    let client = tokio::spawn(nsp_quic_tun::client::run(ClientArgs {
        remote: gateway_addr,
        sni: "localhost".to_owned(),
        trust: ClientTrust::Pin(pin),
        psk,
        local: local_addr,
        mode: ClientMode::Auto,
        cancel: client_cancel.clone(),
    }));

    assert_udp_echo(local_addr, b"wg-quic-e2e", Duration::from_secs(5)).await?;
    let rendered = metrics_handle.render();
    assert!(
        rendered.contains(r#"nsp_wg_quic_connections_total{result="accepted"} 1"#),
        "accepted connection metric missing:\n{rendered}"
    );

    client_cancel.cancel();
    client.await??;
    shutdown_gateway(gateway).await?;
    shutdown_echo(echo).await?;
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

fn master_key() -> Arc<MasterKey> {
    let generated = MasterKey::generate();
    let b64 = SecretString::from(generated.to_base64());
    Arc::new(MasterKey::from_base64(&b64).expect("decode master key"))
}

fn token(jwt_key: &JwtKey) -> String {
    auth::issue_jwt("admin", 1, 60, jwt_key)
        .expect("issue jwt")
        .0
}

fn wg_config(port: u16) -> WgConfig {
    WgConfig {
        interface: "wg-quic-e2e".to_owned(),
        listen_port: port,
        subnet: Some("10.66.66.0/24".parse().expect("subnet")),
        endpoint_host: Some("localhost".to_owned()),
        wan_interface: None,
        backend: BackendKind::Userspace,
    }
}

async fn send_json(
    state: Arc<AppState>,
    method: Method,
    uri: &str,
    bearer: &str,
    body: Option<Value>,
    expected: StatusCode,
) -> TestResult<Value> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"));
    let body = if let Some(body) = body {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        Body::from(body.to_string())
    } else {
        Body::empty()
    };
    let response = nsp_api::router(state).oneshot(builder.body(body)?).await?;
    assert_eq!(response.status(), expected, "{uri}");
    let bytes = to_bytes(response.into_body(), usize::MAX).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn decode_psk(psk: &str) -> TestResult<[u8; 32]> {
    let decoded = B64.decode(psk)?;
    decoded.try_into().map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "tunnel PSK was not 32 bytes",
        )
        .into()
    })
}

fn test_tls() -> TestResult<(Arc<rustls::ServerConfig>, [u8; 32])> {
    nsp_quic_tun::install_ring_provider_once();
    let params = CertificateParams::new(vec!["localhost".to_string()])?;
    let key_pair = KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;
    let cert_der: CertificateDer<'static> = cert.der().clone();
    let pin = Sha256::digest(cert_der.as_ref()).into();
    let key_der: PrivateKeyDer<'static> = PrivatePkcs8KeyDer::from(key_pair.serialize_der()).into();
    let mut server = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)?;
    server.alpn_protocols = vec![ALPN_NSPWG.to_vec()];
    Ok((Arc::new(server), pin))
}

async fn spawn_gateway(
    db: nsp_db::Pool,
    master_key: Arc<MasterKey>,
    tls_quic: Arc<rustls::ServerConfig>,
    listen: SocketAddr,
    upstream: SocketAddr,
) -> TestResult<Gateway> {
    let cancel = CancellationToken::new();
    let (_bridge_reap_tx, bridge_reap) = tokio::sync::mpsc::channel(8);
    let args = ServerArgs::new(
        listen,
        upstream,
        tls_quic,
        Arc::new(SqlitePskResolver::new(db, master_key)),
        bridge_reap,
        cancel,
    )
    .with_metrics(MetricsHandle::from_sink(PrometheusQuicMetrics));
    let server = nsp_quic_tun::server::spawn(args, Duration::from_secs(5)).await?;
    Ok(Gateway { server })
}

struct Gateway {
    server: nsp_quic_tun::server::RunningServer,
}

async fn shutdown_gateway(gateway: Gateway) -> TestResult<()> {
    gateway.server.cancel.cancel();
    tokio::time::timeout(Duration::from_secs(2), gateway.server.handle).await???;
    Ok(())
}

struct Echo {
    addr: SocketAddr,
    cancel: CancellationToken,
    handle: JoinHandle<std::io::Result<()>>,
}

async fn spawn_echo_upstream() -> TestResult<Echo> {
    let socket = UdpSocket::bind(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))).await?;
    let addr = socket.local_addr()?;
    let cancel = CancellationToken::new();
    let task_cancel = cancel.clone();
    let handle = tokio::spawn(async move {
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
    Ok(Echo {
        addr,
        cancel,
        handle,
    })
}

async fn shutdown_echo(echo: Echo) -> TestResult<()> {
    echo.cancel.cancel();
    tokio::time::timeout(Duration::from_secs(2), echo.handle).await???;
    Ok(())
}

async fn assert_udp_echo(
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
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "timed out waiting for UDP echo",
                )
                .into());
            }
        }
    }
}

fn reserve_udp_addr() -> TestResult<SocketAddr> {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
    Ok(socket.local_addr()?)
}

fn hex_lower(bytes: &[u8; 32]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut hex, "{byte:02x}").expect("write hex byte");
    }
    hex
}

struct PrometheusQuicMetrics;

impl MetricsSink for PrometheusQuicMetrics {
    fn connection_accepted(&self, result: AcceptResult) {
        metrics::counter!(
            "nsp_wg_quic_connections_total",
            "result" => match result {
                AcceptResult::Accepted => "accepted",
                AcceptResult::DeniedAuth => "denied_auth",
                AcceptResult::DeniedBusy => "denied_busy",
                AcceptResult::DeniedRate => "denied_rate",
            }
        )
        .increment(1);
    }

    fn connection_closed(&self, _reason: CloseReason) {}
    fn bytes_total(&self, _direction: Direction, _n: u64) {}
    fn datagram_drop(&self, _reason: DropReason) {}
    fn idle_close(&self) {}
    fn handshake_failure(&self, _kind: HandshakeFailureKind) {}
}
