mod common;

use std::{sync::Arc, time::Duration};

use common::{
    assert_loopback_echo, identity, psk, resolver, shutdown, shutdown_echo, spawn_client,
    spawn_echo_upstream, spawn_server_with_mode_override, test_server_tls_with_pin, TestResult,
};
use nsp_quic_tun::{
    proto::DenyReason, ClientArgs, ClientError, ClientMode, ClientTrust, ModeOverride,
};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn reconnect_keeps_loopback_udp_socket_bound() -> TestResult<()> {
    let (tls, pin) = test_server_tls_with_pin()?;
    let echo = spawn_echo_upstream().await?;
    let listener = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let server = spawn_server(&listener, echo.0, tls.clone()).await?;
    let server_addr = server
        .local_addr()
        .ok_or("listener not bound after readiness")?;

    let cancel = CancellationToken::new();
    let (local_addr, client) = spawn_client(ClientArgs {
        remote: server_addr,
        sni: "localhost".to_owned(),
        trust: ClientTrust::Pin(pin),
        psk: psk(4),
        local: "127.0.0.1:0".parse()?,
        mode: ClientMode::ForceDatagram,
        cancel: cancel.clone(),
    })
    .await?;

    assert_loopback_echo(local_addr, b"before-reconnect", Duration::from_secs(8)).await?;
    assert_addr_in_use(local_addr).await?;

    shutdown(server).await?;
    assert_addr_in_use(local_addr).await?;
    assert_addr_in_use(server_addr).await?;

    let restarted = spawn_server(&listener, echo.0, tls).await?;
    assert_eq!(restarted.local_addr(), Some(server_addr));
    assert_loopback_echo(local_addr, b"after-reconnect", Duration::from_secs(8)).await?;
    assert_addr_in_use(local_addr).await?;

    cancel.cancel();
    client.await??;
    shutdown(restarted).await?;
    shutdown_echo(echo).await
}

#[tokio::test]
async fn wrong_psk_returns_auth_failed_without_reconnecting_forever() -> TestResult<()> {
    let (tls, pin) = test_server_tls_with_pin()?;
    let upstream = UdpSocket::bind("127.0.0.1:0").await?;
    let server_addr = "127.0.0.1:0".parse()?;
    let server = spawn_server_with_mode_override(
        server_addr,
        upstream.local_addr()?,
        tls,
        resolver(vec![(psk(10), identity(10))]),
        ModeOverride::ForceDatagram,
        Arc::new(|| Some(1500)),
    )
    .await?;
    let server_addr = server
        .local_addr()
        .ok_or("listener not bound after readiness")?;

    let (_, client) = spawn_client(ClientArgs {
        remote: server_addr,
        sni: "localhost".to_owned(),
        trust: ClientTrust::Pin(pin),
        psk: psk(11),
        local: "127.0.0.1:0".parse()?,
        mode: ClientMode::ForceDatagram,
        cancel: CancellationToken::new(),
    })
    .await?;
    let result = tokio::time::timeout(Duration::from_secs(3), client).await??;

    match result {
        Err(ClientError::HelloDenied(DenyReason::AuthFailed)) => {}
        other => return Err(format!("expected AuthFailed denial, got {other:?}").into()),
    }

    shutdown(server).await
}

#[tokio::test]
async fn forced_mode_mismatch_returns_mode_mismatch_without_reconnecting_forever() -> TestResult<()>
{
    let (tls, pin) = test_server_tls_with_pin()?;
    let upstream = UdpSocket::bind("127.0.0.1:0").await?;
    let server = spawn_server_with_mode_override(
        "127.0.0.1:0".parse()?,
        upstream.local_addr()?,
        tls,
        resolver(vec![(psk(12), identity(12))]),
        ModeOverride::ForceDatagram,
        Arc::new(|| Some(1500)),
    )
    .await?;
    let server_addr = server
        .local_addr()
        .ok_or("listener not bound after readiness")?;

    let (_, client) = spawn_client(ClientArgs {
        remote: server_addr,
        sni: "localhost".to_owned(),
        trust: ClientTrust::Pin(pin),
        psk: psk(12),
        local: "127.0.0.1:0".parse()?,
        mode: ClientMode::ForceStream,
        cancel: CancellationToken::new(),
    })
    .await?;
    let result = tokio::time::timeout(Duration::from_secs(3), client).await??;

    match result {
        Err(ClientError::ModeMismatch {
            requested: ClientMode::ForceStream,
            server: nsp_quic_tun::proto::ProtoMode::Datagram,
        }) => {}
        other => return Err(format!("expected a mode mismatch, got {other:?}").into()),
    }

    shutdown(server).await
}

async fn spawn_server(
    listener: &std::net::UdpSocket,
    upstream: std::net::SocketAddr,
    tls: std::sync::Arc<rustls::ServerConfig>,
) -> TestResult<common::TestServer> {
    let (_reap_tx, reap_rx) = tokio::sync::mpsc::channel(8);
    let args = nsp_quic_tun::server::ServerArgs::new(
        listener.local_addr()?,
        upstream,
        tls,
        resolver(vec![(psk(4), identity(4))]),
        reap_rx,
        CancellationToken::new(),
    )
    .with_mode_override(ModeOverride::ForceDatagram)
    .with_datagram_size_override(Arc::new(|| Some(1500)));
    Ok(
        nsp_quic_tun::server::spawn_with_socket(
            args,
            listener.try_clone()?,
            Duration::from_secs(5),
        )
        .await?,
    )
}

async fn assert_addr_in_use(addr: std::net::SocketAddr) -> TestResult<()> {
    match UdpSocket::bind(addr).await {
        Ok(socket) => {
            drop(socket);
            Err(format!("expected {addr} to remain bound").into())
        }
        Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => Ok(()),
        Err(err) => Err(err.into()),
    }
}
