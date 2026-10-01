mod common;

use std::{sync::Arc, time::Duration};

use common::{
    assert_loopback_echo, identity, psk, reserve_udp_addr_pair, resolver, shutdown, shutdown_echo,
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
    let (server_addr, local_addr) = reserve_udp_addr_pair()?;
    let server = spawn_server(server_addr, echo.0, tls.clone()).await?;
    let server_addr = server
        .local_addr()
        .ok_or("listener not bound after readiness")?;

    let cancel = CancellationToken::new();
    let client = tokio::spawn(nsp_quic_tun::client::run(ClientArgs {
        remote: server_addr,
        sni: "localhost".to_owned(),
        trust: ClientTrust::Pin(pin),
        psk: psk(4),
        local: local_addr,
        mode: ClientMode::ForceDatagram,
        cancel: cancel.clone(),
    }));

    assert_loopback_echo(local_addr, b"before-reconnect", Duration::from_secs(8)).await?;
    assert_addr_in_use(local_addr).await?;

    shutdown(server).await?;
    assert_addr_in_use(local_addr).await?;
    wait_addr_free(server_addr).await?;

    let restarted = spawn_server(server_addr, echo.0, tls).await?;
    assert_loopback_echo(local_addr, b"after-reconnect", Duration::from_secs(8)).await?;

    cancel.cancel();
    client.await??;
    shutdown(restarted).await?;
    shutdown_echo(echo).await
}

#[tokio::test]
async fn wrong_psk_returns_auth_failed_without_reconnecting_forever() -> TestResult<()> {
    let (tls, pin) = test_server_tls_with_pin()?;
    let upstream = UdpSocket::bind("127.0.0.1:0").await?;
    let (server_addr, local_addr) = reserve_udp_addr_pair()?;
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

    let result = tokio::time::timeout(
        Duration::from_secs(3),
        nsp_quic_tun::client::run(ClientArgs {
            remote: server_addr,
            sni: "localhost".to_owned(),
            trust: ClientTrust::Pin(pin),
            psk: psk(11),
            local: local_addr,
            mode: ClientMode::ForceDatagram,
            cancel: CancellationToken::new(),
        }),
    )
    .await?;

    match result {
        Err(ClientError::HelloDenied(DenyReason::AuthFailed)) => {}
        other => return Err(format!("expected AuthFailed denial, got {other:?}").into()),
    }

    shutdown(server).await
}

async fn spawn_server(
    listen: std::net::SocketAddr,
    upstream: std::net::SocketAddr,
    tls: std::sync::Arc<rustls::ServerConfig>,
) -> TestResult<common::TestServer> {
    spawn_server_with_mode_override(
        listen,
        upstream,
        tls,
        resolver(vec![(psk(4), identity(4))]),
        ModeOverride::ForceDatagram,
        Arc::new(|| Some(1500)),
    )
    .await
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

async fn wait_addr_free(addr: std::net::SocketAddr) -> TestResult<()> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        match UdpSocket::bind(addr).await {
            Ok(socket) => {
                drop(socket);
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(err) => return Err(err.into()),
        }
    }
    Err(format!("timed out waiting for {addr} to be free").into())
}
