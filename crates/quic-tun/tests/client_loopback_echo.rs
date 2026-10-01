mod common;

use std::{sync::Arc, time::Duration};

use common::{
    assert_loopback_echo as assert_udp_echo, identity, psk, resolver, shutdown, shutdown_echo,
    spawn_client, spawn_echo_upstream, spawn_server_with_mode_override, test_server_tls_with_pin,
    TestResult,
};
use nsp_quic_tun::{ClientArgs, ClientMode, ClientTrust, ModeOverride};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn client_owns_its_address_despite_an_intervening_udp_allocation() -> TestResult<()> {
    let retained = UdpSocket::bind("127.0.0.1:0").await?;
    assert_eq!(
        UdpSocket::bind(retained.local_addr()?)
            .await
            .expect_err("a live socket must exclude a second bind")
            .kind(),
        std::io::ErrorKind::AddrInUse
    );
    let intervening = UdpSocket::bind("127.0.0.1:0").await?;
    let (tls, pin) = test_server_tls_with_pin()?;
    let echo = spawn_echo_upstream().await?;
    let server = spawn_server_with_mode_override(
        "127.0.0.1:0".parse()?,
        echo.0,
        tls,
        resolver(vec![(psk(3), identity(3))]),
        ModeOverride::ForceDatagram,
        Arc::new(|| Some(1500)),
    )
    .await?;
    let cancel = CancellationToken::new();
    let (local_addr, client) = spawn_client(ClientArgs {
        remote: server
            .local_addr()
            .ok_or("listener not bound after readiness")?,
        sni: "localhost".to_owned(),
        trust: ClientTrust::Pin(pin),
        psk: psk(3),
        local: "127.0.0.1:0".parse()?,
        mode: ClientMode::ForceDatagram,
        cancel: cancel.clone(),
    })
    .await?;
    assert_ne!(local_addr.port(), 0);
    assert_ne!(local_addr, intervening.local_addr()?);
    assert_eq!(
        UdpSocket::bind(local_addr)
            .await
            .expect_err("the client owns its published address")
            .kind(),
        std::io::ErrorKind::AddrInUse
    );
    assert_udp_echo(local_addr, b"client-owned-address", Duration::from_secs(5)).await?;
    cancel.cancel();
    client.await??;
    shutdown(server).await?;
    shutdown_echo(echo).await
}

#[tokio::test]
async fn occupied_fixed_local_address_still_fails_client_startup() -> TestResult<()> {
    let occupied = UdpSocket::bind("127.0.0.1:0").await?;
    let address = occupied.local_addr()?;
    let expected = UdpSocket::bind(address)
        .await
        .expect_err("the control socket owns this address");
    let args = || ClientArgs {
        remote: address,
        sni: "localhost".to_owned(),
        trust: ClientTrust::Pin([0; 32]),
        psk: psk(3),
        local: address,
        mode: ClientMode::ForceDatagram,
        cancel: CancellationToken::new(),
    };
    let (ready, bound) = tokio::sync::oneshot::channel();
    let original = nsp_quic_tun::client::run(args()).await;
    let published = nsp_quic_tun::client::run_with_ready(args(), ready).await;
    for result in [original, published] {
        match result {
            Err(nsp_quic_tun::ClientError::Io(error)) => {
                assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
                assert_eq!(error.raw_os_error(), expected.raw_os_error());
                assert_eq!(error.to_string(), expected.to_string());
            }
            other => {
                return Err(format!("expected occupied-address bind error, got {other:?}").into())
            }
        }
    }
    assert!(
        bound.await.is_err(),
        "failed startup must not publish an address"
    );
    Ok(())
}

#[tokio::test]
async fn datagram_and_stream_modes_echo_loopback_udp() -> TestResult<()> {
    for (server_mode, client_mode) in [
        (ModeOverride::ForceDatagram, ClientMode::ForceDatagram),
        (ModeOverride::ForceStream, ClientMode::ForceStream),
    ] {
        assert_mode_echo(server_mode, client_mode).await?;
    }
    Ok(())
}

async fn assert_mode_echo(server_mode: ModeOverride, client_mode: ClientMode) -> TestResult<()> {
    let (tls, pin) = test_server_tls_with_pin()?;
    let echo = spawn_echo_upstream().await?;
    let server_addr = "127.0.0.1:0".parse()?;
    let server = spawn_server_with_mode_override(
        server_addr,
        echo.0,
        tls,
        resolver(vec![(psk(3), identity(3))]),
        server_mode,
        Arc::new(|| Some(1500)),
    )
    .await?;
    let server_addr = server
        .local_addr()
        .ok_or("listener not bound after readiness")?;

    let cancel = CancellationToken::new();
    let (local_addr, client) = spawn_client(ClientArgs {
        remote: server_addr,
        sni: "localhost".to_owned(),
        trust: ClientTrust::Pin(pin),
        psk: psk(3),
        local: "127.0.0.1:0".parse()?,
        mode: client_mode,
        cancel: cancel.clone(),
    })
    .await?;

    assert_eq!(
        UdpSocket::bind(local_addr)
            .await
            .expect_err("the running client owns its published address")
            .kind(),
        std::io::ErrorKind::AddrInUse
    );
    assert_udp_echo(local_addr, b"nsp-quic-loopback", Duration::from_secs(5)).await?;

    cancel.cancel();
    client.await??;
    shutdown(server).await?;
    shutdown_echo(echo).await
}
