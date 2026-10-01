mod common;

use std::{sync::Arc, time::Duration};

use common::{
    assert_loopback_echo as assert_udp_echo, identity, psk, reserve_udp_addr_pair, resolver,
    shutdown, shutdown_echo, spawn_echo_upstream, spawn_server_with_mode_override,
    test_server_tls_with_pin, TestResult,
};
use nsp_quic_tun::{ClientArgs, ClientMode, ClientTrust, ModeOverride};
use tokio_util::sync::CancellationToken;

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
    let (server_addr, local_addr) = reserve_udp_addr_pair()?;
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
    let client = tokio::spawn(nsp_quic_tun::client::run(ClientArgs {
        remote: server_addr,
        sni: "localhost".to_owned(),
        trust: ClientTrust::Pin(pin),
        psk: psk(3),
        local: local_addr,
        mode: client_mode,
        cancel: cancel.clone(),
    }));

    assert_udp_echo(local_addr, b"nsp-quic-loopback", Duration::from_secs(5)).await?;

    cancel.cancel();
    client.await??;
    shutdown(server).await?;
    shutdown_echo(echo).await
}
