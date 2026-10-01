mod common;

use std::time::Duration;

use bytes::Bytes;
use common::{
    bridge_key, dial_with_psk, identity, psk, resolver, shutdown, spawn_echo_upstream,
    spawn_server_with_reap, test_tls, TestResult,
};
use nsp_quic_tun::{
    proto::ALPN_NSPWG,
    server::{BridgeReap, BridgeReapReason},
};
use quinn::ConnectionError;
use tokio::time::timeout;

#[tokio::test]
async fn bridge_reap_closes_live_slot_and_allows_reconnect() -> TestResult<()> {
    let tls = test_tls(vec![ALPN_NSPWG.to_vec()])?;
    let server_addr = "127.0.0.1:0".parse()?;
    let (upstream_addr, echo_cancel, echo_task) = spawn_echo_upstream().await?;
    let (server, bridge_reap_tx) = spawn_server_with_reap(
        server_addr,
        upstream_addr,
        tls.0,
        resolver(vec![(psk(5), identity(5))]),
    )
    .await?;
    let server_addr = server
        .local_addr()
        .ok_or("listener not bound after readiness")?;

    let first = dial_with_psk(server_addr, tls.1.clone(), psk(5)).await?;
    first.1.send_datagram(Bytes::from_static(b"live"))?;
    assert_eq!(
        timeout(Duration::from_secs(2), first.1.read_datagram()).await??,
        Bytes::from_static(b"live")
    );

    bridge_reap_tx
        .send(BridgeReap {
            bridge_slot_key: bridge_key(5),
            reason: BridgeReapReason::Disabled,
            acknowledged: None,
        })
        .await?;
    let closed = timeout(Duration::from_secs(2), first.1.closed()).await?;
    if !matches!(closed, ConnectionError::ApplicationClosed(_)) {
        return Err(format!("expected application close, got {closed:?}").into());
    }

    let second = dial_with_psk(server_addr, tls.1, psk(5)).await?;
    second.1.send_datagram(Bytes::from_static(b"new"))?;
    assert_eq!(
        timeout(Duration::from_secs(2), second.1.read_datagram()).await??,
        Bytes::from_static(b"new")
    );

    drop(first);
    drop(second);
    echo_cancel.cancel();
    let _ = echo_task.await?;
    shutdown(server).await
}

#[tokio::test]
async fn bridge_reap_missing_key_is_ignored() -> TestResult<()> {
    let tls = test_tls(vec![ALPN_NSPWG.to_vec()])?;
    let server_addr = "127.0.0.1:0".parse()?;
    let (upstream_addr, echo_cancel, echo_task) = spawn_echo_upstream().await?;
    let (server, bridge_reap_tx) = spawn_server_with_reap(
        server_addr,
        upstream_addr,
        tls.0,
        resolver(vec![(psk(6), identity(6))]),
    )
    .await?;
    let server_addr = server
        .local_addr()
        .ok_or("listener not bound after readiness")?;

    bridge_reap_tx
        .send(BridgeReap {
            bridge_slot_key: bridge_key(99),
            reason: BridgeReapReason::AdminClose,
            acknowledged: None,
        })
        .await?;

    let client = dial_with_psk(server_addr, tls.1, psk(6)).await?;
    client.1.send_datagram(Bytes::from_static(b"still-live"))?;
    assert_eq!(
        timeout(Duration::from_secs(2), client.1.read_datagram()).await??,
        Bytes::from_static(b"still-live")
    );

    drop(client);
    echo_cancel.cancel();
    let _ = echo_task.await?;
    shutdown(server).await
}

#[tokio::test]
async fn acknowledged_bridge_reap_closes_live_slot() -> TestResult<()> {
    let tls = test_tls(vec![ALPN_NSPWG.to_vec()])?;
    let server_addr = "127.0.0.1:0".parse()?;
    let (upstream_addr, echo_cancel, echo_task) = spawn_echo_upstream().await?;
    let (server, bridge_reap_tx) = spawn_server_with_reap(
        server_addr,
        upstream_addr,
        tls.0,
        resolver(vec![(psk(5), identity(5))]),
    )
    .await?;
    let server_addr = server
        .local_addr()
        .ok_or("listener not bound after readiness")?;

    let first = dial_with_psk(server_addr, tls.1.clone(), psk(5)).await?;
    first.1.send_datagram(Bytes::from_static(b"live"))?;
    assert_eq!(
        timeout(Duration::from_secs(2), first.1.read_datagram()).await??,
        Bytes::from_static(b"live")
    );

    let (acknowledged, answer) = tokio::sync::oneshot::channel();
    bridge_reap_tx
        .send(BridgeReap {
            bridge_slot_key: bridge_key(5),
            reason: BridgeReapReason::Disabled,
            acknowledged: Some(acknowledged),
        })
        .await?;
    timeout(Duration::from_secs(2), answer).await??;
    let closed = timeout(Duration::from_secs(2), first.1.closed()).await?;
    if !matches!(closed, ConnectionError::ApplicationClosed(_)) {
        return Err(format!("expected application close, got {closed:?}").into());
    }

    let second = dial_with_psk(server_addr, tls.1, psk(5)).await?;
    second.1.send_datagram(Bytes::from_static(b"new"))?;
    assert_eq!(
        timeout(Duration::from_secs(2), second.1.read_datagram()).await??,
        Bytes::from_static(b"new")
    );

    drop(first);
    drop(second);
    echo_cancel.cancel();
    let _ = echo_task.await?;
    shutdown(server).await
}

#[tokio::test]
async fn acknowledged_bridge_reap_missing_key_completes() -> TestResult<()> {
    let tls = test_tls(vec![ALPN_NSPWG.to_vec()])?;
    let server_addr = "127.0.0.1:0".parse()?;
    let (upstream_addr, echo_cancel, echo_task) = spawn_echo_upstream().await?;
    let (server, bridge_reap_tx) = spawn_server_with_reap(
        server_addr,
        upstream_addr,
        tls.0,
        resolver(vec![(psk(6), identity(6))]),
    )
    .await?;
    let server_addr = server
        .local_addr()
        .ok_or("listener not bound after readiness")?;

    let (acknowledged, answer) = tokio::sync::oneshot::channel();
    bridge_reap_tx
        .send(BridgeReap {
            bridge_slot_key: bridge_key(99),
            reason: BridgeReapReason::AdminClose,
            acknowledged: Some(acknowledged),
        })
        .await?;
    timeout(Duration::from_secs(2), answer).await??;

    let client = dial_with_psk(server_addr, tls.1, psk(6)).await?;
    client.1.send_datagram(Bytes::from_static(b"still-live"))?;
    assert_eq!(
        timeout(Duration::from_secs(2), client.1.read_datagram()).await??,
        Bytes::from_static(b"still-live")
    );

    drop(client);
    echo_cancel.cancel();
    let _ = echo_task.await?;
    shutdown(server).await
}
