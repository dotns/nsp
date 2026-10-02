mod common;

use std::{net::SocketAddr, time::Duration};

use bytes::Bytes;
use common::{
    dial_with_psk, identity, psk, resolver, shutdown, spawn_server, test_tls, TestResult,
};
use nsp_quic_tun::proto::ALPN_NSPWG;
use tokio::{net::UdpSocket, sync::mpsc, time::timeout};

#[tokio::test]
async fn reconnect_with_same_psk_swaps_bridge_and_preserves_udp_source() -> TestResult<()> {
    let tls = test_tls(vec![ALPN_NSPWG.to_vec()])?;
    let server_addr = "127.0.0.1:0".parse()?;
    let (upstream_addr, mut source_rx, echo_cancel, echo_task) = spawn_echo_upstream().await?;
    let server = spawn_server(
        server_addr,
        upstream_addr,
        tls.0,
        resolver(vec![(psk(7), identity(7))]),
    )
    .await?;
    let server_addr = server
        .local_addr()
        .ok_or("listener not bound after readiness")?;

    let first = dial_with_psk(server_addr, tls.1.clone(), psk(7)).await?;
    first.1.send_datagram(Bytes::from_static(b"one"))?;
    assert_eq!(
        timeout(Duration::from_secs(2), first.1.read_datagram()).await??,
        Bytes::from_static(b"one")
    );
    let first_source = timeout(Duration::from_secs(2), source_rx.recv())
        .await?
        .ok_or("echo source channel closed")?;

    let second = dial_with_psk(server_addr, tls.1, psk(7)).await?;
    if first.1.send_datagram(Bytes::from_static(b"stale")).is_ok() {
        assert!(
            timeout(Duration::from_millis(250), first.1.read_datagram())
                .await
                .is_err(),
            "stale first connection should no longer receive bridge traffic"
        );
    }

    second.1.send_datagram(Bytes::from_static(b"two"))?;
    assert_eq!(
        timeout(Duration::from_secs(2), second.1.read_datagram()).await??,
        Bytes::from_static(b"two")
    );
    let second_source = timeout(Duration::from_secs(2), source_rx.recv())
        .await?
        .ok_or("echo source channel closed")?;
    assert_eq!(first_source, second_source);

    drop(first);
    drop(second);
    echo_cancel.cancel();
    let _ = echo_task.await?;
    shutdown(server).await
}

async fn spawn_echo_upstream() -> TestResult<(
    SocketAddr,
    mpsc::Receiver<SocketAddr>,
    tokio_util::sync::CancellationToken,
    tokio::task::JoinHandle<TestResult<()>>,
)> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = socket.local_addr()?;
    let (source_tx, source_rx) = mpsc::channel(8);
    let cancel = tokio_util::sync::CancellationToken::new();
    let task_cancel = cancel.clone();
    let task = tokio::spawn(async move {
        let mut buf = [0_u8; 2048];
        loop {
            tokio::select! {
                _ = task_cancel.cancelled() => return Ok(()),
                recv = socket.recv_from(&mut buf) => {
                    let (n, peer) = recv?;
                    source_tx.send(peer).await?;
                    socket.send_to(&buf[..n], peer).await?;
                }
            }
        }
    });
    Ok((addr, source_rx, cancel, task))
}
