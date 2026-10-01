mod common;

use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use bytes::Bytes;
use common::{
    dial_with_psk, identity, psk, resolver, shutdown, spawn_echo_upstream,
    spawn_server_with_datagram_size_override, test_tls, TestResult,
};
use nsp_quic_tun::proto::{
    read_stream_frame, write_stream_frame, ControlMsg, ProtoMode, ALPN_NSPWG,
};
use tokio::time::timeout;

#[tokio::test]
async fn pmtu_downgrade_switches_to_stream_mode() -> TestResult<()> {
    let tls = test_tls(vec![ALPN_NSPWG.to_vec()])?;
    let server_addr = "127.0.0.1:0".parse()?;
    let (upstream_addr, echo_cancel, echo_task) = spawn_echo_upstream().await?;
    let size_checks = Arc::new(AtomicUsize::new(0));
    let max_datagram_size = {
        let size_checks = size_checks.clone();
        Arc::new(move || {
            let check = size_checks.fetch_add(1, Ordering::SeqCst);
            if check < 2 {
                Some(1500)
            } else {
                Some(1)
            }
        })
    };
    let server = spawn_server_with_datagram_size_override(
        server_addr,
        upstream_addr,
        tls.0,
        resolver(vec![(psk(8), identity(8))]),
        max_datagram_size,
    )
    .await?;
    let server_addr = server
        .local_addr()
        .ok_or("listener not bound after readiness")?;

    let (_endpoint, conn, control_send, mut control_recv, mode) =
        dial_with_psk(server_addr, tls.1, psk(8)).await?;
    assert_eq!(mode, ProtoMode::Datagram);

    conn.send_datagram(Bytes::from_static(b"pre"))?;
    assert_eq!(
        timeout(Duration::from_secs(2), conn.read_datagram()).await??,
        Bytes::from_static(b"pre")
    );

    for _ in 0..8 {
        conn.send_datagram(Bytes::from_static(b"after"))?;
    }

    let downgrade = timeout(Duration::from_secs(2), ControlMsg::read(&mut control_recv)).await??;
    assert_eq!(
        downgrade,
        ControlMsg::ModeDowngrade {
            mode: ProtoMode::Stream
        }
    );

    let (mut stream_send, mut stream_recv) =
        timeout(Duration::from_secs(2), conn.accept_bi()).await??;
    let downgraded_echo =
        timeout(Duration::from_secs(2), read_stream_frame(&mut stream_recv)).await??;
    assert!(!downgraded_echo.is_empty());

    write_stream_frame(&mut stream_send, b"stream").await?;
    assert_eq!(
        timeout(Duration::from_secs(2), read_stream_frame(&mut stream_recv)).await??,
        b"stream".to_vec()
    );

    drop(control_send);
    drop(stream_send);
    echo_cancel.cancel();
    let _ = echo_task.await?;
    shutdown(server).await
}
