mod common;

use common::{identity, psk, resolver, test_tls, TestResult};
use nsp_quic_tun::server::{ServerArgs, ServerError};
use tokio::{net::UdpSocket, sync::mpsc};
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn ready_oneshot_reports_bind_failure() -> TestResult<()> {
    let occupied = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let listen = occupied.local_addr()?;
    let upstream = UdpSocket::bind("127.0.0.1:0").await?;
    let (tls, _) = test_tls(vec![nsp_quic_tun::proto::ALPN_NSPWG.to_vec()])?;
    let (_bridge_reap_tx, bridge_reap) = mpsc::channel(1);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();

    let task = tokio::spawn(nsp_quic_tun::server::run(
        ServerArgs::new(
            listen,
            upstream.local_addr()?,
            tls,
            resolver(vec![(psk(7), identity(7))]),
            bridge_reap,
            CancellationToken::new(),
        )
        .with_ready(ready_tx),
    ));

    let ready = tokio::time::timeout(std::time::Duration::from_secs(2), ready_rx).await??;
    assert!(matches!(ready, Err(ServerError::Io(_))));
    let err = task
        .await?
        .expect_err("server run should fail on occupied port");
    assert!(matches!(err, ServerError::Io(_)));
    Ok(())
}
