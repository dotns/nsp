//! Stopping the data plane closes its authenticated TCP relays.

use std::{net::Ipv4Addr, sync::Arc, time::Duration};

use nsp_core::crypto::MasterKey;
use nsp_ss_driver::{SsDriver, SsDriverConfig};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

#[tokio::test]
async fn stopped_data_plane_closes_current_authenticated_tcp_relay() {
    assert_stopped_relay(false).await;
}

#[tokio::test]
async fn stopped_data_plane_closes_retained_authenticated_tcp_relay() {
    assert_stopped_relay(true).await;
}

async fn assert_stopped_relay(rebuild: bool) {
    let dir = tempfile::tempdir().unwrap();
    let pool = nsp_db::open(&dir.path().join("access.sqlite"))
        .await
        .unwrap();
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = reservation.local_addr().unwrap().port();
    drop(reservation);
    let driver = SsDriver::new(
        SsDriverConfig::new(Ipv4Addr::LOCALHOST.into(), port, "127.0.0.1".into(), 1),
        pool,
        Arc::new(MasterKey::generate()),
    );
    driver.start().await.unwrap();
    let alice = driver.add_user("alice", None).await.unwrap();
    let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let (mut connection, _) = echo.accept().await.unwrap();
        let (mut read, mut write) = connection.split();
        tokio::io::copy(&mut read, &mut write).await.unwrap();
    });
    let mut stream = SsDriver::connect_acceptance_client_url(&alice.url, target)
        .await
        .unwrap();
    // A real encrypted echo verifies the listener, credentials and target before stopping.
    stream.write_all(b"before").await.unwrap();
    let mut bytes = [0; 6];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&bytes, b"before");
    if rebuild {
        driver.add_user("bob", None).await.unwrap();
        stream.write_all(b"retain").await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&bytes, b"retain");
    }
    driver.stop().await.unwrap();
    assert!(!driver.is_running().await);
    assert!(tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .is_err());
    let after = tokio::time::timeout(Duration::from_secs(2), async {
        stream.write_all(b"after!").await?;
        stream.read_exact(&mut bytes).await?;
        Ok::<_, std::io::Error>(bytes)
    })
    .await;
    echo_task.abort();
    assert!(
            !matches!(after, Ok(Ok(payload)) if payload == *b"after!"),
            "stopped data plane still relays encrypted TCP payload; retained={rebuild}, result={after:?}"
        );
}
