//! Imported legacy AEAD credentials over real TCP and UDP listeners.
use nsp_core::{config::PortRange, crypto::MasterKey};
use nsp_ss_driver::{LegacyUserSpec, SsDriver, SsDriverConfig};
use shadowsocks_service::shadowsocks::{
    config::{ServerConfig, ServerType},
    context::Context,
    relay::{socks5::Address, tcprelay::ProxyClientStream, udprelay::ProxySocket},
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};

const PASSWORD: &str = "0123456789abcdef0123456789abcdef";

async fn fixture() -> (tempfile::TempDir, SsDriver, ServerConfig) {
    let dir = tempfile::tempdir().unwrap();
    let db = nsp_db::open(&dir.path().join("test.db")).await.unwrap();
    let shared = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let dedicated = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let config = SsDriverConfig::new(
        Ipv4Addr::LOCALHOST.into(),
        shared.local_addr().unwrap().port(),
        "127.0.0.1".into(),
        0,
    )
    .with_port_range(PortRange {
        low: 1024,
        high: 65535,
    });
    let port = dedicated.local_addr().unwrap().port();
    drop((shared, dedicated));
    let driver = SsDriver::new(config, db, Arc::new(MasterKey::generate()));
    driver
        .apply_legacy_users(&[LegacyUserSpec {
            user_id: "legacy".into(),
            name: "legacy".into(),
            port,
            method: "chacha20-ietf-poly1305".into(),
            password: PASSWORD.into(),
            rate_kbps: 0,
            expires_at: None,
        }])
        .await
        .unwrap();
    driver.start().await.unwrap();
    let material = driver.user_client_material("legacy").await.unwrap();
    assert_eq!(material.method, "chacha20-ietf-poly1305");
    (dir, driver, ServerConfig::from_url(&material.url).unwrap())
}

async fn tcp_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    (addr, task)
}

async fn roundtrip(config: &ServerConfig, target: SocketAddr) -> std::io::Result<[u8; 5]> {
    timeout(Duration::from_secs(2), async {
        let mut stream =
            ProxyClientStream::connect(Context::new_shared(ServerType::Local), config, target)
                .await?;
        stream.write_all(b"hello").await?;
        let mut bytes = [0; 5];
        stream.read_exact(&mut bytes).await?;
        Ok(bytes)
    })
    .await?
}

#[tokio::test]
async fn legacy_tcp_udp_echo_and_wrong_password() {
    let (_dir, driver, config) = fixture().await;
    let (target, echo) = tcp_echo().await;
    assert_eq!(&roundtrip(&config, target).await.unwrap(), b"hello");
    let wrong = ServerConfig::new(config.addr().clone(), "wrong", config.method()).unwrap();
    assert!(roundtrip(&wrong, target).await.is_err());
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = Address::SocketAddress(udp.local_addr().unwrap());
    let echo_udp = tokio::spawn(async move {
        let mut bytes = [0; 128];
        loop {
            let (n, peer) = udp.recv_from(&mut bytes).await.unwrap();
            udp.send_to(&bytes[..n], peer).await.unwrap();
        }
    });
    for (cfg, valid) in [(&config, true), (&wrong, false)] {
        let socket = ProxySocket::connect(Context::new_shared(ServerType::Local), cfg)
            .await
            .unwrap();
        socket.send(&target, b"hello").await.unwrap();
        let mut bytes = [0; 128];
        let result = timeout(Duration::from_secs(1), socket.recv(&mut bytes)).await;
        if valid {
            assert_eq!(result.unwrap().unwrap().0, 5);
            assert_eq!(&bytes[..5], b"hello");
        } else {
            assert!(result.is_err());
        }
    }
    driver.stop().await.unwrap();
    echo.abort();
    echo_udp.abort();
}

#[tokio::test]
async fn legacy_replayed_first_flight_rejected_after_restart() {
    let (_dir, driver, config) = fixture().await;
    let (target, echo) = tcp_echo().await;
    let capture = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut capture_config = config.clone();
    capture_config.set_addr(capture.local_addr().unwrap());
    let capture_task = tokio::spawn(async move {
        let (mut socket, _) = capture.accept().await.unwrap();
        let mut flight = Vec::new();
        socket.read_to_end(&mut flight).await.unwrap();
        flight
    });
    let mut client = ProxyClientStream::connect(
        Context::new_shared(ServerType::Local),
        &capture_config,
        target,
    )
    .await
    .unwrap();
    client.write_all(b"hello").await.unwrap();
    client.shutdown().await.unwrap();
    let flight = timeout(Duration::from_secs(2), capture_task)
        .await
        .unwrap()
        .unwrap();
    for replay in [false, true] {
        let mut socket = TcpStream::connect(config.addr().to_string()).await.unwrap();
        socket.write_all(&flight).await.unwrap();
        let mut bytes = [0; 512];
        let received = timeout(Duration::from_secs(2), socket.read(&mut bytes)).await;
        if replay {
            assert!(
                !matches!(received, Ok(Ok(n)) if n > 0),
                "replayed flight accepted"
            );
        } else {
            assert!(
                matches!(received, Ok(Ok(n)) if n > 0),
                "valid flight rejected"
            );
            driver.stop().await.unwrap();
            driver.start().await.unwrap();
        }
    }
    driver.stop().await.unwrap();
    echo.abort();
}

#[tokio::test]
async fn legacy_import_atomicity_and_managed_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let db = nsp_db::open(&dir.path().join("test.db")).await.unwrap();
    let mut config = nsp_core::config::ProxyConfig::default();
    config.control.enabled = true;
    config.shadowsocks.port_range = PortRange {
        low: 10000,
        high: 19999,
    };
    let driver = SsDriver::new(
        SsDriverConfig::from_proxy_config(&config),
        db.clone(),
        Arc::new(MasterKey::generate()),
    );
    let spec = LegacyUserSpec {
        user_id: "legacy".into(),
        name: "legacy".into(),
        port: 11001,
        method: "aes-128-gcm".into(),
        password: PASSWORD.into(),
        rate_kbps: 0,
        expires_at: None,
    };
    assert!(driver
        .apply_legacy_users(std::slice::from_ref(&spec))
        .await
        .is_err());
    assert!(nsp_db::UsersRepo::new(&db)
        .get("legacy")
        .await
        .unwrap()
        .is_none());
    config.control.enabled = false;
    let driver = SsDriver::new(
        SsDriverConfig::from_proxy_config(&config),
        db.clone(),
        Arc::new(MasterKey::generate()),
    );
    let mut invalid = spec.clone();
    invalid.user_id = "invalid".into();
    invalid.port = 11002;
    invalid.rate_kbps = 1_000_001;
    assert!(driver.apply_legacy_users(&[spec, invalid]).await.is_err());
    assert!(nsp_db::UsersRepo::new(&db)
        .get("legacy")
        .await
        .unwrap()
        .is_none());
}
