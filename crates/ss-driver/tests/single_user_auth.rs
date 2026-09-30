//! A server without a configured user manager authenticates with its server key.

use std::{net::Ipv4Addr, sync::Arc, time::Duration};

use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
use nsp_core::crypto::MasterKey;
use nsp_ss_driver::{SsDriver, SsDriverConfig};
use shadowsocks_service::shadowsocks::{
    config::{ServerConfig, ServerType},
    context::Context,
    relay::tcprelay::{ProxyClientStream, ProxyListener},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

#[tokio::test]
async fn standalone_server_key_authentication_without_user_manager() {
    let dir = tempfile::tempdir().expect("temporary database directory");
    let db = nsp_db::open(&dir.path().join("test.db"))
        .await
        .expect("open database");
    let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = reserved.local_addr().unwrap().port();
    drop(reserved);
    let config = SsDriverConfig::new(Ipv4Addr::LOCALHOST.into(), port, "127.0.0.1".into(), 0);
    let method = config.method;
    let driver = SsDriver::new(config, db, Arc::new(MasterKey::generate()));
    let key = driver.ensure_server_psk().await.unwrap();
    let mut client_config = ServerConfig::new(
        "127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap(),
        STANDARD_NO_PAD.encode(key),
        method,
    )
    .unwrap();

    // Control: the same upstream cipher and server key accept a single-user handshake.
    let upstream = ProxyListener::bind(Context::new_shared(ServerType::Server), &client_config)
        .await
        .unwrap();
    client_config.set_addr(upstream.local_addr().unwrap());
    let control = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.unwrap();
        stream.handshake().await.unwrap();
        assert!(stream.user_key().is_none());
        let mut bytes = [0; 5];
        stream.read_exact(&mut bytes).await.unwrap();
        stream.write_all(&bytes).await.unwrap();
    });
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let (mut read, mut write) = stream.split();
        let _ = tokio::io::copy(&mut read, &mut write).await;
    });
    let control_bytes = roundtrip(&client_config, target_addr).await.unwrap();
    assert_eq!(&control_bytes, b"hello");
    control.await.unwrap();

    driver.start().await.unwrap();
    client_config.set_addr(std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    let result = roundtrip(&client_config, target_addr).await;
    driver.stop().await.unwrap();
    echo.abort();
    assert_eq!(
        &result.expect("standalone server-key authentication"),
        b"hello"
    );
}

async fn roundtrip(
    config: &ServerConfig,
    target: std::net::SocketAddr,
) -> std::io::Result<[u8; 5]> {
    tokio::time::timeout(Duration::from_secs(2), async {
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
