//! Empty user sets reject server identity credentials.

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
async fn standalone_empty_user_set_refuses_identity_only_authentication() {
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
    assert!(
        result.is_err(),
        "an empty user set must refuse identity-only access: {result:?}"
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

mod udp_revocation {
    use std::{net::Ipv4Addr, sync::Arc, time::Duration};

    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    use nsp_core::crypto::MasterKey;
    use nsp_ss_driver::{SsDriver, SsDriverConfig};
    use shadowsocks_service::shadowsocks::{
        config::{ServerConfig, ServerType, ServerUser, ServerUserManager},
        context::Context,
        relay::{
            socks5::Address,
            udprelay::{options::UdpSocketControlData, ProxySocket},
        },
    };

    #[tokio::test]
    async fn revoking_udp_user_resets_bobs_session_and_refuses_alice() {
        let dir = tempfile::tempdir().unwrap();
        let db = nsp_db::open(&dir.path().join("access.sqlite"))
            .await
            .unwrap();
        let reservation = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = reservation.local_addr().unwrap().port();
        drop(reservation);
        let config = SsDriverConfig::new(Ipv4Addr::LOCALHOST.into(), port, "127.0.0.1".into(), 0);
        let method = config.method;
        let driver = SsDriver::new(config, db, Arc::new(MasterKey::generate()));
        driver.start().await.unwrap();
        let alice = driver.add_user("alice", None).await.unwrap();
        let bob = driver.add_user("bob", None).await.unwrap();
        let bob_config = ServerConfig::from_url(&bob.url).unwrap();
        let bob_key = hex::decode(&bob.psk_hex).unwrap();

        // Control: the public UDP receive API returns the authenticated identity and key.
        let mut inbound_config = ServerConfig::new(
            "127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap(),
            B64.encode(driver.ensure_server_psk().await.unwrap()),
            method,
        )
        .unwrap();
        let mut manager = ServerUserManager::new();
        manager.add_user(ServerUser::new("bob", bob_key.clone()));
        inbound_config.set_user_manager(manager);
        let attribution =
            ProxySocket::bind(Context::new_shared(ServerType::Server), &inbound_config)
                .await
                .unwrap();
        let mut control_config = bob_config.clone();
        control_config.set_addr(attribution.local_addr().unwrap());
        let control_client =
            ProxySocket::connect(Context::new_shared(ServerType::Local), &control_config)
                .await
                .unwrap();
        let target = Address::SocketAddress("127.0.0.1:12345".parse().unwrap());
        let mut control = UdpSocketControlData::default();
        control.client_session_id = 0x102030;
        control.packet_id = 1;
        control_client
            .send_with_ctrl(&target, &control, b"identity")
            .await
            .unwrap();
        let mut bytes = [0; 65536];
        let (n, _, _, _, metadata) = tokio::time::timeout(
            Duration::from_secs(2),
            attribution.recv_from_with_ctrl(&mut bytes),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&bytes[..n], b"identity");
        let user = metadata.unwrap().user.expect("authenticated UDP user");
        assert_eq!(user.name(), "bob");
        assert_eq!(user.key(), bob_key);

        let echo = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let target = Address::SocketAddress(echo.local_addr().unwrap());
        let echo_task = tokio::spawn(async move {
            let mut bytes = [0; 128];
            loop {
                let (n, peer) = echo.recv_from(&mut bytes).await.unwrap();
                echo.send_to(&bytes[..n], peer).await.unwrap();
            }
        });
        let alice_config = ServerConfig::from_url(&alice.url).unwrap();
        let alice_udp = ProxySocket::connect(Context::new_shared(ServerType::Local), &alice_config)
            .await
            .unwrap();
        let mut alice_control = control.clone();
        alice_control.client_session_id += 1;
        alice_udp
            .send_with_ctrl(&target, &alice_control, b"alice-before")
            .await
            .unwrap();
        let (n, _, _, _) =
            tokio::time::timeout(Duration::from_secs(2), alice_udp.recv_with_ctrl(&mut bytes))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&bytes[..n], b"alice-before");
        let bob_udp = ProxySocket::connect(Context::new_shared(ServerType::Local), &bob_config)
            .await
            .unwrap();
        let mut server_sessions = Vec::new();
        for packet_id in 1..=4 {
            if packet_id == 3 {
                driver.revoke_managed_sessions(&alice.id).await.unwrap();
            }
            control.packet_id = packet_id;
            bob_udp
                .send_with_ctrl(&target, &control, b"same-session")
                .await
                .unwrap();
            let (n, _, _, metadata) =
                tokio::time::timeout(Duration::from_secs(2), bob_udp.recv_with_ctrl(&mut bytes))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&bytes[..n], b"same-session");
            server_sessions.push(metadata.unwrap().server_session_id);
        }
        // Both an established socket and a new socket with Alice's old key are denied.
        for client in [
            alice_udp,
            ProxySocket::connect(Context::new_shared(ServerType::Local), &alice_config)
                .await
                .unwrap(),
        ] {
            alice_control.packet_id += 1;
            client
                .send_with_ctrl(&target, &alice_control, b"alice-after")
                .await
                .unwrap();
            assert!(tokio::time::timeout(
                Duration::from_secs(1),
                client.recv_with_ctrl(&mut bytes)
            )
            .await
            .is_err());
            alice_control.client_session_id += 1;
        }
        driver.stop().await.unwrap();
        echo_task.abort();
        assert_eq!(
            server_sessions[0], server_sessions[1],
            "control association is stable"
        );
        assert_eq!(
            server_sessions[2], server_sessions[3],
            "new reading is stable"
        );
        assert_ne!(
            server_sessions[1], server_sessions[2],
            "Revocation resets the shared UDP relay because selective teardown is unavailable"
        );
    }
}

#[tokio::test]
async fn empty_users_refuse_identity_tcp_and_udp_across_lifecycle() {
    for dedicated in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let db = nsp_db::open(&dir.path().join("access.sqlite"))
            .await
            .unwrap();
        let master = Arc::new(MasterKey::generate());
        let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = reservation.local_addr().unwrap().port();
        drop(reservation);
        let config = SsDriverConfig::new(Ipv4Addr::LOCALHOST.into(), port, "127.0.0.1".into(), 0);
        let driver = SsDriver::new(config.clone(), db.clone(), master.clone());
        let key = driver.ensure_server_psk().await.unwrap();
        let identity = ServerConfig::new(
            std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            STANDARD_NO_PAD.encode(key),
            config.method,
        )
        .unwrap();
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let tcp_target = tcp.local_addr().unwrap();
        let tcp_echo = tokio::spawn(async move {
            loop {
                let (mut stream, _) = tcp.accept().await.unwrap();
                tokio::spawn(async move {
                    let (mut read, mut write) = stream.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
        let udp = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let udp_target = udp.local_addr().unwrap();
        let udp_echo = tokio::spawn(async move {
            let mut bytes = [0; 128];
            loop {
                let (n, peer) = udp.recv_from(&mut bytes).await.unwrap();
                udp.send_to(&bytes[..n], peer).await.unwrap();
            }
        });
        driver.start().await.unwrap();
        assert_identity_refused(&identity, tcp_target, udp_target).await;
        let user = driver.add_user("alice", None).await.unwrap();
        let mut user_port = port;
        if dedicated {
            let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            user_port = reservation.local_addr().unwrap().port();
            drop(reservation);
            nsp_db::SsRepo::new(&db)
                .set_port(&user.id, Some(user_port))
                .await
                .unwrap();
            driver.sync_from_db().await.unwrap();
        }
        let user_config =
            ServerConfig::from_url(&driver.user_client_material(&user.id).await.unwrap().url)
                .unwrap();
        assert_eq!(
            roundtrip(&user_config, tcp_target).await.unwrap(),
            *b"hello"
        );
        assert_eq!(
            udp_roundtrip(&user_config, udp_target).await.unwrap(),
            b"hello"
        );
        driver.remove_user(&user.id).await.unwrap();
        assert_identity_refused(&identity, tcp_target, udp_target).await;
        if dedicated {
            let mut dedicated_identity = identity.clone();
            dedicated_identity
                .set_addr(std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, user_port)));
            assert_identity_refused(&dedicated_identity, tcp_target, udp_target).await;
        }
        driver.stop().await.unwrap();
        driver.start().await.unwrap();
        assert_identity_refused(&identity, tcp_target, udp_target).await;
        driver.stop().await.unwrap();
        let fresh = SsDriver::new(config, db, master);
        fresh.start().await.unwrap();
        assert_identity_refused(&identity, tcp_target, udp_target).await;
        fresh.stop().await.unwrap();
        tcp_echo.abort();
        udp_echo.abort();
    }
}

async fn assert_identity_refused(
    config: &ServerConfig,
    tcp_target: std::net::SocketAddr,
    udp_target: std::net::SocketAddr,
) {
    assert!(
        roundtrip(config, tcp_target).await.is_err(),
        "identity-only TCP must be refused"
    );
    assert!(
        udp_roundtrip(config, udp_target).await.is_err(),
        "identity-only UDP must be refused"
    );
}

async fn udp_roundtrip(
    config: &ServerConfig,
    target: std::net::SocketAddr,
) -> std::io::Result<Vec<u8>> {
    use shadowsocks_service::shadowsocks::relay::udprelay::{
        options::UdpSocketControlData, ProxySocket,
    };
    tokio::time::timeout(Duration::from_secs(1), async {
        let client = ProxySocket::connect(Context::new_shared(ServerType::Local), config).await?;
        let mut control = UdpSocketControlData::default();
        control.client_session_id = 0x102030;
        control.packet_id = 1;
        client
            .send_with_ctrl(&target.into(), &control, b"hello")
            .await?;
        let mut bytes = [0; 128];
        let (n, _, _, _) = client.recv_with_ctrl(&mut bytes).await?;
        Ok::<_, std::io::Error>(bytes[..n].to_vec())
    })
    .await?
}

#[test]
fn udp_clients_refresh_sessions_when_credentials_change() {
    use shadowsocks_service::shadowsocks::relay::udprelay::crypto_io::{
        decrypt_client_payload, encrypt_client_payload,
    };
    let context = Context::new(ServerType::Local);
    let method = "2022-blake3-aes-128-gcm".parse().unwrap();
    let target = "127.0.0.1:12345"
        .parse::<std::net::SocketAddr>()
        .unwrap()
        .into();
    // Reuse one allocation to model a released client's key address being reassigned.
    let mut sender_key = vec![17u8; 16];
    let first_receiver_key = vec![17u8; 16];
    let first_control = SsDriver::acceptance_udp_control();
    let mut first_packet = Default::default();
    encrypt_client_payload(
        &context,
        method,
        &sender_key,
        &target,
        &first_control,
        &[],
        b"control",
        &mut first_packet,
    );
    let (n, _, _) = decrypt_client_payload(
        &context,
        method,
        &first_receiver_key,
        &mut first_packet,
        None,
    )
    .unwrap();
    assert_eq!(&first_packet[..n], b"control");

    sender_key.fill(29);
    let second_receiver_key = vec![29u8; 16];
    let second_control = SsDriver::acceptance_udp_control();
    let mut second_packet = Default::default();
    encrypt_client_payload(
        &context,
        method,
        &sender_key,
        &target,
        &second_control,
        &[],
        b"replacement",
        &mut second_packet,
    );
    let (n, _, _) = decrypt_client_payload(
        &context,
        method,
        &second_receiver_key,
        &mut second_packet,
        None,
    )
    .expect("a new client session must encrypt with the replacement credential");
    assert_eq!(&second_packet[..n], b"replacement");
    assert_ne!(
        first_control.client_session_id,
        second_control.client_session_id
    );
}
