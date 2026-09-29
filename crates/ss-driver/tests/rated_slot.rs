use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use nsp_core::crypto::MasterKey;
use nsp_db::SsRepo;
use nsp_ss_driver::{validate_port_bind, SsDriver, SsDriverConfig};
use shadowsocks_service::shadowsocks::{
    config::{ServerConfig, ServerType},
    context::Context,
    relay::tcprelay::ProxyClientStream,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

const RATE_KBPS: u32 = 1_000;
const BODY_BYTES: usize = 256 * 1024;
const TRANSITION_RATE_KBPS: u32 = 100;
const TRANSITION_BODY_BYTES: usize = 64 * 1024;

#[tokio::test]
async fn rated_slot_caps_loopback_download_throughput() {
    let (_dir, pool) = ephemeral_pool().await;
    let port = reserve_port();
    let driver = SsDriver::new(
        SsDriverConfig::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
            "127.0.0.1".to_owned(),
            10,
        ),
        pool.clone(),
        Arc::new(MasterKey::generate()),
    );
    driver.start().await.expect("start driver");
    let user_port = loop {
        let candidate = reserve_port();
        if candidate != port {
            break candidate;
        }
    };
    let user = driver
        .add_user("rated-loopback", None)
        .await
        .expect("add user");
    let ss = SsRepo::new(&pool);
    assert!(ss
        .set_port(&user.id, Some(user_port))
        .await
        .expect("set explicit port"));
    assert!(ss.set_rate(&user.id, RATE_KBPS).await.expect("set rate"));
    driver.apply_all_blocking().await.expect("apply rate");

    let material = driver
        .user_client_material(&user.id)
        .await
        .expect("client material");
    let server_config = ServerConfig::from_url(&material.url).expect("parse ss url");
    let target = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("bind target");
    let target_addr = target.local_addr().expect("target addr");
    let body = vec![0x5a; BODY_BYTES];
    let target_task = tokio::spawn({
        let body = body.clone();
        async move {
            let (mut stream, _) = target.accept().await.expect("accept target");
            let mut request = [0; 1];
            stream
                .read_exact(&mut request)
                .await
                .expect("read request byte");
            stream.write_all(&body).await.expect("write body");
        }
    });

    let context = Context::new_shared(ServerType::Local);
    let mut client = ProxyClientStream::connect(context, &server_config, target_addr)
        .await
        .expect("connect through ss");
    client.write_all(b"x").await.expect("send request byte");
    let mut received = vec![0; BODY_BYTES];
    let started = Instant::now();
    client
        .read_exact(&mut received)
        .await
        .expect("read capped body");
    let elapsed = started.elapsed();

    target_task.await.expect("target task");
    driver.stop().await.expect("stop driver");
    pool.close().await;

    assert_eq!(received, body);
    let kbps = (BODY_BYTES as f64 * 8.0) / elapsed.as_secs_f64() / 1000.0;
    assert!(
        (850.0..=1150.0).contains(&kbps),
        "throughput {kbps:.0} kbps outside +/-15% of {RATE_KBPS} kbps; elapsed {elapsed:?}"
    );
}

#[tokio::test]
async fn rated_slot_rate_zero_to_positive_throttles_existing_tcp_stream() {
    let (_dir, pool) = ephemeral_pool().await;
    let port = reserve_port();
    let driver = SsDriver::new(
        SsDriverConfig::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
            "127.0.0.1".to_owned(),
            10,
        ),
        pool.clone(),
        Arc::new(MasterKey::generate()),
    );
    driver.start().await.expect("start driver");
    let user_port = loop {
        let candidate = reserve_port();
        if candidate != port {
            break candidate;
        }
    };
    let user = driver
        .add_user("rate-transition-loopback", None)
        .await
        .expect("add user");
    let ss = SsRepo::new(&pool);
    assert!(ss
        .set_port(&user.id, Some(user_port))
        .await
        .expect("set explicit port"));
    driver
        .apply_all_blocking()
        .await
        .expect("apply initial zero rate");

    let material = driver
        .user_client_material(&user.id)
        .await
        .expect("client material");
    let server_config = ServerConfig::from_url(&material.url).expect("parse ss url");
    let target = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("bind target");
    let target_addr = target.local_addr().expect("target addr");
    let body = vec![0x7b; TRANSITION_BODY_BYTES];
    let target_task = tokio::spawn({
        let body = body.clone();
        async move {
            let (mut stream, _) = target.accept().await.expect("accept target");
            let mut request = [0; 1];
            for _ in 0..2 {
                stream
                    .read_exact(&mut request)
                    .await
                    .expect("read request byte");
                stream.write_all(&body).await.expect("write body");
            }
        }
    });

    let context = Context::new_shared(ServerType::Local);
    let mut client = ProxyClientStream::connect(context, &server_config, target_addr)
        .await
        .expect("connect through ss");
    client
        .write_all(b"x")
        .await
        .expect("send first request byte");
    let mut received = vec![0; TRANSITION_BODY_BYTES];
    let started = Instant::now();
    client
        .read_exact(&mut received)
        .await
        .expect("read uncapped body");
    let uncapped_elapsed = started.elapsed();
    assert_eq!(received, body);
    assert!(
        uncapped_elapsed < Duration::from_secs(1),
        "initial zero-rate transfer should pass through immediately; elapsed {uncapped_elapsed:?}"
    );

    assert!(ss
        .set_rate(&user.id, TRANSITION_RATE_KBPS)
        .await
        .expect("set rate"));
    driver
        .apply_all_blocking()
        .await
        .expect("apply positive rate");

    client
        .write_all(b"y")
        .await
        .expect("send second request byte");
    received.fill(0);
    let started = Instant::now();
    client
        .read_exact(&mut received)
        .await
        .expect("read capped body");
    let throttled_elapsed = started.elapsed();

    target_task.await.expect("target task");
    driver.stop().await.expect("stop driver");
    pool.close().await;

    assert_eq!(received, body);
    let kbps = (TRANSITION_BODY_BYTES as f64 * 8.0) / throttled_elapsed.as_secs_f64() / 1000.0;
    assert!(
        (85.0..=115.0).contains(&kbps),
        "throughput {kbps:.0} kbps outside +/-15% of {TRANSITION_RATE_KBPS} kbps; elapsed {throttled_elapsed:?}"
    );
}

async fn ephemeral_pool() -> (tempfile::TempDir, nsp_db::Pool) {
    let dir = tempfile::Builder::new()
        .prefix("nsp-ss-rated-slot-")
        .tempdir()
        .expect("temp dir");
    let pool = nsp_db::open(&dir.path().join("test.db"))
        .await
        .expect("open db");
    (dir, pool)
}

fn reserve_port() -> u16 {
    for _ in 0..32 {
        let listener =
            std::net::TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .expect("reserve tcp port");
        let port = listener.local_addr().expect("reserved addr").port();
        drop(listener);
        if validate_port_bind(IpAddr::V4(Ipv4Addr::LOCALHOST), port).is_ok() {
            return port;
        }
    }
    panic!("failed to reserve bindable tcp/udp port");
}
