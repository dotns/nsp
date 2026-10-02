mod common;

use std::time::Duration;

use common::{
    client_config, generate_cert, identity, psk, resolver, shutdown, spawn_server, static_resolver,
    test_tls, TestResult,
};
use nsp_quic_tun::{
    proto::ALPN_NSPWG,
    server::{ServerArgs, ServerError},
    tls::build_quic_server_config,
};
use quinn::Endpoint;
use tokio::{net::UdpSocket, sync::mpsc};
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn acme_tls_alpn_is_rejected_by_quic_config() -> TestResult<()> {
    let (cert_der, key_der) = generate_cert()?;
    let cert_resolver = static_resolver(cert_der.clone(), key_der)?;
    let tls = build_quic_server_config(cert_resolver)?;
    assert_eq!(tls.alpn_protocols, vec![ALPN_NSPWG.to_vec()]);

    let server_addr = "127.0.0.1:0".parse()?;
    let upstream = UdpSocket::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream.local_addr()?;
    let server = spawn_server(
        server_addr,
        upstream_addr,
        std::sync::Arc::new(tls),
        resolver(vec![(psk(3), identity(3))]),
    )
    .await?;
    let server_addr = server
        .local_addr()
        .ok_or("listener not bound after readiness")?;

    let mut endpoint = Endpoint::client("127.0.0.1:0".parse()?)?;
    endpoint.set_default_client_config(client_config(cert_der, vec![b"acme-tls/1".to_vec()])?);
    let err = tokio::time::timeout(
        Duration::from_secs(2),
        endpoint.connect(server_addr, "localhost")?,
    )
    .await?
    .expect_err("ALPN mismatch should fail the QUIC handshake");
    let rendered = format!("{err:?}");
    assert!(
        rendered.contains("NoApplicationProtocol")
            || rendered.contains("no application protocol")
            || rendered.contains("no application protocol found")
            || rendered.contains("peer doesn't support any known protocol"),
        "unexpected handshake error: {rendered}"
    );

    shutdown(server).await
}

#[tokio::test]
async fn run_rejects_mutated_quic_alpn_config() -> TestResult<()> {
    let tls = test_tls(vec![ALPN_NSPWG.to_vec()])?;
    let mut server_tls = (*tls.0).clone();
    server_tls.alpn_protocols = vec![ALPN_NSPWG.to_vec(), b"h2".to_vec()];

    let server_addr = "127.0.0.1:0".parse()?;
    let upstream = UdpSocket::bind("127.0.0.1:0").await?;
    let (_bridge_reap_tx, bridge_reap) = mpsc::channel(1);
    let err = nsp_quic_tun::server::run(ServerArgs::new(
        server_addr,
        upstream.local_addr()?,
        std::sync::Arc::new(server_tls),
        resolver(vec![(psk(4), identity(4))]),
        bridge_reap,
        CancellationToken::new(),
    ))
    .await
    .expect_err("mutated ALPN must be rejected before binding");

    assert!(matches!(err, ServerError::AlpnConfigMismatch));
    Ok(())
}
