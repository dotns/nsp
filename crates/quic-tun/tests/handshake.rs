mod common;

use std::time::Duration;

use common::{
    dial_with_psk, identity, psk, reserve_udp_addr, resolver, shutdown, spawn_server, test_tls,
    TestResult,
};
use nsp_quic_tun::proto::{write_control_preamble, ControlMsg, DenyReason, ProtoMode, ALPN_NSPWG};
use quinn::{ConnectionError, Endpoint, VarInt};
use tokio::net::UdpSocket;

#[tokio::test]
async fn valid_psk_receives_hello_ack() -> TestResult<()> {
    let tls = test_tls(vec![ALPN_NSPWG.to_vec()])?;
    let server_addr = reserve_udp_addr()?;
    let upstream = UdpSocket::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream.local_addr()?;
    let server = spawn_server(
        server_addr,
        upstream_addr,
        tls.0,
        resolver(vec![(psk(9), identity(9))]),
    );

    let client = dial_with_psk(server_addr, tls.1, psk(9)).await?;
    assert_eq!(client.4, ProtoMode::Datagram);

    drop(client);
    shutdown(server).await
}

#[tokio::test]
async fn wrong_psk_gets_auth_deny_and_close_code() -> TestResult<()> {
    let tls = test_tls(vec![ALPN_NSPWG.to_vec()])?;
    let server_addr = reserve_udp_addr()?;
    let upstream = UdpSocket::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream.local_addr()?;
    let server = spawn_server(
        server_addr,
        upstream_addr,
        tls.0,
        resolver(vec![(psk(1), identity(1))]),
    );

    let mut endpoint = Endpoint::client("127.0.0.1:0".parse()?)?;
    endpoint.set_default_client_config(tls.1);
    let conn = endpoint.connect(server_addr, "localhost")?.await?;
    let (mut send, mut recv) = conn.open_bi().await?;
    write_control_preamble(&mut send).await?;
    ControlMsg::Hello { psk: psk(2) }.write(&mut send).await?;

    assert_eq!(
        ControlMsg::read(&mut recv).await?,
        ControlMsg::HelloDeny {
            reason: DenyReason::AuthFailed
        }
    );
    let closed = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await?;
    match closed {
        ConnectionError::ApplicationClosed(close) => {
            assert_eq!(close.error_code, VarInt::from_u32(0x01));
        }
        other => return Err(format!("expected application close, got {other:?}").into()),
    }

    shutdown(server).await
}
