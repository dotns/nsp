mod common;

use std::time::Duration;

use common::{dial_with_psk, identity, psk, reserve_udp_addr, resolver, test_tls, TestResult};
use nsp_quic_tun::proto::{write_control_preamble, ControlMsg, DenyReason};
use nsp_quic_tun::server::{
    self, GatewayPolicy, HelloRateLimits, ModeOverride, ServerArgs, TunnelLimits,
};
use tokio::{net::UdpSocket, sync::mpsc};
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn gateway_policy_disables_and_reenables_the_listener() -> TestResult<()> {
    let tls = test_tls(vec![nsp_quic_tun::proto::ALPN_NSPWG.to_vec()])?;
    let listen = reserve_udp_addr()?;
    let upstream = UdpSocket::bind("127.0.0.1:0").await?;
    let (_reap_tx, reap_rx) = mpsc::channel(8);
    let server = server::spawn(
        ServerArgs::new(
            listen,
            upstream.local_addr()?,
            tls.0,
            resolver(vec![(psk(1), identity(1))]),
            reap_rx,
            CancellationToken::new(),
        ),
        Duration::from_secs(5),
    )
    .await?;

    let first = dial_with_psk(listen, tls.1.clone(), psk(1)).await?;
    let policy = GatewayPolicy {
        enabled: false,
        limits: TunnelLimits::default(),
        hello_rate: HelloRateLimits::default(),
        mode_override: Default::default(),
    };
    server.policy.apply(policy).await?;
    assert!(!server.policy.current().enabled);
    assert!(tokio::time::timeout(
        Duration::from_millis(500),
        dial_with_psk(listen, tls.1.clone(), psk(1))
    )
    .await
    .map_or(true, |result| result.is_err()));
    assert!(
        tokio::time::timeout(Duration::from_secs(2), first.1.closed())
            .await
            .is_ok()
    );

    server
        .policy
        .apply(GatewayPolicy {
            enabled: true,
            ..policy
        })
        .await?;
    let second = dial_with_psk(listen, tls.1, psk(1)).await?;
    drop(second);
    server.cancel.cancel();
    server.handle.await??;
    Ok(())
}

#[tokio::test]
async fn invalid_policy_keeps_the_current_limits() -> TestResult<()> {
    let tls = test_tls(vec![nsp_quic_tun::proto::ALPN_NSPWG.to_vec()])?;
    let listen = reserve_udp_addr()?;
    let upstream = UdpSocket::bind("127.0.0.1:0").await?;
    let (_reap_tx, reap_rx) = mpsc::channel(8);
    let server = server::spawn(
        ServerArgs::new(
            listen,
            upstream.local_addr()?,
            tls.0,
            resolver(vec![(psk(2), identity(2))]),
            reap_rx,
            CancellationToken::new(),
        ),
        Duration::from_secs(5),
    )
    .await?;
    let before = GatewayPolicy {
        limits: TunnelLimits {
            max_conns: 1,
            ..server.policy.current().limits
        },
        ..server.policy.current()
    };
    server.policy.apply(before).await?;
    let first = dial_with_psk(listen, tls.1.clone(), psk(2)).await?;
    let invalid = [
        GatewayPolicy {
            limits: TunnelLimits {
                max_conns: 0,
                ..before.limits
            },
            ..before
        },
        GatewayPolicy {
            limits: TunnelLimits {
                idle_timeout_secs: 0,
                ..before.limits
            },
            ..before
        },
        GatewayPolicy {
            limits: TunnelLimits {
                max_streams_per_conn: 0,
                ..before.limits
            },
            ..before
        },
        GatewayPolicy {
            hello_rate: HelloRateLimits {
                per_ip_per_min: 0,
                ..before.hello_rate
            },
            ..before
        },
        GatewayPolicy {
            hello_rate: HelloRateLimits {
                global_per_min: 1,
                ..before.hello_rate
            },
            ..before
        },
    ];
    for policy in invalid {
        assert!(server.policy.apply(policy).await.is_err());
        assert_eq!(server.policy.current(), before);
    }
    assert_eq!(
        hello_result(listen, tls.1, psk(2)).await?,
        ControlMsg::HelloDeny {
            reason: DenyReason::ServerBusy
        }
    );
    drop(first);
    server.cancel.cancel();
    server.handle.await??;
    Ok(())
}

#[tokio::test]
async fn connection_and_hello_limits_change_for_new_connections() -> TestResult<()> {
    let tls = test_tls(vec![nsp_quic_tun::proto::ALPN_NSPWG.to_vec()])?;
    let listen = reserve_udp_addr()?;
    let upstream = UdpSocket::bind("127.0.0.1:0").await?;
    let (_reap_tx, reap_rx) = mpsc::channel(8);
    let server = server::spawn(
        ServerArgs::new(
            listen,
            upstream.local_addr()?,
            tls.0,
            resolver(vec![
                (psk(1), identity(1)),
                (psk(2), identity(2)),
                (psk(3), identity(3)),
            ]),
            reap_rx,
            CancellationToken::new(),
        ),
        Duration::from_secs(5),
    )
    .await?;
    let first = dial_with_psk(listen, tls.1.clone(), psk(1)).await?;
    let baseline = server.policy.current();
    server
        .policy
        .apply(GatewayPolicy {
            limits: TunnelLimits {
                max_conns: 1,
                ..baseline.limits
            },
            ..baseline
        })
        .await?;
    assert_eq!(
        hello_result(listen, tls.1.clone(), psk(2)).await?,
        ControlMsg::HelloDeny {
            reason: DenyReason::ServerBusy
        }
    );
    server
        .policy
        .apply(GatewayPolicy {
            limits: TunnelLimits {
                max_conns: 3,
                ..baseline.limits
            },
            ..baseline
        })
        .await?;
    let second = dial_with_psk(listen, tls.1.clone(), psk(2)).await?;
    drop(second);
    let strict_rate = GatewayPolicy {
        hello_rate: HelloRateLimits {
            per_ip_per_min: 1,
            global_per_min: 1,
            ..baseline.hello_rate
        },
        ..baseline
    };
    server.policy.apply(strict_rate).await?;
    let third = dial_with_psk(listen, tls.1.clone(), psk(3)).await?;
    drop(third);
    server
        .policy
        .apply(GatewayPolicy {
            limits: TunnelLimits {
                max_conns: 200,
                ..baseline.limits
            },
            ..strict_rate
        })
        .await?;
    assert_eq!(
        hello_result(listen, tls.1.clone(), psk(2)).await?,
        ControlMsg::HelloDeny {
            reason: DenyReason::RateLimited
        }
    );
    server.policy.apply(baseline).await?;
    let again = dial_with_psk(listen, tls.1.clone(), psk(2)).await?;
    drop(again);
    server
        .policy
        .apply(GatewayPolicy {
            mode_override: ModeOverride::ForceStream,
            ..baseline
        })
        .await?;
    let stream_mode = dial_with_psk(listen, tls.1.clone(), psk(2)).await?;
    assert_eq!(stream_mode.4, nsp_quic_tun::proto::ProtoMode::Stream);
    drop(stream_mode);
    drop(first);
    server.cancel.cancel();
    server.handle.await??;
    Ok(())
}

async fn hello_result(
    listen: std::net::SocketAddr,
    config: quinn::ClientConfig,
    psk: [u8; 32],
) -> TestResult<ControlMsg> {
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    endpoint.set_default_client_config(config);
    let conn = endpoint.connect(listen, "localhost")?.await?;
    let (mut send, mut recv) = conn.open_bi().await?;
    write_control_preamble(&mut send).await?;
    ControlMsg::Hello { psk }.write(&mut send).await?;
    Ok(ControlMsg::read(&mut recv).await?)
}

#[tokio::test]
async fn stream_limit_changes_for_new_connections() -> TestResult<()> {
    let tls = test_tls(vec![nsp_quic_tun::proto::ALPN_NSPWG.to_vec()])?;
    let listen = reserve_udp_addr()?;
    let upstream = UdpSocket::bind("127.0.0.1:0").await?;
    let (_reap_tx, reap_rx) = mpsc::channel(8);
    let server = server::spawn(
        ServerArgs::new(
            listen,
            upstream.local_addr()?,
            tls.0,
            resolver(vec![
                (psk(1), identity(1)),
                (psk(2), identity(2)),
                (psk(3), identity(3)),
            ]),
            reap_rx,
            CancellationToken::new(),
        )
        .with_limits(TunnelLimits {
            max_streams_per_conn: 2,
            ..TunnelLimits::default()
        }),
        Duration::from_secs(5),
    )
    .await?;
    // The control connection independently proves a second stream is available at limit two.
    let first = dial_with_psk(listen, tls.1.clone(), psk(1)).await?;
    let extra = tokio::time::timeout(Duration::from_secs(1), first.1.open_bi()).await??;
    drop(extra);
    let policy = server.policy.current();
    server
        .policy
        .apply(GatewayPolicy {
            limits: TunnelLimits {
                max_streams_per_conn: 1,
                ..policy.limits
            },
            ..policy
        })
        .await?;
    let second = dial_with_psk(listen, tls.1.clone(), psk(2)).await?;
    assert!(
        tokio::time::timeout(Duration::from_millis(300), second.1.open_bi())
            .await
            .is_err()
    );
    server.policy.apply(policy).await?;
    let third = dial_with_psk(listen, tls.1.clone(), psk(3)).await?;
    let extra = tokio::time::timeout(Duration::from_secs(1), third.1.open_bi()).await??;
    drop(extra);
    drop(first);
    drop(second);
    drop(third);
    server.cancel.cancel();
    server.handle.await??;
    Ok(())
}

#[tokio::test]
async fn idle_timeout_changes_for_new_connections() -> TestResult<()> {
    let tls = test_tls(vec![nsp_quic_tun::proto::ALPN_NSPWG.to_vec()])?;
    let listen = reserve_udp_addr()?;
    let upstream = UdpSocket::bind("127.0.0.1:0").await?;
    let (_reap_tx, reap_rx) = mpsc::channel(8);
    let server = server::spawn(
        ServerArgs::new(
            listen,
            upstream.local_addr()?,
            tls.0,
            resolver(vec![(psk(1), identity(1)), (psk(2), identity(2))]),
            reap_rx,
            CancellationToken::new(),
        ),
        Duration::from_secs(5),
    )
    .await?;
    // A default-idle connection is the control case for the close observation.
    let first = dial_with_psk(listen, tls.1.clone(), psk(1)).await?;
    assert!(
        tokio::time::timeout(Duration::from_secs(1), first.1.closed())
            .await
            .is_err()
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(1), first.1.closed())
            .await
            .is_err()
    );
    let policy = server.policy.current();
    server
        .policy
        .apply(GatewayPolicy {
            limits: TunnelLimits {
                idle_timeout_secs: 1,
                ..policy.limits
            },
            ..policy
        })
        .await?;
    let second = dial_with_psk(listen, tls.1, psk(2)).await?;
    assert!(
        tokio::time::timeout(Duration::from_secs(3), second.1.closed())
            .await
            .is_ok()
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(1), first.1.closed())
            .await
            .is_err()
    );
    drop(first);
    drop(second);
    server.cancel.cancel();
    server.handle.await??;
    Ok(())
}
