mod common;

use std::{io::ErrorKind, time::Duration};

use common::{dial_with_psk, identity, psk, resolver, spawn_server, test_tls, TestResult};
use nsp_quic_tun::proto::{write_control_preamble, ControlMsg, DenyReason, ALPN_NSPWG};
use nsp_quic_tun::server::{
    self, GatewayPolicy, HelloRateLimits, ModeOverride, ServerArgs, TunnelLimits,
};
use tokio::{net::UdpSocket, sync::mpsc};
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn gateway_policy_disables_and_reenables_the_listener() -> TestResult<()> {
    assert_listener_policy_lifecycle(None).await
}

#[tokio::test]
async fn listener_policy_tolerates_an_intervening_address_owner() -> TestResult<()> {
    let expected = "gateway_policy_disables_and_reenables_the_listener: test";
    let artifact = std::process::Command::new(std::env::current_exe()?)
        .arg("--list")
        .output()?;
    assert!(artifact.status.success());
    assert!(String::from_utf8(artifact.stdout)?
        .lines()
        .any(|line| line == expected));
    let unrelated = std::process::Command::new("/bin/true")
        .arg("--list")
        .output()?;
    assert!(!String::from_utf8(unrelated.stdout)?
        .lines()
        .any(|line| line == expected));
    let held = std::net::UdpSocket::bind("127.0.0.1:0")?;
    assert_listener_policy_lifecycle(Some(&held)).await
}

async fn assert_listener_policy_lifecycle(held: Option<&std::net::UdpSocket>) -> TestResult<()> {
    let tls = test_tls(vec![nsp_quic_tun::proto::ALPN_NSPWG.to_vec()])?;
    let listen = "127.0.0.1:0".parse()?;
    let upstream = UdpSocket::bind("127.0.0.1:0").await?;
    let (_reap_tx, reap_rx) = mpsc::channel(8);
    let args = ServerArgs::new(
        listen,
        upstream.local_addr()?,
        tls.0,
        resolver(vec![(psk(1), identity(1))]),
        reap_rx,
        CancellationToken::new(),
    );
    assert_eq!(args.listen, "127.0.0.1:0".parse()?);
    let server = match held {
        Some(held) => {
            server::spawn_with_socket(args, held.try_clone()?, Duration::from_secs(5)).await?
        }
        None => server::spawn(args, Duration::from_secs(5)).await?,
    };
    let listen = server
        .local_addr()
        .ok_or("listener not bound after readiness")?;

    if let Some(held) = held {
        assert_eq!(listen, held.local_addr()?);
        assert_eq!(
            UdpSocket::bind(held.local_addr()?)
                .await
                .expect_err("the held initial socket excludes another bind")
                .kind(),
            ErrorKind::AddrInUse
        );
    }
    let first = dial_with_psk(listen, tls.1.clone(), psk(1)).await?;
    let policy = GatewayPolicy {
        enabled: false,
        limits: TunnelLimits::default(),
        hello_rate: HelloRateLimits::default(),
        mode_override: Default::default(),
    };
    server.policy.apply(policy).await?;
    assert!(!server.policy.current().enabled);
    assert_eq!(server.local_addr(), None);
    assert!(
        tokio::time::timeout(Duration::from_secs(2), first.1.closed())
            .await
            .is_ok()
    );
    if let Some(held) = held {
        assert_eq!(
            UdpSocket::bind(held.local_addr()?)
                .await
                .expect_err("the original socket still owns the disabled listener address")
                .kind(),
            ErrorKind::AddrInUse
        );
    }

    server
        .policy
        .apply(GatewayPolicy {
            enabled: true,
            ..policy
        })
        .await?;
    let listen = server
        .local_addr()
        .ok_or("listener not bound after re-enablement")?;
    if let Some(held) = held {
        assert_ne!(
            listen,
            held.local_addr()?,
            "re-enablement must bind the configured port-zero address"
        );
    }
    assert_eq!(
        UdpSocket::bind(listen)
            .await
            .expect_err("the re-enabled listener owns its published address")
            .kind(),
        ErrorKind::AddrInUse
    );
    let second = dial_with_psk(listen, tls.1, psk(1)).await?;
    drop(second);
    server.cancel.cancel();
    server.handle.await??;
    Ok(())
}

#[tokio::test]
async fn invalid_policy_keeps_the_current_limits() -> TestResult<()> {
    let tls = test_tls(vec![nsp_quic_tun::proto::ALPN_NSPWG.to_vec()])?;
    let listen = "127.0.0.1:0".parse()?;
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
    let listen = server
        .local_addr()
        .ok_or("listener not bound after readiness")?;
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
    let listen = "127.0.0.1:0".parse()?;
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
    let listen = server
        .local_addr()
        .ok_or("listener not bound after readiness")?;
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
    let listen = "127.0.0.1:0".parse()?;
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
    let listen = server
        .local_addr()
        .ok_or("listener not bound after readiness")?;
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
    let listen = "127.0.0.1:0".parse()?;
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
    let listen = server
        .local_addr()
        .ok_or("listener not bound after readiness")?;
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

#[tokio::test]
async fn listener_owns_its_address_despite_an_intervening_udp_allocation() -> TestResult<()> {
    // Control: retaining the socket really does reserve its address.
    let retained = UdpSocket::bind("127.0.0.1:0").await?;
    assert_eq!(
        UdpSocket::bind(retained.local_addr()?)
            .await
            .expect_err("a live socket must exclude a second bind")
            .kind(),
        ErrorKind::AddrInUse
    );

    let tls = test_tls(vec![nsp_quic_tun::proto::ALPN_NSPWG.to_vec()])?;
    let listen = "127.0.0.1:0".parse()?;
    // The upstream owns its allocation before the listener chooses an address.
    let upstream = UdpSocket::bind("127.0.0.1:0").await?;
    eprintln!(
        "listener request={listen}; intervening upstream={}",
        upstream.local_addr()?
    );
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
    let listen = server
        .local_addr()
        .ok_or("listener not bound after readiness")?;
    assert_ne!(listen, upstream.local_addr()?);
    assert_eq!(
        UdpSocket::bind(listen)
            .await
            .expect_err("the listener must own the published address")
            .kind(),
        ErrorKind::AddrInUse
    );
    let client = dial_with_psk(listen, tls.1, psk(1)).await?;
    drop(client);
    server.cancel.cancel();
    server.handle.await??;
    Ok(())
}

#[tokio::test]
async fn occupied_fixed_port_still_fails_startup() -> TestResult<()> {
    let tls = test_tls(vec![nsp_quic_tun::proto::ALPN_NSPWG.to_vec()])?;
    let occupied = UdpSocket::bind("127.0.0.1:0").await?;
    let expected = UdpSocket::bind(occupied.local_addr()?)
        .await
        .expect_err("the control socket owns the fixed address");
    let (_reap_tx, reap_rx) = mpsc::channel(8);
    let result = server::spawn(
        ServerArgs::new(
            occupied.local_addr()?,
            occupied.local_addr()?,
            tls.0,
            resolver(vec![]),
            reap_rx,
            CancellationToken::new(),
        ),
        Duration::from_secs(5),
    )
    .await;
    match result {
        Err(server::ServerSpawnError::Start(server::ServerError::Io(error))) => {
            assert_eq!(error.kind(), ErrorKind::AddrInUse);
            assert_eq!(error.to_string(), expected.to_string());
        }
        Err(error) => return Err(format!("unexpected startup error: {error}").into()),
        Ok(server) => {
            server.cancel.cancel();
            server.handle.await??;
            return Err("an occupied fixed port must fail startup".into());
        }
    }
    Ok(())
}

#[tokio::test]
async fn terminated_gateway_clears_the_published_address() -> TestResult<()> {
    let tls = test_tls(vec![ALPN_NSPWG.to_vec()])?;
    let upstream = UdpSocket::bind("127.0.0.1:0").await?;

    // Normal cancellation is the control for address publication and release.
    for abort in [false, true] {
        let mut server = spawn_server(
            "127.0.0.1:0".parse()?,
            upstream.local_addr()?,
            tls.0.clone(),
            resolver(vec![]),
        )
        .await?;
        let address = server.local_addr().ok_or("listener not published")?;
        assert_eq!(server.local_addr(), Some(address));
        let occupied = UdpSocket::bind(address)
            .await
            .expect_err("the published address must belong to the running gateway");
        assert_eq!(occupied.kind(), ErrorKind::AddrInUse);

        if abort {
            server.handle.abort();
            let stopped = (&mut server.handle)
                .await
                .expect_err("task must be aborted");
            assert!(stopped.is_cancelled());
            // Clean up the detached reaper after the gateway task has ended.
            server.cancel.cancel();
        } else {
            server.cancel.cancel();
            (&mut server.handle).await??;
        }
        assert!(server.handle.is_finished());

        // A successful bind proves the actual listener is gone; unrelated errors fail.
        let reclaimed = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match UdpSocket::bind(address).await {
                    Ok(socket) => break Ok::<_, std::io::Error>(socket),
                    Err(error) if error.kind() == ErrorKind::AddrInUse => {
                        tokio::task::yield_now().await;
                    }
                    Err(error) => break Err(error),
                }
            }
        })
        .await??;
        assert_eq!(reclaimed.local_addr()?, address);
        let first = server.local_addr();
        let second = server.local_addr();
        assert_eq!(
            (first, second),
            (None, None),
            "a terminated gateway still publishes an address that another socket owns; abort={abort}",
        );
    }
    Ok(())
}
