//! Axum server with graceful-shutdown on SIGINT/SIGTERM.

use std::{
    net::SocketAddr,
    sync::{Arc, RwLock},
};

use axum::Router;
use axum_server::Handle;
use nsp_core::config::{ObfuscationConfig, ObfuscationMode, WireguardConfig};
use nsp_core::driver::Driver;
use nsp_db::Pool;
use nsp_proxy_driver::ProxyDriver;
use nsp_quic_tun::server::{GatewayPolicy, GatewayPolicyHandle};
use nsp_quic_tun::{HelloRateLimits, ModeOverride, ServerArgs, TunnelLimits};
use nsp_split_driver::SplitDriver;
use nsp_ss_driver::SsDriver;
use nsp_wg_driver::upstream::UpstreamTunnel;
use nsp_wg_driver::{SqlitePskResolver, WgDriver};
use tokio::signal;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::tls::Acceptor;

pub struct ObfuscationGateway {
    pub config: ObfuscationConfig,
    pub policy: Arc<RwLock<ObfuscationConfig>>,
    pub wireguard_port: u16,
    pub tls_quic: Arc<rustls::ServerConfig>,
    pub psk_resolver: Arc<SqlitePskResolver>,
    pub bridge_reap: mpsc::Receiver<nsp_quic_tun::BridgeReap>,
}

pub(crate) struct RunningObfuscationGateway {
    cancel: CancellationToken,
    handle: JoinHandle<()>,
    #[allow(dead_code)]
    pub(crate) policy: ObfuscationGatewayPolicyHandle,
}

#[derive(Clone)]
#[allow(dead_code)]
pub struct ObfuscationGatewayPolicyHandle {
    inner: GatewayPolicyHandle,
    current: Arc<RwLock<ObfuscationConfig>>,
    wireguard_port: u16,
    apply_lock: Arc<tokio::sync::Mutex<()>>,
}

#[allow(dead_code)]
impl ObfuscationGatewayPolicyHandle {
    pub fn effective_config(&self) -> ObfuscationConfig {
        self.current
            .read()
            .expect("obfuscation policy lock poisoned")
            .clone()
    }
    pub async fn apply(&self, config: ObfuscationConfig) -> anyhow::Result<()> {
        let _guard = self.apply_lock.lock().await;
        {
            let current = self
                .current
                .read()
                .expect("obfuscation policy lock poisoned");
            if config.listen != current.listen || config.upstream != current.upstream {
                anyhow::bail!("obfuscation listen and upstream are host-bound");
            }
        }
        validate_obfuscation_policy(&config, self.wireguard_port)?;
        self.inner.apply(gateway_policy(&config)).await?;
        *self
            .current
            .write()
            .expect("obfuscation policy lock poisoned") = config;
        Ok(())
    }
}

pub fn validate_obfuscation_config(
    obfuscation: &ObfuscationConfig,
    wireguard: &WireguardConfig,
) -> anyhow::Result<()> {
    validate_obfuscation_policy(obfuscation, wireguard.port)
}

pub(crate) async fn publish_quic_certificate_metadata(
    wg: &WgDriver,
    tls_quic: Option<&Arc<rustls::ServerConfig>>,
    cert_source: &str,
    pin: Option<String>,
) {
    if tls_quic.is_some() {
        wg.set_tunnel_cert_metadata(cert_source, pin).await;
    }
}

fn validate_obfuscation_policy(
    obfuscation: &ObfuscationConfig,
    wireguard_port: u16,
) -> anyhow::Result<()> {
    obfuscation.validate().map_err(anyhow::Error::msg)?;
    if !obfuscation.enabled {
        return Ok(());
    }
    if obfuscation.listen.port() == wireguard_port {
        anyhow::bail!(
            "obfuscation.listen port must differ from wireguard.port (both are {})",
            wireguard_port
        );
    }
    if !obfuscation.upstream.ip().is_loopback() {
        anyhow::bail!("obfuscation.upstream must be a loopback address");
    }
    if obfuscation.hello_rate_per_ip_per_min < 1 {
        anyhow::bail!("obfuscation.hello_rate_per_ip_per_min must be at least 1");
    }
    if obfuscation.hello_rate_global_per_min < obfuscation.hello_rate_per_ip_per_min {
        anyhow::bail!("obfuscation.hello_rate_global_per_min must be >= hello_rate_per_ip_per_min");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn serve(
    addr: SocketAddr,
    acceptor: Acceptor,
    router: Router,
    background: Vec<JoinHandle<()>>,
    pool: Pool,
    ss: Option<SsDriver>,
    split: Option<Arc<SplitDriver>>,
    upstream: Option<Arc<UpstreamTunnel>>,
    wg: Option<WgDriver>,
    proxy: Option<ProxyDriver>,
    obfuscation: Option<ObfuscationGateway>,
) -> anyhow::Result<()> {
    let handle = Handle::new();
    let obfuscation = spawn_obfuscation_gateway(obfuscation).await?;
    let _managed_quic = obfuscation
        .as_ref()
        .map(|gateway| crate::managed_policy::register_quic(&pool, gateway.policy.clone()));

    // Schedule shutdown on signal.
    let shutdown_handle = handle.clone();
    tokio::spawn(async move {
        if let Err(err) = wait_for_signal().await {
            tracing::error!(?err, "signal listener failed");
            return;
        }
        tracing::info!("shutdown signal received; graceful stop in progress");
        shutdown_handle.graceful_shutdown(Some(std::time::Duration::from_secs(10)));
    });

    tracing::info!(%addr, kind = acceptor.kind(), protocol = acceptor.protocol(), "listening");
    let result = crate::tls::serve(addr, acceptor, handle, router).await;

    shutdown_runtime(
        background,
        pool,
        ss,
        split,
        upstream,
        wg,
        proxy,
        obfuscation,
    )
    .await;
    result
}

/// Headless variant: no HTTP listener. Block until SIGINT/SIGTERM
/// and then run the same driver/pool teardown as [`serve`] so the
/// process exits cleanly. Used when `security.api = "disabled"`
/// — the operator administers the node exclusively through the
/// reverse-API control center, so the local admin port isn't even
/// bound (one less attack surface).
#[allow(clippy::too_many_arguments)]
pub async fn wait_for_shutdown_signal(
    background: Vec<JoinHandle<()>>,
    pool: Pool,
    ss: Option<SsDriver>,
    split: Option<Arc<SplitDriver>>,
    upstream: Option<Arc<UpstreamTunnel>>,
    wg: Option<WgDriver>,
    proxy: Option<ProxyDriver>,
    obfuscation: Option<ObfuscationGateway>,
) -> anyhow::Result<()> {
    let obfuscation = spawn_obfuscation_gateway(obfuscation).await?;
    let _managed_quic = obfuscation
        .as_ref()
        .map(|gateway| crate::managed_policy::register_quic(&pool, gateway.policy.clone()));
    if let Err(err) = wait_for_signal().await {
        tracing::error!(?err, "signal listener failed");
    } else {
        tracing::info!("shutdown signal received; tearing down headless node");
    }
    shutdown_runtime(
        background,
        pool,
        ss,
        split,
        upstream,
        wg,
        proxy,
        obfuscation,
    )
    .await;
    Ok(())
}

pub(crate) async fn spawn_obfuscation_gateway(
    gateway: Option<ObfuscationGateway>,
) -> anyhow::Result<Option<RunningObfuscationGateway>> {
    let Some(gateway) = gateway else {
        return Ok(None);
    };
    let cancel = CancellationToken::new();
    let args = ServerArgs::new(
        gateway.config.listen,
        gateway.config.upstream,
        gateway.tls_quic,
        gateway.psk_resolver,
        gateway.bridge_reap,
        cancel.clone(),
    )
    .with_enabled(gateway.config.enabled)
    .with_limits(TunnelLimits {
        max_conns: gateway.config.max_conns as usize,
        idle_timeout_secs: u64::from(gateway.config.idle_timeout_secs),
        max_streams_per_conn: gateway.config.max_streams_per_conn,
    })
    .with_hello_rate(HelloRateLimits {
        per_ip_per_min: gateway.config.hello_rate_per_ip_per_min,
        global_per_min: gateway.config.hello_rate_global_per_min,
        ..HelloRateLimits::default()
    })
    .with_mode_override(mode_override(gateway.config.mode))
    .with_metrics(crate::observability::quic_metrics_handle());
    let server = nsp_quic_tun::server::spawn(args, std::time::Duration::from_secs(5))
        .await
        .map_err(|err| anyhow::anyhow!("QUIC WG gateway failed to start: {err}"))?;
    let nsp_quic_tun::server::RunningServer {
        cancel,
        handle: server_handle,
        policy: server_policy,
    } = server;
    let policy = ObfuscationGatewayPolicyHandle {
        inner: server_policy,
        current: gateway.policy,
        wireguard_port: gateway.wireguard_port,
        apply_lock: Arc::new(tokio::sync::Mutex::new(())),
    };
    let handle = tokio::spawn(async move {
        match server_handle.await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => tracing::error!(error = %err, "QUIC WG gateway stopped"),
            Err(err) => tracing::error!(error = %err, "QUIC WG gateway task join failed"),
        }
    });
    Ok(Some(RunningObfuscationGateway {
        cancel,
        handle,
        policy,
    }))
}

#[allow(dead_code)]
fn gateway_policy(config: &ObfuscationConfig) -> GatewayPolicy {
    GatewayPolicy {
        enabled: config.enabled,
        limits: TunnelLimits {
            max_conns: config.max_conns as usize,
            idle_timeout_secs: u64::from(config.idle_timeout_secs),
            max_streams_per_conn: config.max_streams_per_conn,
        },
        hello_rate: HelloRateLimits {
            per_ip_per_min: config.hello_rate_per_ip_per_min,
            global_per_min: config.hello_rate_global_per_min,
            ..HelloRateLimits::default()
        },
        mode_override: mode_override(config.mode),
    }
}

fn mode_override(mode: ObfuscationMode) -> ModeOverride {
    match mode {
        ObfuscationMode::Auto => ModeOverride::Auto,
        ObfuscationMode::Datagram => ModeOverride::ForceDatagram,
        ObfuscationMode::Stream => ModeOverride::ForceStream,
    }
}

/// Tear the node down: background tasks that use the database (the newv
/// listeners, backups, the expiry sweep, the control client) stop first,
/// so none of them is still serving when the pool closes; then the
/// drivers; then the pool.
#[allow(clippy::too_many_arguments)]
async fn shutdown_runtime(
    background: Vec<JoinHandle<()>>,
    pool: Pool,
    ss: Option<SsDriver>,
    split: Option<Arc<SplitDriver>>,
    upstream: Option<Arc<UpstreamTunnel>>,
    wg: Option<WgDriver>,
    proxy: Option<ProxyDriver>,
    obfuscation: Option<RunningObfuscationGateway>,
) {
    tracing::info!("stopping background tasks");
    for task in &background {
        task.abort();
    }
    for task in background {
        let _ = task.await;
    }

    tracing::info!("shutting down drivers");
    if let Some(gateway) = obfuscation {
        gateway.cancel.cancel();
        let _ = gateway.handle.await;
    }
    if let Some(ss) = ss {
        if let Err(err) = ss.shutdown().await {
            tracing::warn!(?err, "ss shutdown");
        }
    }
    if let Some(split) = split {
        if let Err(err) = split.stop().await {
            tracing::warn!(?err, "split shutdown");
        }
    }
    if let Some(upstream) = upstream {
        if let Err(err) = upstream.shutdown().await {
            tracing::warn!(?err, "upstream shutdown");
        }
    }
    if let Some(wg) = wg {
        if let Err(err) = wg.shutdown().await {
            tracing::warn!(?err, "wg shutdown");
        }
    }
    if let Some(p) = proxy {
        if let Err(err) = p.shutdown().await {
            tracing::warn!(?err, "proxy shutdown");
        }
    }

    tracing::info!("closing db pool");
    pool.close().await;

    tracing::info!("bye");
}

#[cfg(unix)]
async fn wait_for_signal() -> std::io::Result<()> {
    use signal::unix::{signal as unix_signal, SignalKind};

    let mut sigterm = unix_signal(SignalKind::terminate())?;
    let mut sigint = unix_signal(SignalKind::interrupt())?;
    tokio::select! {
        _ = sigterm.recv() => {},
        _ = sigint.recv() => {},
    }
    Ok(())
}

#[cfg(not(unix))]
async fn wait_for_signal() -> std::io::Result<()> {
    signal::ctrl_c().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn background_tasks_stop_before_the_pool_closes() {
        // A background task still serving (the newv push listener, the
        // expiry sweep) while the pool closes answers with "closed pool".
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("t.db")).await.unwrap();
        let saw_closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let task = {
            let (pool, saw_closed) = (pool.clone(), saw_closed.clone());
            tokio::spawn(async move {
                loop {
                    if let Err(sqlx::Error::PoolClosed) =
                        sqlx::query("SELECT 1").execute(&pool).await
                    {
                        saw_closed.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    tokio::task::yield_now().await;
                }
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        shutdown_runtime(vec![task], pool.clone(), None, None, None, None, None, None).await;

        assert!(pool.is_closed());
        // Give a task that survived the teardown a chance to hit the pool.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(!saw_closed.load(std::sync::atomic::Ordering::SeqCst));
    }
    use nsp_core::config::{HttpConfig, TlsConfig};
    use nsp_core::crypto::MasterKey;
    use nsp_wg_driver::WgConfig;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    #[tokio::test]
    async fn managed_settings_apply_quic_policy_handle() -> anyhow::Result<()> {
        nsp_quic_tun::install_ring_provider_once();
        let cert = {
            let key = rcgen::KeyPair::generate()?;
            let cert =
                rcgen::CertificateParams::new(vec!["localhost".to_owned()])?.self_signed(&key)?;
            let private: PrivateKeyDer<'static> =
                PrivatePkcs8KeyDer::from(key.serialize_der()).into();
            let mut tls = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert.der().clone()], private)?;
            tls.alpn_protocols = vec![nsp_quic_tun::proto::ALPN_NSPWG.to_vec()];
            Arc::new(tls)
        };
        let listen = std::net::UdpSocket::bind("127.0.0.1:0")?.local_addr()?;
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("gateway.db");
        let pool = nsp_db::open(&db_path).await?;
        let current = ObfuscationConfig {
            listen,
            ..Default::default()
        };
        let shared = Arc::new(RwLock::new(current.clone()));
        let (_reap_tx, bridge_reap) = mpsc::channel(8);
        let gateway = ObfuscationGateway {
            config: current.clone(),
            policy: shared.clone(),
            wireguard_port: 51820,
            tls_quic: cert.clone(),
            psk_resolver: Arc::new(SqlitePskResolver::new(
                pool.clone(),
                Arc::new(MasterKey::generate()),
            )),
            bridge_reap,
        };
        let running = spawn_obfuscation_gateway(Some(gateway))
            .await?
            .expect("gateway");
        assert!(!shared.read().expect("policy lock").enabled);
        let enabled = ObfuscationConfig {
            enabled: true,
            mode: ObfuscationMode::Stream,
            max_conns: 2,
            ..current
        };
        let config = nsp_core::config::ProxyConfig {
            obfuscation: enabled.clone(),
            ..Default::default()
        };
        let runtime = crate::managed_policy::ManagedPolicy::new(
            pool.clone(),
            config,
            None,
            None,
            None,
            None,
            None,
            Some(running.policy.clone()),
            None,
            Vec::new(),
        );
        let mut desired = crate::managed_policy::tests::settings();
        desired["quic"]["enabled"] = true.into();
        desired["quic"]["mode"] = "stream".into();
        desired["quic"]["max_conns"] = 2.into();
        let result = runtime.apply_settings(&desired).await;
        assert_eq!(result.result, crate::managed_policy::ResultKind::Completed);
        assert_eq!(
            *nsp_db::SettingsRepo::new(&pool)
                .effective_managed_policy()
                .await?
                .unwrap()
                .quic()
                .max_conns(),
            2
        );
        assert!(shared.read().expect("policy lock").enabled);
        assert_eq!(
            shared.read().expect("policy lock").mode,
            ObfuscationMode::Stream
        );
        assert_eq!(running.policy.inner.current().limits.max_conns, 2);
        sqlx::query("CREATE TRIGGER reject_quic_policy BEFORE UPDATE ON managed_effective_policy BEGIN SELECT RAISE(ABORT, 'synthetic write failure'); END")
            .execute(&pool).await?;
        desired["quic"]["max_conns"] = 3.into();
        let failed = runtime.apply_settings(&desired).await;
        assert_eq!(
            failed.code,
            Some(crate::managed_policy::FailureCode::StorageFailure)
        );
        assert_eq!(running.policy.inner.current().limits.max_conns, 2);
        assert_eq!(shared.read().expect("policy lock").max_conns, 2);
        assert_eq!(
            *nsp_db::SettingsRepo::new(&pool)
                .effective_managed_policy()
                .await?
                .unwrap()
                .quic()
                .max_conns(),
            2
        );
        sqlx::query("DROP TRIGGER reject_quic_policy")
            .execute(&pool)
            .await?;
        let invalid_policies = [
            ObfuscationConfig {
                max_conns: 0,
                ..enabled.clone()
            },
            ObfuscationConfig {
                idle_timeout_secs: 0,
                ..enabled.clone()
            },
            ObfuscationConfig {
                max_streams_per_conn: 0,
                ..enabled.clone()
            },
            ObfuscationConfig {
                hello_rate_per_ip_per_min: 0,
                ..enabled.clone()
            },
            ObfuscationConfig {
                hello_rate_global_per_min: 1,
                ..enabled.clone()
            },
            ObfuscationConfig {
                listen: "127.0.0.1:51820".parse()?,
                ..enabled.clone()
            },
            ObfuscationConfig {
                upstream: "192.0.2.1:51820".parse()?,
                ..enabled.clone()
            },
        ];
        for invalid in invalid_policies {
            assert!(running.policy.apply(invalid).await.is_err());
            assert_eq!(shared.read().expect("policy lock").max_conns, 2);
            assert_eq!(running.policy.inner.current().limits.max_conns, 2);
        }
        running
            .policy
            .apply(ObfuscationConfig {
                enabled: false,
                ..enabled
            })
            .await?;
        running.cancel.cancel();
        running.handle.await?;
        pool.close().await;

        let reopened = nsp_db::open(&db_path).await?;
        let mut restarted = nsp_core::config::ProxyConfig::default();
        restarted.obfuscation.listen = listen;
        restarted.http.domain = Some("host.example".into());
        restarted.wireguard.subnet = "10.66.66.0/24".into();
        crate::managed_policy::hydrate(&reopened, &mut restarted).await?;
        assert!(restarted.http.domain.is_none());
        assert!(restarted.wireguard.subnet.is_empty());
        let shared = Arc::new(RwLock::new(restarted.obfuscation.clone()));
        let (_sender, bridge_reap) = mpsc::channel(8);
        let restarted_gateway = spawn_obfuscation_gateway(Some(ObfuscationGateway {
            config: restarted.obfuscation,
            policy: shared.clone(),
            wireguard_port: 51820,
            tls_quic: cert,
            psk_resolver: Arc::new(SqlitePskResolver::new(
                reopened.clone(),
                Arc::new(MasterKey::generate()),
            )),
            bridge_reap,
        }))
        .await?
        .expect("restarted gateway");
        assert!(shared.read().expect("policy lock").enabled);
        assert_eq!(restarted_gateway.policy.inner.current().limits.max_conns, 2);
        restarted_gateway.cancel.cancel();
        restarted_gateway.handle.await?;
        reopened.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn enabling_after_startup_keeps_certificate_pin_in_tunnel_status() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("gateway.db");
        let pool = nsp_db::open(&db_path).await?;
        let master_key = Arc::new(MasterKey::generate());
        let wg_config = WireguardConfig::default();
        let wg = WgDriver::new_with_max_peers_per_user(
            WgConfig::from_core(&wg_config, Some("localhost".to_owned()))?,
            pool.clone(),
            master_key.clone(),
            wg_config.max_peers_per_user,
            None,
        );
        let tls = crate::tls::build(
            &HttpConfig::default(),
            &TlsConfig {
                enabled: true,
                ..Default::default()
            },
        )
        .await?;
        let expected_pin = tls.pin.clone().expect("self-signed QUIC certificate pin");
        let expected_source = tls.cert_source.as_str().to_owned();
        publish_quic_certificate_metadata(
            &wg,
            tls.tls_quic.as_ref(),
            tls.cert_source.as_str(),
            tls.pin.clone(),
        )
        .await;
        let listen = std::net::UdpSocket::bind("127.0.0.1:0")?.local_addr()?;
        let initial = ObfuscationConfig {
            enabled: false,
            listen,
            ..Default::default()
        };
        let shared = Arc::new(RwLock::new(initial.clone()));
        let (_reap_tx, bridge_reap) = mpsc::channel(8);
        let gateway = ObfuscationGateway {
            config: initial.clone(),
            policy: shared,
            wireguard_port: wg_config.port,
            tls_quic: tls.tls_quic.expect("QUIC TLS configuration"),
            psk_resolver: Arc::new(SqlitePskResolver::new(pool, master_key)),
            bridge_reap,
        };
        let running = spawn_obfuscation_gateway(Some(gateway))
            .await?
            .expect("configured gateway");
        running
            .policy
            .apply(ObfuscationConfig {
                enabled: true,
                ..initial
            })
            .await?;
        let status = wg.tunnel_status().await;
        running.cancel.cancel();
        running.handle.await?;
        assert_eq!(status.pin.as_deref(), Some(expected_pin.as_str()));
        assert_eq!(status.cert_source, expected_source);
        Ok(())
    }
}
