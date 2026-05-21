//! Axum server with graceful-shutdown on SIGINT/SIGTERM.

use std::{net::SocketAddr, sync::Arc};

use axum::Router;
use axum_server::Handle;
use nsp_core::config::{ObfuscationConfig, ObfuscationMode, WireguardConfig};
use nsp_core::driver::Driver;
use nsp_db::Pool;
use nsp_proxy_driver::ProxyDriver;
use nsp_quic_tun::{HelloRateLimits, ModeOverride, ServerArgs, TunnelLimits};
use nsp_split_driver::SplitDriver;
use nsp_ss_driver::SsDriver;
use nsp_wg_driver::{SqlitePskResolver, WgDriver};
use tokio::signal;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::tls::Acceptor;

pub struct ObfuscationGateway {
    pub config: ObfuscationConfig,
    pub tls_quic: Arc<rustls::ServerConfig>,
    pub psk_resolver: Arc<SqlitePskResolver>,
    pub bridge_reap: mpsc::Receiver<nsp_quic_tun::BridgeReap>,
}

struct RunningObfuscationGateway {
    cancel: CancellationToken,
    handle: JoinHandle<()>,
}

pub fn validate_obfuscation_config(
    obfuscation: &ObfuscationConfig,
    wireguard: &WireguardConfig,
) -> anyhow::Result<()> {
    if !obfuscation.enabled {
        return Ok(());
    }
    if obfuscation.listen.port() == wireguard.port {
        anyhow::bail!(
            "obfuscation.listen port must differ from wireguard.port (both are {})",
            wireguard.port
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
    pool: Pool,
    ss: Option<SsDriver>,
    split: Option<Arc<SplitDriver>>,
    wg: Option<WgDriver>,
    proxy: Option<ProxyDriver>,
    obfuscation: Option<ObfuscationGateway>,
) -> anyhow::Result<()> {
    let handle = Handle::new();
    let obfuscation = spawn_obfuscation_gateway(obfuscation).await?;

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

    shutdown_runtime(pool, ss, split, wg, proxy, obfuscation).await;
    result
}

/// Headless variant: no HTTP listener. Block until SIGINT/SIGTERM
/// and then run the same driver/pool teardown as [`serve`] so the
/// process exits cleanly. Used when `security.api = "disabled"`
/// — the operator administers the node exclusively through the
/// reverse-API control center, so the local admin port isn't even
/// bound (one less attack surface).
pub async fn wait_for_shutdown_signal(
    pool: Pool,
    ss: Option<SsDriver>,
    split: Option<Arc<SplitDriver>>,
    wg: Option<WgDriver>,
    proxy: Option<ProxyDriver>,
    obfuscation: Option<ObfuscationGateway>,
) -> anyhow::Result<()> {
    let obfuscation = spawn_obfuscation_gateway(obfuscation).await?;
    if let Err(err) = wait_for_signal().await {
        tracing::error!(?err, "signal listener failed");
    } else {
        tracing::info!("shutdown signal received; tearing down headless node");
    }
    shutdown_runtime(pool, ss, split, wg, proxy, obfuscation).await;
    Ok(())
}

async fn spawn_obfuscation_gateway(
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
    } = server;
    let handle = tokio::spawn(async move {
        match server_handle.await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => tracing::error!(error = %err, "QUIC WG gateway stopped"),
            Err(err) => tracing::error!(error = %err, "QUIC WG gateway task join failed"),
        }
    });
    Ok(Some(RunningObfuscationGateway { cancel, handle }))
}

fn mode_override(mode: ObfuscationMode) -> ModeOverride {
    match mode {
        ObfuscationMode::Auto => ModeOverride::Auto,
        ObfuscationMode::Datagram => ModeOverride::ForceDatagram,
        ObfuscationMode::Stream => ModeOverride::ForceStream,
    }
}

async fn shutdown_runtime(
    pool: Pool,
    ss: Option<SsDriver>,
    split: Option<Arc<SplitDriver>>,
    wg: Option<WgDriver>,
    proxy: Option<ProxyDriver>,
    obfuscation: Option<RunningObfuscationGateway>,
) {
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
