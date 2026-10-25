//! Observability: Prometheus `/metrics` endpoint and background collectors.
//!
//! The [`Observability`] handle is created once at startup from
//! [`Observability::install`], which installs a global `metrics` recorder
//! backed by [`metrics_exporter_prometheus::PrometheusBuilder`]. Call
//! [`Observability::attach_route`] to mount `/metrics` on the application
//! router; the route is auth-gated — see the crate README for the wire-up.
//!
//! HTTP request counters come from [`http::track_http`], a
//! [`axum::middleware::from_fn`] layer that reads `MatchedPath` so that
//! cardinality stays bounded.
//!
//! SS / WG / DB gauges are refreshed by [`collectors::spawn_refresher`],
//! which polls the drivers every `metrics.refresh_ms`.

#![forbid(unsafe_code)]

use std::{sync::Arc, time::Duration};

use anyhow::{anyhow, Context};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use nsp_core::config::MetricsConfig;
use nsp_db::Pool;
use nsp_quic_tun::{
    AcceptResult, CloseReason, Direction, DropReason, HandshakeFailureKind, MetricsHandle,
    MetricsSink,
};
use nsp_ss_driver::SsDriver;
use nsp_wg_driver::{upstream::UpstreamTunnel, WgDriver};
use secrecy::SecretString;
use tokio::task::JoinHandle;

pub mod collectors;
pub mod http;
pub mod route;

pub use http::track_http;
pub use route::attach_metrics_route;

/// Owned handle kept alive by `run_serve` while the binary runs.
pub struct Observability {
    pub handle: PrometheusHandle,
    pub auth: MetricsAuth,
    pub refresh: Duration,
    pub enabled: bool,
    _refresher: Option<JoinHandle<()>>,
}

impl Observability {
    /// Install the Prometheus recorder globally and describe all metrics.
    ///
    /// This must be called exactly once — subsequent calls return the same
    /// `PrometheusHandle` but do not overwrite the global recorder. Gauges
    /// / counters created elsewhere (`metrics::counter!`, `metrics::gauge!`)
    /// are registered lazily against this recorder.
    pub fn install(cfg: &MetricsConfig, obfuscation_enabled: bool) -> anyhow::Result<Self> {
        let handle = PrometheusBuilder::new()
            .install_recorder()
            .context("install prometheus recorder")?;
        describe_all(obfuscation_enabled);
        Ok(Self {
            handle,
            auth: MetricsAuth::from_cfg(cfg),
            refresh: Duration::from_millis(cfg.refresh_ms.max(1_000)),
            enabled: cfg.enabled,
            _refresher: None,
        })
    }

    /// Spawn the background gauge refresher. Idempotent: calling twice is a
    /// bug and returns an error rather than stacking tasks.
    pub fn spawn_refresher(
        &mut self,
        pool: Pool,
        ss: Option<SsDriver>,
        wg: Option<WgDriver>,
        upstream: Option<Arc<UpstreamTunnel>>,
        obfuscation_enabled: bool,
    ) -> anyhow::Result<()> {
        if self._refresher.is_some() {
            return Err(anyhow!("metrics refresher already running"));
        }
        let handle =
            collectors::spawn_refresher(self.refresh, pool, ss, wg, upstream, obfuscation_enabled);
        self._refresher = Some(handle);
        Ok(())
    }
}

/// How `/metrics` authenticates callers.
#[derive(Clone)]
pub enum MetricsAuth {
    /// Fall through to the admin JWT middleware (default).
    AdminJwt,
    /// Accept only requests whose `Authorization: Bearer` header matches.
    Bearer(Arc<SecretString>),
}

impl MetricsAuth {
    fn from_cfg(cfg: &MetricsConfig) -> Self {
        match cfg.bearer_token.clone() {
            Some(tok) => Self::Bearer(Arc::new(tok)),
            None => Self::AdminJwt,
        }
    }
}

pub const METRIC_UPSTREAM_UP: &str = "nsp_upstream_up";
pub const METRIC_UPSTREAM_HANDSHAKE_AGE: &str = "nsp_upstream_last_handshake_age_seconds";
pub const METRIC_UPSTREAM_RX: &str = "nsp_upstream_rx_bytes_total";
pub const METRIC_UPSTREAM_TX: &str = "nsp_upstream_tx_bytes_total";

/// Register all static metric descriptions. Must be called after the
/// recorder is installed.
fn describe_all(obfuscation_enabled: bool) {
    use metrics::{describe_counter, describe_gauge, Unit};

    describe_gauge!(
        METRIC_UPSTREAM_UP,
        Unit::Count,
        "Upstream link has a handshake younger than 180 seconds."
    );
    describe_gauge!(
        METRIC_UPSTREAM_HANDSHAKE_AGE,
        Unit::Seconds,
        "Age of the upstream handshake; infinity when unknown."
    );
    describe_counter!(METRIC_UPSTREAM_RX, Unit::Bytes, "Upstream received bytes.");
    describe_counter!(
        METRIC_UPSTREAM_TX,
        Unit::Bytes,
        "Upstream transmitted bytes."
    );
    describe_counter!(
        METRIC_HTTP_REQUESTS,
        Unit::Count,
        "HTTP requests processed, labeled by method / status / route."
    );
    describe_counter!(
        METRIC_SS_RELOAD,
        Unit::Count,
        "Number of times the Shadowsocks driver swapped its user set."
    );
    describe_gauge!(
        METRIC_SS_ACTIVE_USERS,
        Unit::Count,
        "Number of SS-enabled users currently bound to each per-port slot."
    );
    describe_gauge!(
        METRIC_WG_PEERS,
        Unit::Count,
        "Total WireGuard peers known to the driver."
    );
    describe_counter!(
        METRIC_WG_RX_BYTES,
        Unit::Bytes,
        "WireGuard peer RX bytes (aggregate since driver start)."
    );
    describe_counter!(
        METRIC_WG_TX_BYTES,
        Unit::Bytes,
        "WireGuard peer TX bytes (aggregate since driver start)."
    );
    describe_counter!(
        METRIC_PROXY_RX_BYTES,
        Unit::Bytes,
        "Bytes the SOCKS5 / HTTP CONNECT proxy returned to the client, labeled by user and kind."
    );
    describe_counter!(
        METRIC_PROXY_TX_BYTES,
        Unit::Bytes,
        "Bytes the SOCKS5 / HTTP CONNECT proxy received from the client, labeled by user and kind."
    );
    describe_counter!(
        METRIC_SS_RX_BYTES,
        Unit::Bytes,
        "Bytes the Shadowsocks server returned to the client, labeled by user and listener port."
    );
    describe_counter!(
        METRIC_SS_TX_BYTES,
        Unit::Bytes,
        "Bytes the Shadowsocks server received from the client, labeled by user and listener port."
    );
    describe_gauge!(
        METRIC_WG_LAST_HANDSHAKE_AGE,
        Unit::Seconds,
        "Seconds elapsed since each WireGuard peer's last successful handshake; absent when never seen."
    );
    describe_counter!(
        METRIC_WG_QUIC_CONNECTIONS,
        Unit::Count,
        "WireGuard QUIC obfuscation connections by result."
    );
    describe_gauge!(
        METRIC_WG_QUIC_ACTIVE_CONNECTIONS,
        Unit::Count,
        "Active WireGuard QUIC obfuscation connections."
    );
    if obfuscation_enabled {
        describe_gauge!(
            METRIC_WG_QUIC_ACTIVE_SLOTS,
            Unit::Count,
            "Enabled WireGuard QUIC obfuscation bridge slots."
        );
    }
    describe_counter!(
        METRIC_WG_QUIC_BYTES,
        Unit::Bytes,
        "WireGuard QUIC obfuscation bytes by direction."
    );
    describe_counter!(
        METRIC_WG_QUIC_DATAGRAM_DROPS,
        Unit::Count,
        "WireGuard QUIC obfuscation datagram drops by reason."
    );
    describe_counter!(
        METRIC_WG_QUIC_IDLE_CLOSES,
        Unit::Count,
        "WireGuard QUIC obfuscation idle closes."
    );
    describe_counter!(
        METRIC_WG_QUIC_HANDSHAKE_FAILURES,
        Unit::Count,
        "WireGuard QUIC obfuscation handshake failures by kind."
    );
    describe_gauge!(
        METRIC_DB_POOL_IDLE,
        Unit::Count,
        "Idle SQLite pool connections."
    );
    describe_gauge!(
        METRIC_DB_POOL_SIZE,
        Unit::Count,
        "Total SQLite pool connections (idle + busy)."
    );
    describe_counter!(
        METRIC_CONFIG_RELOAD,
        Unit::Count,
        "Number of times configuration was (re)loaded from disk/env."
    );

    // ---- control-center reverse-API metrics ----
    describe_counter!(
        METRIC_CONTROL_REQUESTS,
        Unit::Count,
        "Reverse-API requests by endpoint and outcome (ok / error)."
    );
    describe_counter!(
        METRIC_CONTROL_USERS_RECONCILED,
        Unit::Count,
        "Users mutated by the control reconciler, labeled by action."
    );
    describe_counter!(
        METRIC_CONTROL_IPTABLES_RECONCILED,
        Unit::Count,
        "Control-source iptables rules mutated by the reconciler, labeled by action."
    );
    describe_counter!(
        METRIC_CONTROL_REPORT_EVENTS,
        Unit::Count,
        "Events shipped via POST /report, labeled by code."
    );
    describe_gauge!(
        METRIC_CONTROL_LAST_SYNC_UNIX,
        Unit::Seconds,
        "Unix-second timestamp of the last successful /config request."
    );
}

// ---- metric names ----

pub const METRIC_HTTP_REQUESTS: &str = "nsp_http_requests_total";
pub const METRIC_SS_RELOAD: &str = "nsp_ss_reload_total";
pub const METRIC_WG_PEERS: &str = "nsp_wg_peers";
pub const METRIC_WG_RX_BYTES: &str = "nsp_wg_rx_bytes_total";
pub const METRIC_WG_TX_BYTES: &str = "nsp_wg_tx_bytes_total";
// Re-exported names so dashboards reference one canonical source. The
// counters themselves are emitted by `nsp-proxy-driver` and
// `nsp-ss-driver`'s traffic flusher on the data path; this module
// owns the description in the global recorder.
pub use nsp_proxy_driver::{METRIC_PROXY_RX_BYTES, METRIC_PROXY_TX_BYTES};
pub use nsp_ss_driver::{METRIC_SS_ACTIVE_USERS, METRIC_SS_RX_BYTES, METRIC_SS_TX_BYTES};
pub const METRIC_WG_LAST_HANDSHAKE_AGE: &str = "nsp_wg_last_handshake_age_seconds";
pub const METRIC_WG_QUIC_CONNECTIONS: &str = "nsp_wg_quic_connections_total";
pub const METRIC_WG_QUIC_ACTIVE_CONNECTIONS: &str = "nsp_wg_quic_active_connections";
pub const METRIC_WG_QUIC_ACTIVE_SLOTS: &str = "nsp_wg_quic_active_slots";
pub const METRIC_WG_QUIC_BYTES: &str = "nsp_wg_quic_bytes_total";
pub const METRIC_WG_QUIC_DATAGRAM_DROPS: &str = "nsp_wg_quic_datagram_drops_total";
pub const METRIC_WG_QUIC_IDLE_CLOSES: &str = "nsp_wg_quic_idle_closes_total";
pub const METRIC_WG_QUIC_HANDSHAKE_FAILURES: &str = "nsp_wg_quic_handshake_failures_total";
pub const METRIC_DB_POOL_IDLE: &str = "nsp_db_pool_idle";
pub const METRIC_DB_POOL_SIZE: &str = "nsp_db_pool_size";
pub const METRIC_CONFIG_RELOAD: &str = "nsp_config_reload_total";

// ---- control-center reverse-API ----
pub const METRIC_CONTROL_REQUESTS: &str = "nsp_control_requests_total";
pub const METRIC_CONTROL_USERS_RECONCILED: &str = "nsp_control_users_reconciled_total";
pub const METRIC_CONTROL_IPTABLES_RECONCILED: &str = "nsp_control_iptables_reconciled_total";
pub const METRIC_CONTROL_REPORT_EVENTS: &str = "nsp_control_report_events_total";
pub const METRIC_CONTROL_LAST_SYNC_UNIX: &str = "nsp_control_last_sync_unix_seconds";

pub fn quic_metrics_handle() -> MetricsHandle {
    MetricsHandle::from_sink(QuicMetrics)
}

struct QuicMetrics;

impl MetricsSink for QuicMetrics {
    fn connection_accepted(&self, result: AcceptResult) {
        metrics::counter!(
            METRIC_WG_QUIC_CONNECTIONS,
            "result" => accept_result_label(result)
        )
        .increment(1);
        if matches!(result, AcceptResult::Accepted) {
            metrics::gauge!(METRIC_WG_QUIC_ACTIVE_CONNECTIONS).increment(1.0);
        }
    }

    fn connection_closed(&self, _reason: CloseReason) {
        metrics::gauge!(METRIC_WG_QUIC_ACTIVE_CONNECTIONS).decrement(1.0);
    }

    fn bytes_total(&self, direction: Direction, n: u64) {
        metrics::counter!(
            METRIC_WG_QUIC_BYTES,
            "direction" => direction_label(direction)
        )
        .increment(n);
    }

    fn datagram_drop(&self, reason: DropReason) {
        metrics::counter!(
            METRIC_WG_QUIC_DATAGRAM_DROPS,
            "reason" => drop_reason_label(reason)
        )
        .increment(1);
    }

    fn idle_close(&self) {
        metrics::counter!(METRIC_WG_QUIC_IDLE_CLOSES).increment(1);
    }

    fn handshake_failure(&self, kind: HandshakeFailureKind) {
        metrics::counter!(
            METRIC_WG_QUIC_HANDSHAKE_FAILURES,
            "kind" => handshake_failure_label(kind)
        )
        .increment(1);
    }
}

fn accept_result_label(result: AcceptResult) -> &'static str {
    match result {
        AcceptResult::Accepted => "accepted",
        AcceptResult::DeniedAuth => "denied_auth",
        AcceptResult::DeniedBusy => "denied_busy",
        AcceptResult::DeniedRate => "denied_rate",
    }
}

fn direction_label(direction: Direction) -> &'static str {
    match direction {
        Direction::Upstream => "upstream",
        Direction::Downstream => "downstream",
    }
}

fn drop_reason_label(reason: DropReason) -> &'static str {
    match reason {
        DropReason::TooBig => "too_big",
        DropReason::BufferFull => "buffer_full",
    }
}

fn handshake_failure_label(kind: HandshakeFailureKind) -> &'static str {
    match kind {
        HandshakeFailureKind::Tls => "tls",
        HandshakeFailureKind::Psk => "psk",
        HandshakeFailureKind::Proto => "proto",
    }
}

/// Emit a `nsp_config_reload_total{source="…"}` tick. Callers: the initial
/// config load in `main.rs` and any future reload plumbing (SIGHUP, API).
pub fn note_config_reload(source: &'static str) {
    metrics::counter!(METRIC_CONFIG_RELOAD, "source" => source).increment(1);
}
