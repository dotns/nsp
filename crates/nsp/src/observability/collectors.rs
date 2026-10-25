//! Background collectors that refresh gauges which cannot be updated from
//! the critical path (e.g. peer stats only available via `WgDriver::list_peers`).
//!
//! A single tokio task polls every `refresh` and writes into the global
//! `metrics` recorder. The task terminates when the pool / driver handles
//! are dropped.

use std::{sync::Arc, time::Duration};

use nsp_db::Pool;
use nsp_ss_driver::SsDriver;
use nsp_wg_driver::{
    upstream::{UpstreamStatus, UpstreamTunnel},
    WgDriver,
};
use tokio::task::JoinHandle;

use super::{
    METRIC_DB_POOL_IDLE, METRIC_DB_POOL_SIZE, METRIC_SS_RELOAD, METRIC_UPSTREAM_HANDSHAKE_AGE,
    METRIC_UPSTREAM_RX, METRIC_UPSTREAM_TX, METRIC_UPSTREAM_UP, METRIC_WG_LAST_HANDSHAKE_AGE,
    METRIC_WG_PEERS, METRIC_WG_QUIC_ACTIVE_SLOTS, METRIC_WG_RX_BYTES, METRIC_WG_TX_BYTES,
};

pub fn spawn_refresher(
    refresh: Duration,
    pool: Pool,
    ss: Option<SsDriver>,
    wg: Option<WgDriver>,
    upstream: Option<Arc<UpstreamTunnel>>,
    obfuscation_enabled: bool,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        // Pre-tick once so the first scrape right after startup is populated.
        refresh_once(
            &pool,
            ss.as_ref(),
            wg.as_ref(),
            upstream.as_deref(),
            obfuscation_enabled,
        )
        .await;
        let mut interval = tokio::time::interval(refresh);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip the first (immediate) tick — we already refreshed above.
        interval.tick().await;
        loop {
            interval.tick().await;
            refresh_once(
                &pool,
                ss.as_ref(),
                wg.as_ref(),
                upstream.as_deref(),
                obfuscation_enabled,
            )
            .await;
        }
    })
}

async fn refresh_once(
    pool: &Pool,
    ss: Option<&SsDriver>,
    wg: Option<&WgDriver>,
    upstream: Option<&UpstreamTunnel>,
    obfuscation_enabled: bool,
) {
    let size = pool.size() as f64;
    let idle = pool.num_idle() as f64;
    metrics::gauge!(METRIC_DB_POOL_SIZE).set(size);
    metrics::gauge!(METRIC_DB_POOL_IDLE).set(idle);

    if let Some(ss) = ss {
        let s = ss.status().await;
        metrics::counter!(METRIC_SS_RELOAD).absolute(s.reload_count);
    }

    if let Some(wg) = wg {
        refresh_wg(wg).await;
    }

    if let Some(upstream) = upstream {
        let status = match upstream.status().await {
            Ok(status) => status,
            Err(err) => {
                tracing::debug!(%err, "upstream status unavailable");
                UpstreamStatus::default()
            }
        };
        refresh_upstream_status(upstream.interface(), &status);
    }

    if obfuscation_enabled {
        if let Ok(count) = nsp_db::WgRepo::new(pool).count_tunnel_enabled().await {
            metrics::gauge!(METRIC_WG_QUIC_ACTIVE_SLOTS).set(count as f64);
        }
    }
}

fn refresh_upstream_status(iface: &str, status: &UpstreamStatus) {
    let labels = [("iface", iface.to_owned())];
    let healthy = status.up
        && status
            .last_handshake
            .is_some_and(|age| age < Duration::from_secs(180));
    metrics::gauge!(METRIC_UPSTREAM_UP, &labels).set(if healthy { 1.0 } else { 0.0 });
    metrics::gauge!(METRIC_UPSTREAM_HANDSHAKE_AGE, &labels).set(
        status
            .last_handshake
            .map_or(f64::INFINITY, |age| age.as_secs_f64()),
    );
    metrics::counter!(METRIC_UPSTREAM_RX, &labels).absolute(status.rx_bytes);
    metrics::counter!(METRIC_UPSTREAM_TX, &labels).absolute(status.tx_bytes);
}

async fn refresh_wg(wg: &WgDriver) {
    match wg.list_peers().await {
        Ok(peers) => {
            metrics::gauge!(METRIC_WG_PEERS).set(peers.len() as f64);
            for peer in &peers {
                let labels = [
                    ("peer", peer.id.clone()),
                    ("name", peer.name.clone().unwrap_or_else(|| peer.id.clone())),
                ];
                metrics::counter!(METRIC_WG_RX_BYTES, &labels).absolute(peer.rx_bytes);
                metrics::counter!(METRIC_WG_TX_BYTES, &labels).absolute(peer.tx_bytes);
                if let Some(age) = peer.last_handshake_secs {
                    metrics::gauge!(METRIC_WG_LAST_HANDSHAKE_AGE, &labels).set(age as f64);
                }
            }
        }
        Err(err) => {
            tracing::debug!(?err, "wg list_peers failed while refreshing metrics");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use metrics_exporter_prometheus::PrometheusBuilder;

    #[test]
    fn upstream_collector_emits_status_and_clears_stale_health() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let _local = metrics::set_default_local_recorder(&recorder);
        let mut status = nsp_wg_driver::upstream::UpstreamStatus {
            up: true,
            last_handshake: Some(Duration::from_secs(12)),
            rx_bytes: 123,
            tx_bytes: 456,
            endpoint: None,
        };
        refresh_upstream_status("btun0", &status);
        let rendered = handle.render();
        for line in [
            "nsp_upstream_up{iface=\"btun0\"} 1",
            "nsp_upstream_last_handshake_age_seconds{iface=\"btun0\"} 12",
            "nsp_upstream_rx_bytes_total{iface=\"btun0\"} 123",
            "nsp_upstream_tx_bytes_total{iface=\"btun0\"} 456",
        ] {
            assert!(rendered.contains(line), "{rendered}");
        }
        for (up, age, expected) in [(true, 179, 1), (true, 180, 0), (false, 12, 0)] {
            status.up = up;
            status.last_handshake = Some(Duration::from_secs(age));
            refresh_upstream_status("btun0", &status);
            assert!(handle
                .render()
                .contains(&format!("nsp_upstream_up{{iface=\"btun0\"}} {expected}")));
        }
        status.last_handshake = None;
        refresh_upstream_status("btun0", &status);
        assert!(handle
            .render()
            .contains("nsp_upstream_up{iface=\"btun0\"} 0"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn disabled_obfuscation_does_not_emit_active_slots_metric() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let _local = metrics::set_default_local_recorder(&recorder);
        super::super::describe_all(false);

        let dir = tempfile::tempdir().expect("temp dir");
        let pool = nsp_db::open(&dir.path().join("test.db"))
            .await
            .expect("open db");
        refresh_once(&pool, None, None, None, false).await;

        let rendered = handle.render();
        assert!(!rendered.contains(METRIC_WG_QUIC_ACTIVE_SLOTS));
    }
}
