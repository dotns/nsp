//! newv node contract: lets an nsp instance stand in for a newv WireGuard
//! container driven by the newv central backend. It accepts the backend's
//! peer pushes, sends the two reports the backend expects, optionally serves
//! WireGuard exporter compatible metrics, and deletes the users it created
//! once they expire; see `docs/newv.md`.

mod metrics;
mod push;
mod report;
#[cfg(test)]
mod test_support;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use axum::Router;
use dns_driver::DnsDriver;
use nsp_core::config::ProxyConfig;
use nsp_core::ReconcilerHandle;
use nsp_db::Pool;
use nsp_wg_driver::WgDriver;
use secrecy::SecretString;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use report::{LineStatus, TxRate, LINE_INTERVAL, ONLINE_EVERY};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const NET_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);

struct Reporter {
    client: reqwest::Client,
    route_id: String,
    report_url: Option<String>,
    line: Option<(String, SecretString)>,
    dns_probe_name: String,
    net_probes: Vec<String>,
    wg: WgDriver,
    dns: Option<Arc<DnsDriver>>,
    tx: TxRate,
}

const SWEEP_INTERVAL: Duration = Duration::from_secs(600);

/// Start the module when `newv.enabled` is set: the push listener, the
/// expiry sweep, the reports when a report URL is configured, and the
/// metrics listener when `metrics_listen` is set. The configuration was
/// validated at load.
pub async fn spawn(
    config: &ProxyConfig,
    pool: Pool,
    wg: WgDriver,
    dns: Option<Arc<DnsDriver>>,
    reconciler: Option<ReconcilerHandle>,
) -> anyhow::Result<Vec<JoinHandle<()>>> {
    let newv = &config.newv;
    if !newv.enabled {
        return Ok(Vec::new());
    }
    let verify_key = newv
        .verify_key
        .clone()
        .ok_or_else(|| anyhow::anyhow!("newv.enabled requires newv.verify_key"))?;
    match push::align_rates(&pool, &wg, newv.peer_rate_kbps).await {
        Ok(0) => {}
        Ok(changed) => tracing::info!(
            changed,
            rate_kbps = newv.peer_rate_kbps,
            "newv: aligned peer rates"
        ),
        Err(err) => tracing::warn!(error = %err, "newv: aligning peer rates failed"),
    }
    let mut tasks = Vec::new();

    let state = Arc::new(push::PushState::new(
        pool.clone(),
        wg.clone(),
        verify_key,
        newv.allow_from.clone(),
        newv.peer_rate_kbps,
        reconciler.clone(),
    ));
    tasks.push(serve(newv.listen, push::router(state), "newv push").await?);

    if let Some(addr) = newv.metrics_listen {
        let app = metrics::router(wg.clone(), newv.metrics_allow_from.clone());
        tasks.push(serve(addr, app, "newv metrics").await?);
    }

    tasks.push(tokio::spawn(async move {
        loop {
            tokio::time::sleep(SWEEP_INTERVAL).await;
            match push::sweep_expired(&pool, chrono::Utc::now().timestamp()).await {
                Ok(0) => {}
                Ok(deleted) => {
                    tracing::info!(deleted, "newv: deleted expired users");
                    if let Some(reconciler) = &reconciler {
                        reconciler.notify();
                    }
                }
                Err(err) => tracing::warn!(%err, "newv: expiry sweep failed"),
            }
        }
    }));

    if newv.report_url.is_some() || newv.line_api_url.is_some() {
        tasks.push(spawn_reports(config, wg, dns)?);
    }
    Ok(tasks)
}

async fn serve(
    addr: SocketAddr,
    app: Router,
    what: &'static str,
) -> anyhow::Result<JoinHandle<()>> {
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind {what} listener on {addr}"))?;
    tracing::info!(%addr, "{what} listener started");
    Ok(tokio::spawn(async move {
        let app = app.into_make_service_with_connect_info::<SocketAddr>();
        if let Err(err) = axum::serve(listener, app).await {
            tracing::error!(%err, "{what} listener stopped");
        }
    }))
}

fn spawn_reports(
    config: &ProxyConfig,
    wg: WgDriver,
    dns: Option<Arc<DnsDriver>>,
) -> anyhow::Result<JoinHandle<()>> {
    let newv = &config.newv;
    let route_id = config
        .newv_route_id()
        .ok_or_else(|| anyhow::anyhow!("newv reports need newv.route_id or http.domain"))?;
    let line = match (&newv.line_api_url, &newv.line_api_key) {
        (Some(url), Some(key)) => Some((url.clone(), key.clone())),
        (None, _) => None,
        (Some(_), None) => anyhow::bail!("newv.line_api_url requires newv.line_api_key"),
    };
    let client = reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .build()?;
    let mut reporter = Reporter {
        client,
        route_id,
        report_url: newv.report_url.clone(),
        line,
        dns_probe_name: newv.dns_probe_name.clone(),
        net_probes: newv.net_probes.clone(),
        wg,
        dns,
        tx: TxRate::default(),
    };
    tracing::info!(route_id = %reporter.route_id, "newv reports enabled");
    Ok(tokio::spawn(async move { reporter.run().await }))
}

impl Reporter {
    async fn run(&mut self) {
        // Prime the transmit counter so the first line report has a rate.
        self.bandwidth();
        let mut ticks: u32 = 0;
        loop {
            tokio::time::sleep(LINE_INTERVAL).await;
            ticks = ticks.wrapping_add(1);
            let online = self.online().await;
            let bandwidth = self.bandwidth();
            if let Some((url, key)) = &self.line {
                let status = LineStatus {
                    endpoint: self.route_id.clone(),
                    check_status: self.check_status().await,
                    now_num: online,
                    bandwidth,
                    load: load(),
                };
                if let Err(err) = report::send_line(&self.client, url, key, &status).await {
                    tracing::warn!(%err, "newv: line status report failed");
                }
            }
            if ticks.is_multiple_of(ONLINE_EVERY) {
                if let Some(url) = &self.report_url {
                    if let Err(err) =
                        report::send_online(&self.client, url, &self.route_id, online).await
                    {
                        tracing::warn!(%err, "newv: online report failed");
                    }
                }
            }
        }
    }

    async fn online(&self) -> u64 {
        match self.wg.list_peers().await {
            Ok(peers) => report::online_count(peers.iter().map(|peer| peer.last_handshake_secs)),
            Err(err) => {
                tracing::warn!(%err, "newv: listing WireGuard peers failed");
                0
            }
        }
    }

    async fn check_status(&self) -> u8 {
        let dns_ok = match self.dns_server().await {
            Some(server) => {
                Some(report::dns_probe(server, &self.dns_probe_name, DNS_PROBE_TIMEOUT).await)
            }
            None => None,
        };
        let network_ok = report::net_probe(&self.client, &self.net_probes, NET_PROBE_TIMEOUT).await;
        report::check_status(self.wg.is_running().await, dns_ok, network_ok)
    }

    /// UDP address of the local DNS forwarder, if one is listening. An
    /// unspecified bind address is reached through loopback.
    async fn dns_server(&self) -> Option<SocketAddr> {
        let dns = self.dns.as_ref()?;
        let mut addr = dns.listener_addresses().await.first()?.udp;
        match addr.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => addr.set_ip(Ipv4Addr::LOCALHOST.into()),
            IpAddr::V6(ip) if ip.is_unspecified() => addr.set_ip(Ipv6Addr::LOCALHOST.into()),
            _ => {}
        }
        Some(addr)
    }

    fn bandwidth(&mut self) -> f64 {
        let path = format!("/sys/class/net/{}/statistics/tx_bytes", self.wg.interface());
        match std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
        {
            Some(bytes) => self.tx.sample(Instant::now(), bytes),
            None => 0.0,
        }
    }
}

fn load() -> f64 {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| report::parse_loadavg(&s))
        .unwrap_or(0.0)
}
