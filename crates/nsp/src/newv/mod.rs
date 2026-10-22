//! newv node contract: lets an nsp instance stand in for a newv WireGuard
//! container driven by the newv central backend. This part sends the two
//! reports the backend expects; see `docs/newv.md`.

mod report;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dns_driver::DnsDriver;
use nsp_core::config::ProxyConfig;
use nsp_wg_driver::WgDriver;
use secrecy::SecretString;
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

/// Start the report loop when `newv.enabled` is set and at least one
/// report URL is configured. The configuration was validated at load.
pub fn spawn(
    config: &ProxyConfig,
    wg: WgDriver,
    dns: Option<Arc<DnsDriver>>,
) -> anyhow::Result<Option<JoinHandle<()>>> {
    let newv = &config.newv;
    if !newv.enabled || (newv.report_url.is_none() && newv.line_api_url.is_none()) {
        return Ok(None);
    }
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
    Ok(Some(tokio::spawn(async move { reporter.run().await })))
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
