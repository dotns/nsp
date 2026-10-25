use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use dns_driver::DnsDriver;
use nsp_core::config::NewvConfig;
use nsp_db::{Pool, SsRepo, SsTrafficRepo};
use nsp_ss_driver::SsDriver;
use nsp_wg_driver::upstream::UpstreamTunnel;
use serde::Serialize;

use super::api::Api;
use crate::newv::common::{self, LineStatus, TxRate};

type Totals = BTreeMap<String, (u64, u64)>;

#[derive(Debug, Serialize)]
pub(super) struct Delta {
    pub transmit: u64,
    pub receive: u64,
}

#[derive(Default)]
pub(super) struct Traffic {
    previous: Option<Totals>,
}

impl Traffic {
    pub fn deltas(&self, totals: &Totals) -> BTreeMap<String, Delta> {
        let Some(previous) = &self.previous else {
            return BTreeMap::new();
        };
        totals
            .iter()
            .filter_map(|(id, &(rx, tx))| {
                let (old_rx, old_tx) = previous.get(id).copied().unwrap_or_default();
                let delta = Delta {
                    receive: rx.checked_sub(old_rx).unwrap_or(rx),
                    transmit: tx.checked_sub(old_tx).unwrap_or(tx),
                };
                (delta.receive > 0 || delta.transmit > 0).then(|| (id.clone(), delta))
            })
            .collect()
    }

    pub fn commit(&mut self, totals: Totals) {
        self.previous = Some(totals);
    }
}

pub(super) struct Reporter {
    api: Api,
    cfg: NewvConfig,
    pool: Pool,
    ss: SsDriver,
    dns: Option<Arc<DnsDriver>>,
    upstream: Option<Arc<UpstreamTunnel>>,
    traffic: Traffic,
    tx: TxRate,
    tx_interface: Option<String>,
}

impl Reporter {
    pub fn new(
        api: Api,
        cfg: NewvConfig,
        pool: Pool,
        ss: SsDriver,
        dns: Option<Arc<DnsDriver>>,
        upstream: Option<Arc<UpstreamTunnel>>,
    ) -> Self {
        Self {
            api,
            cfg,
            pool,
            ss,
            dns,
            upstream,
            traffic: Traffic::default(),
            tx: TxRate::default(),
            tx_interface: None,
        }
    }

    pub async fn run(mut self) {
        self.bandwidth().await;
        let start = tokio::time::Instant::now();
        let mut line =
            tokio::time::interval_at(start + Duration::from_secs(10), Duration::from_secs(10));
        let mut report =
            tokio::time::interval_at(start + Duration::from_secs(120), Duration::from_secs(120));
        line.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        report.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = line.tick() => {
                    if let Err(err) = self.line().await { tracing::warn!(%err, "newv OL: line report failed"); }
                }
                _ = report.tick() => {
                    if let Err(err) = self.traffic().await { tracing::warn!(%err, "newv OL: traffic report failed"); }
                    let result = async {
                        self.api.online(&self.online().await?).await?;
                        Ok::<_,anyhow::Error>(())
                    }.await;
                    if let Err(err) = result { tracing::warn!(%err, "newv OL: online report failed"); }
                }
            }
        }
    }

    async fn online(&self) -> anyhow::Result<Vec<(String, IpAddr, u16)>> {
        let users: BTreeMap<_, _> = SsRepo::new(&self.pool)
            .list_users()
            .await?
            .into_iter()
            .filter(|u| u.id.starts_with("newvol-"))
            .map(|u| (u.id, u.port))
            .collect();
        Ok(self
            .ss
            .client_activity(Duration::from_secs(120))
            .into_iter()
            .filter(|(id, port, _, _)| users.get(id) == Some(&Some(*port)))
            .filter_map(|(id, port, ip, _)| {
                id.strip_prefix("newvol-")
                    .map(|id| (id.to_owned(), ip, port))
            })
            .collect())
    }

    async fn line(&mut self) -> anyhow::Result<()> {
        let online = self.online().await?;
        let now_num = online
            .iter()
            .map(|(id, ip, _)| (id, ip))
            .collect::<BTreeSet<_>>()
            .len() as u64;
        let dns = match self.cfg_dns_server().await {
            Some(addr) => Some(
                common::dns_probe(addr, &self.cfg.dns_probe_name, Duration::from_secs(2)).await,
            ),
            None => None,
        };
        let network = common::net_probe(
            &self.api.client,
            &self.cfg.net_probes,
            Duration::from_millis(1500),
        )
        .await;
        let mut check_status = common::check_status(self.ss.is_running().await, dns, network);
        if let Some(upstream) = &self.upstream {
            if !upstream.status().await.is_ok_and(|status| status.healthy()) {
                check_status |= 4;
            }
        }
        let status = LineStatus {
            endpoint: self.api.endpoint.clone(),
            check_status,
            now_num,
            bandwidth: self.bandwidth().await,
            load: common::load(std::thread::available_parallelism().map_or(1, usize::from)),
        };
        self.api.line(&status).await?;
        Ok(())
    }

    async fn cfg_dns_server(&self) -> Option<std::net::SocketAddr> {
        common::dns_server(self.dns.as_deref()).await
    }

    async fn traffic(&mut self) -> anyhow::Result<()> {
        let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM users WHERE id GLOB 'newvol-*'")
            .fetch_all(&self.pool)
            .await?;
        let mut totals = Totals::new();
        for id in ids {
            let total = SsTrafficRepo::new(&self.pool).get(&id).await?;
            let bytes = total.map_or((0, 0), |t| (t.total_rx_bytes, t.total_tx_bytes));
            totals.insert(id["newvol-".len()..].to_owned(), bytes);
        }
        if self.traffic.previous.is_some() {
            self.api.traffic(&self.traffic.deltas(&totals)).await?;
        }
        self.traffic.commit(totals);
        Ok(())
    }

    async fn bandwidth(&mut self) -> f64 {
        let interface = if self.cfg.ol.bandwidth_interface.is_empty() {
            tokio::fs::read_to_string("/proc/net/route")
                .await
                .ok()
                .and_then(|text| {
                    text.lines()
                        .skip(1)
                        .filter_map(|line| {
                            let cols: Vec<_> = line.split_whitespace().collect();
                            (cols.get(1) == Some(&"00000000") && cols.get(7) == Some(&"00000000"))
                                .then(|| {
                                Some((cols.get(6)?.parse::<u32>().ok()?, cols.first()?.to_string()))
                            })?
                        })
                        .min_by_key(|(metric, _)| *metric)
                        .map(|(_, iface)| iface)
                })
        } else {
            Some(self.cfg.ol.bandwidth_interface.clone())
        };
        if interface != self.tx_interface {
            self.tx = TxRate::default();
            self.tx_interface = interface.clone();
        }
        let Some(interface) = interface else {
            return 0.0;
        };
        let path = format!("/sys/class/net/{interface}/statistics/tx_bytes");
        match tokio::fs::read_to_string(path)
            .await
            .ok()
            .and_then(|s| s.trim().parse().ok())
        {
            Some(bytes) => self.tx.sample(Instant::now(), bytes),
            None => 0.0,
        }
    }
}
