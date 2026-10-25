pub(super) mod api;
pub(super) mod report;
pub(super) mod sync;

use dns_driver::DnsDriver;
use nsp_core::config::ProxyConfig;
use nsp_db::Pool;
use nsp_ss_driver::SsDriver;
use nsp_wg_driver::upstream::UpstreamTunnel;
use std::{sync::Arc, time::Duration};
use tokio::task::JoinHandle;

pub(super) fn spawn(
    config: &ProxyConfig,
    pool: Pool,
    ss: SsDriver,
    dns: Option<Arc<DnsDriver>>,
    upstream: Option<Arc<UpstreamTunnel>>,
) -> anyhow::Result<Vec<JoinHandle<()>>> {
    let cfg = config.newv.clone();
    let api = api::Api::new(
        cfg.ol.api_url.clone(),
        cfg.line_api_key
            .clone()
            .ok_or_else(|| anyhow::anyhow!("missing OL line_api_key"))?,
        cfg.route_id
            .clone()
            .ok_or_else(|| anyhow::anyhow!("missing OL route_id"))?,
    )?;
    let reporter = report::Reporter::new(
        api.clone(),
        cfg.clone(),
        pool.clone(),
        ss.clone(),
        dns,
        upstream,
    );
    let reports = tokio::spawn(reporter.run());
    let sync = tokio::spawn(async move {
        let mut pull = tokio::time::interval(Duration::from_secs(cfg.ol.sync_interval_secs));
        let mut sweep = tokio::time::interval(Duration::from_secs(60));
        pull.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = pull.tick() => {
                    let result = async {
                        let specs = api
                            .node_info()
                            .await?
                            .specs(&cfg.ol, chrono::Utc::now().timestamp())?;
                        let plan = sync::plan_sync(&pool, &ss, specs).await?;
                        sync::apply_plan(&pool, &ss, plan).await
                    }.await;
                    if let Err(err) = result { tracing::warn!(%err, "newv OL: sync failed"); }
                }
                _ = sweep.tick() => {
                    if let Err(err) = sync::sweep_expired(&pool, &ss, chrono::Utc::now().timestamp()).await {
                        tracing::warn!(%err, "newv OL: expiry sweep failed");
                    }
                }
            }
        }
    });
    Ok(vec![sync, reports])
}

#[cfg(test)]
mod tests;
