//! newv WireGuard push and Outline pull node contracts.

mod common;
mod metrics;
mod ol;
mod push;
#[cfg(test)]
mod test_support;
mod wg;

pub(crate) use push::source_allowed;

use dns_driver::DnsDriver;
use nsp_core::{
    config::{NewvMode, ProxyConfig},
    ReconcilerHandle,
};
use nsp_db::Pool;
use nsp_ss_driver::SsDriver;
use nsp_wg_driver::{upstream::UpstreamTunnel, WgDriver};
use std::sync::Arc;
use tokio::task::JoinHandle;

pub async fn spawn(
    config: &ProxyConfig,
    pool: Pool,
    wg: Option<WgDriver>,
    ss: Option<SsDriver>,
    dns: Option<Arc<DnsDriver>>,
    upstream: Option<Arc<UpstreamTunnel>>,
    reconciler: Option<ReconcilerHandle>,
) -> anyhow::Result<Vec<JoinHandle<()>>> {
    if !config.newv.enabled {
        return Ok(Vec::new());
    }
    match config.newv.mode {
        NewvMode::Wg => {
            wg::spawn(
                config,
                pool,
                wg.ok_or_else(|| anyhow::anyhow!("newv wg driver missing"))?,
                dns,
                reconciler,
            )
            .await
        }
        NewvMode::Ol => ol::spawn(
            config,
            pool,
            ss.ok_or_else(|| anyhow::anyhow!("newv ss driver missing"))?,
            dns,
            upstream,
        ),
    }
}
