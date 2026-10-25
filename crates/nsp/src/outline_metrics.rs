//! Standalone plaintext Outline metrics, isolated from the admin registry.

use std::{net::SocketAddr, sync::Arc};

use anyhow::Context as _;
use axum::{
    extract::{ConnectInfo, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use ipnetwork::IpNetwork;
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use nsp_core::config::ShadowsocksConfig;
use nsp_ss_driver::OutlineMetrics;
use tokio::{net::TcpListener, task::JoinHandle};

#[cfg(test)]
mod tests;

pub(crate) struct Exporter {
    pub metrics: OutlineMetrics,
    handle: PrometheusHandle,
}

impl Exporter {
    pub fn new(config: &ShadowsocksConfig) -> Option<Self> {
        if !config.outline_compat {
            return None;
        }
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        Some(Self {
            metrics: OutlineMetrics::new(Arc::new(recorder)),
            handle,
        })
    }

    fn router(&self, allow_from: Vec<IpNetwork>) -> Router {
        Router::new()
            .route("/metrics", get(scrape))
            .with_state(ExportState {
                handle: self.handle.clone(),
                allow_from,
            })
    }

    pub async fn serve(&self, config: &ShadowsocksConfig) -> anyhow::Result<JoinHandle<()>> {
        let addr = config
            .metrics_listen
            .context("shadowsocks.metrics_listen missing")?;
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("bind Outline metrics listener on {addr}"))?;
        let app = self
            .router(config.metrics_allow_from.clone())
            .into_make_service_with_connect_info::<SocketAddr>();
        tracing::info!(%addr, "Outline metrics listener started");
        Ok(tokio::spawn(async move {
            if let Err(err) = axum::serve(listener, app).await {
                tracing::error!(%err, "Outline metrics listener stopped");
            }
        }))
    }
}

#[derive(Clone)]
struct ExportState {
    handle: PrometheusHandle,
    allow_from: Vec<IpNetwork>,
}

async fn scrape(
    State(state): State<ExportState>,
    ConnectInfo(from): ConnectInfo<SocketAddr>,
) -> Response {
    if !crate::newv::source_allowed(&state.allow_from, from.ip()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        state.handle.render(),
    )
        .into_response()
}
