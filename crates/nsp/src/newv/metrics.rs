//! WireGuard metrics in the format of `prometheus_wireguard_exporter` 3.2.2,
//! which newv nodes exposed for traffic dashboards: unauthenticated
//! `GET /metrics`, gated by a source allowlist.

use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddr};

use axum::{
    extract::{ConnectInfo, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use base64::Engine as _;
use ipnetwork::IpNetwork;
use nsp_wg_driver::WgDriver;

use super::push::source_allowed;

#[cfg(test)]
mod tests;

#[derive(Clone)]
struct ExportState {
    wg: WgDriver,
    allow_from: Vec<IpNetwork>,
}

pub(crate) struct ExportPeer {
    pub public_key: String,
    pub allowed_ip: Ipv4Addr,
    pub sent: u64,
    pub received: u64,
    /// Seconds since the last handshake; `None` if none completed.
    pub handshake_age: Option<u64>,
}

pub(crate) fn router(wg: WgDriver, allow_from: Vec<IpNetwork>) -> Router {
    Router::new()
        .route("/metrics", get(scrape))
        .with_state(ExportState { wg, allow_from })
}

async fn scrape(
    State(state): State<ExportState>,
    ConnectInfo(from): ConnectInfo<SocketAddr>,
) -> Response {
    if !source_allowed(&state.allow_from, from.ip()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let peers = match state.wg.list_peers().await {
        Ok(peers) => peers,
        Err(err) => {
            tracing::warn!(%err, "newv: listing WireGuard peers for metrics failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let peers: Vec<ExportPeer> = peers
        .into_iter()
        .map(|peer| ExportPeer {
            public_key: base64::engine::general_purpose::STANDARD
                .encode(peer.public_key.as_bytes()),
            allowed_ip: peer.allowed_ip,
            sent: peer.tx_bytes,
            received: peer.rx_bytes,
            handshake_age: peer.last_handshake_secs,
        })
        .collect();
    let now = u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0);
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        render(state.wg.interface(), &peers, now),
    )
        .into_response()
}

/// Name, help, type and value of one exporter family.
type Family = (
    &'static str,
    &'static str,
    &'static str,
    fn(&ExportPeer, u64) -> u64,
);

/// Render the three exporter families. `wireguard_latest_handshake_seconds`
/// is the UNIX time of the last handshake, `0` when there was none.
pub(crate) fn render(interface: &str, peers: &[ExportPeer], now: u64) -> String {
    let families: [Family; 3] = [
        (
            "wireguard_sent_bytes_total",
            "Bytes sent to the peer",
            "counter",
            |peer, _| peer.sent,
        ),
        (
            "wireguard_received_bytes_total",
            "Bytes received from the peer",
            "counter",
            |peer, _| peer.received,
        ),
        (
            "wireguard_latest_handshake_seconds",
            "Seconds from the last handshake",
            "gauge",
            |peer, now| peer.handshake_age.map_or(0, |age| now.saturating_sub(age)),
        ),
    ];
    let mut out = String::new();
    for (name, help, kind, value) in families {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} {kind}");
        for peer in peers {
            let _ = writeln!(
                out,
                "{name}{{interface=\"{interface}\",public_key=\"{}\",allowed_ips=\"{}/32\"}} {}",
                peer.public_key,
                peer.allowed_ip,
                value(peer, now),
            );
        }
    }
    out
}
