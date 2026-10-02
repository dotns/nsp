use std::sync::Arc;

use axum::{extract::State, middleware, routing::get, Json, Router};
use nsp_core::config::ObfuscationMode;
use serde::Serialize;

use crate::{error::ApiError, routes::require_auth, state::AppState};

pub fn router() -> Router<Arc<AppState>> {
    Router::new().route("/api/wg/quic/status", get(status))
}

pub fn protected_router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    router().route_layer(middleware::from_fn_with_state(state, require_auth))
}

#[derive(Debug, Serialize)]
struct QuicStatusResponse {
    enabled: bool,
    listen: String,
    mode: ObfuscationMode,
    max_conns: u32,
    idle_timeout_secs: u32,
    max_streams_per_conn: u32,
    hello_rate_per_ip_per_min: u32,
    hello_rate_global_per_min: u32,
    active_slots: i64,
    cert_source: &'static str,
}

async fn status(State(state): State<Arc<AppState>>) -> Result<Json<QuicStatusResponse>, ApiError> {
    let active_slots = nsp_db::WgRepo::new(&state.db)
        .count_tunnel_enabled()
        .await?;
    let policy = state
        .obfuscation
        .policy
        .read()
        .expect("obfuscation policy lock poisoned");
    Ok(Json(QuicStatusResponse {
        enabled: policy.enabled,
        listen: policy.listen.to_string(),
        mode: policy.mode,
        max_conns: policy.max_conns,
        idle_timeout_secs: policy.idle_timeout_secs,
        max_streams_per_conn: policy.max_streams_per_conn,
        hello_rate_per_ip_per_min: policy.hello_rate_per_ip_per_min,
        hello_rate_global_per_min: policy.hello_rate_global_per_min,
        active_slots,
        cert_source: state.obfuscation.cert_source,
    }))
}
