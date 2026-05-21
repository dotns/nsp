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
    active_slots: i64,
    cert_source: &'static str,
}

async fn status(State(state): State<Arc<AppState>>) -> Result<Json<QuicStatusResponse>, ApiError> {
    let active_slots = nsp_db::WgRepo::new(&state.db)
        .count_tunnel_enabled()
        .await?;
    Ok(Json(QuicStatusResponse {
        enabled: state.obfuscation.enabled,
        listen: state.obfuscation.listen.to_string(),
        mode: state.obfuscation.mode,
        active_slots,
        cert_source: state.obfuscation.cert_source,
    }))
}
