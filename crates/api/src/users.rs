//! `/api/users[...]` — the single user-scoped surface.
//!
//! This module owns every per-user read, write, rotate, and one-shot client
//! material. Protocol-service lifecycle lives on `/api/protocol/{ss,wg}/*`;
//! nothing touches a specific user row there.
//!
//! DB-as-truth: the API updates the database atomically, then wakes the
//! background reconciler. If the corresponding protocol driver is currently
//! running the handler also schedules an immediate apply; otherwise the
//! write still succeeds with `{pending: true}` and the next driver start —
//! or the next reconciler tick — converges the in-memory state.

use std::{io::Cursor, sync::Arc};

use axum::{
    extract::{rejection::JsonRejection, Path, Query, State},
    http::{header, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use image::{ImageFormat, Luma};
use nsp_db::{DbError, UserRow, UserSource, UsersRepo, WgPeerRow, WgRepo};
use nsp_proxy_driver::{ProxyDriver, ProxyTrafficSample, ProxyTrafficSummary};
use nsp_ss_driver::{SsDriver, SsTrafficSample, SsTrafficSummary};
use nsp_wg_driver::{
    PeerSecrets, PeerView, UserPeerCreate, WgDriver, WgError, WgTrafficSample, WgTrafficSummary,
};
use qrcode::QrCode;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{error::ApiError, routes::require_auth, state::AppState};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_users).post(create_user))
        .route("/:id", get(get_user).patch(update_user).delete(delete_user))
        .route(
            "/:id/ss",
            get(get_ss_detail).post(enable_ss).delete(disable_ss),
        )
        .route("/:id/ss/rotate", post(rotate_ss))
        .route("/:id/ss/qr", get(ss_qr))
        .route("/:id/ss/traffic", get(ss_traffic))
        .route(
            "/:id/wg",
            get(get_wg_detail).post(enable_wg).delete(disable_wg),
        )
        .route("/:id/wg/peers", get(list_wg_peers).post(create_wg_peer))
        .route(
            "/:id/wg/peers/:peer_id",
            get(get_wg_peer).delete(delete_wg_peer).patch(patch_wg_peer),
        )
        .route(
            "/:id/wg/peers/:peer_id/tunnel",
            post(enable_wg_tunnel).delete(disable_wg_tunnel),
        )
        .route(
            "/:id/wg/peers/:peer_id/tunnel/rotate",
            post(rotate_wg_tunnel),
        )
        .route("/:id/wg/peers/:peer_id/profile", get(get_wg_tunnel_profile))
        .route(
            "/:id/wg/peers/:peer_id/profile.png",
            get(get_wg_tunnel_profile_qr),
        )
        .route(
            "/:id/wg/peers/:peer_id/rate",
            get(get_wg_peer_rate).put(put_wg_peer_rate),
        )
        .route("/:id/wg/peers/:peer_id/rotate", post(rotate_wg_peer))
        .route("/:id/wg/peers/:peer_id/traffic", get(wg_peer_traffic))
        .route("/:id/wg/rate", get(get_wg_rate).put(put_wg_rate))
        .route("/:id/wg/rotate", post(rotate_wg))
        .route("/:id/wg/traffic", get(wg_traffic))
        .route(
            "/:id/proxy",
            get(get_proxy_detail)
                .post(enable_proxy)
                .delete(disable_proxy),
        )
        .route("/:id/proxy/rotate", post(rotate_proxy))
        .route("/:id/proxy/traffic", get(proxy_traffic))
}

pub fn protected_router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    router().route_layer(middleware::from_fn_with_state(state, require_auth))
}

fn ss_driver(state: &AppState) -> Result<&SsDriver, ApiError> {
    state
        .ss_driver
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("shadowsocks driver not initialised".to_owned()))
}

fn wg_driver(state: &AppState) -> Result<&WgDriver, ApiError> {
    state
        .wg
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("wireguard disabled".to_owned()))
}

fn proxy_driver(state: &AppState) -> Result<&ProxyDriver, ApiError> {
    state
        .proxy
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("proxy driver not initialised".to_owned()))
}

// ---------- DTOs ----------

#[derive(Debug, Serialize)]
pub struct UserDto {
    pub id: String,
    pub name: String,
    pub created_at: i64,
    pub ss_enabled: bool,
    pub wg_enabled: bool,
    pub proxy_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// `local` (admin-created via this API) or `control` (managed by
    /// the reverse-API control center). The frontend uses this to
    /// decide whether to render edit/delete affordances.
    pub source: UserSource,
    /// Optional soft-expiry deadline as epoch seconds. When set and
    /// past, the expiry reconciler clears every protocol enable flag
    /// on this row. Omitted from the JSON entirely when null.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

impl From<UserRow> for UserDto {
    fn from(r: UserRow) -> Self {
        Self {
            id: r.id,
            name: r.name,
            created_at: r.created_at,
            ss_enabled: r.ss_enabled,
            wg_enabled: r.wg_enabled,
            proxy_enabled: r.proxy_enabled,
            note: r.note,
            source: r.source,
            expires_at: r.expires_at,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateUserRequest {
    pub name: String,
    #[serde(default)]
    pub note: Option<String>,
    /// Optional soft-expiry deadline as epoch seconds. Absent or null
    /// means "no expiry".
    #[serde(default)]
    pub expires_at: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateUserRequest {
    #[serde(default)]
    pub name: Option<String>,
    /// `Some(Some(..))` replaces the note, `Some(None)` clears it,
    /// `None` leaves it untouched. Callers that want to clear the note
    /// must send an explicit JSON `null`.
    #[serde(default, deserialize_with = "deserialize_optional_field")]
    pub note: Option<Option<String>>,
    /// Same `Some(Some(..))` / `Some(None)` / `None` pattern as `note`:
    /// JSON `null` clears the deadline, an explicit epoch second sets
    /// it, and the field being absent leaves it untouched.
    #[serde(default, deserialize_with = "deserialize_optional_field")]
    pub expires_at: Option<Option<i64>>,
}

fn deserialize_optional_field<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    Ok(Some(Option::<T>::deserialize(deserializer)?))
}

#[derive(Debug, Serialize)]
pub struct SsEnableResponse {
    pub user_id: String,
    pub name: String,
    /// Hex of the fresh per-user iPSK. Shown once.
    pub psk: String,
    /// Hex of the shared server uPSK. Same for every user of this server.
    pub server_psk: String,
    /// SS URL for QR / manual import. Embeds both PSKs as base64.
    pub url: String,
    /// `true` when the SS driver was not running at write time — the
    /// reconciler will converge on next start.
    pub pending: bool,
}

#[derive(Debug, Serialize)]
pub struct AckResponse {
    pub pending: bool,
}

#[derive(Debug, Serialize)]
pub struct WgEnableResponse {
    pub user_id: String,
    pub peer: WgPeerDto,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secrets: Option<WgPeerSecretsDto>,
    pub pending: bool,
}

#[derive(Debug, Serialize)]
pub struct WgPeerDto {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub public_key: String,
    pub allowed_ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keepalive: Option<u16>,
    pub has_psk: bool,
    pub created_at: i64,
    pub updated_at: i64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_handshake_secs: Option<u64>,
    /// Cumulative RX bytes recorded by the traffic sampler since the
    /// peer was first observed; survives interface and process
    /// restarts. Zero when no sample has been taken yet.
    pub total_rx_bytes: u64,
    /// Cumulative TX bytes recorded by the traffic sampler.
    pub total_tx_bytes: u64,
    /// Per-peer WireGuard rate limit in Kbit/s. `0` means unlimited.
    pub rate_kbps: u32,
}

impl From<PeerView> for WgPeerDto {
    fn from(p: PeerView) -> Self {
        Self {
            id: p.id,
            user_id: p.user_id,
            name: p.name,
            label: p.label,
            public_key: B64.encode(p.public_key.to_bytes()),
            allowed_ip: format!("{}/32", p.allowed_ip),
            endpoint: p.endpoint.map(|a| a.to_string()),
            keepalive: p.keepalive,
            has_psk: p.has_psk,
            created_at: p.created_at,
            updated_at: p.updated_at,
            rx_bytes: p.rx_bytes,
            tx_bytes: p.tx_bytes,
            last_handshake_secs: p.last_handshake_secs,
            total_rx_bytes: p.total_rx_bytes,
            total_tx_bytes: p.total_tx_bytes,
            rate_kbps: 0,
        }
    }
}

impl WgPeerDto {
    fn with_rate_kbps(mut self, rate_kbps: u32) -> Self {
        self.rate_kbps = rate_kbps;
        self
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct TrafficQuery {
    /// Inclusive lower bound for `bucket_ts` (epoch seconds). Default
    /// `0` means return the whole retained history.
    #[serde(default)]
    pub since: Option<i64>,
    /// Maximum number of buckets to return. Default 168 (one week of
    /// hourly buckets); capped at 10_000 by the repo.
    #[serde(default)]
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct WgTrafficResponse {
    pub user_id: String,
    pub peer_id: String,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub last_rx_seen: u64,
    pub last_tx_seen: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_handshake_at: Option<i64>,
    pub updated_at: i64,
    pub samples: Vec<WgTrafficSampleDto>,
}

#[derive(Debug, Serialize)]
pub struct WgTrafficSampleDto {
    pub bucket_ts: i64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

impl From<WgTrafficSample> for WgTrafficSampleDto {
    fn from(s: WgTrafficSample) -> Self {
        Self {
            bucket_ts: s.bucket_ts,
            rx_bytes: s.rx_bytes,
            tx_bytes: s.tx_bytes,
        }
    }
}

fn empty_summary(peer_id: &str) -> WgTrafficSummary {
    WgTrafficSummary {
        peer_id: peer_id.to_owned(),
        ..Default::default()
    }
}

#[derive(Debug, Serialize)]
pub struct WgPeerSecretsDto {
    /// Present only when the server generated the keypair because the
    /// caller did not supply a public key. Shown exactly once.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
}

impl From<PeerSecrets> for WgPeerSecretsDto {
    fn from(s: PeerSecrets) -> Self {
        Self {
            private_key: s.private_key.map(|k| B64.encode(k)),
            preshared_key: s.preshared_key.map(|k| B64.encode(k)),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct WgTunnelResponse {
    pub psk: String,
    pub profile: WgTunnelProfile,
}

#[derive(Debug, Serialize)]
pub struct WgTunnelProfile {
    pub endpoint: String,
    pub sni: String,
    pub alpn: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub psk: Option<String>,
    pub mode: String,
    pub local: String,
    pub wg_quick: String,
}

#[derive(Debug, Deserialize)]
struct WgTunnelProfileQuery {
    mode: String,
}

/// Optional request body for `POST /api/users/:id/wg[/rotate]`. The
/// caller may supply an already-generated client public key so the
/// server never sees the private half. When the body is absent or
/// `public_key` is null the server generates a fresh keypair and
/// returns the private key exactly once.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WgEnableRequest {
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct WgPeerLabelRequest {
    #[serde(default)]
    label: Option<String>,
}

const MAX_WG_RATE_KBPS: u32 = 1_000_000;
const WG_RATE_OUT_OF_RANGE: &str = "wg rate_kbps must be between 0 and 1000000";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WgRateRequest {
    kbps: u32,
}

#[derive(Debug, Serialize)]
struct WgRateResponse {
    kbps: u32,
}

#[derive(Debug, Serialize)]
struct WgRateErrorBody {
    error: String,
}

type WgRateApiError = (StatusCode, Json<WgRateErrorBody>);

fn wg_rate_error(status: StatusCode, error: impl Into<String>) -> WgRateApiError {
    (
        status,
        Json(WgRateErrorBody {
            error: error.into(),
        }),
    )
}

fn map_wg_rate_json_rejection(err: JsonRejection) -> WgRateApiError {
    wg_rate_error(StatusCode::BAD_REQUEST, err.body_text())
}

fn map_wg_rate_db_error(err: DbError) -> WgRateApiError {
    match err {
        DbError::NotFound => wg_rate_error(StatusCode::NOT_FOUND, "user not found"),
        DbError::Invalid(msg) => wg_rate_error(StatusCode::BAD_REQUEST, msg),
        other => {
            tracing::error!(error = %other, "wg rate api database error");
            wg_rate_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
    }
}

async fn load_wg_peer_row_for_rate(
    state: &AppState,
    user_id: &str,
    peer_id: &str,
) -> Result<WgPeerRow, WgRateApiError> {
    if UsersRepo::new(&state.db)
        .get(user_id)
        .await
        .map_err(map_wg_rate_db_error)?
        .is_none()
    {
        return Err(wg_rate_error(StatusCode::NOT_FOUND, "user not found"));
    }
    let peer = WgRepo::new(&state.db)
        .get(peer_id)
        .await
        .map_err(map_wg_rate_db_error)?
        .ok_or_else(|| wg_rate_error(StatusCode::NOT_FOUND, "wireguard peer not found"))?;
    if peer.user_id.as_deref() != Some(user_id) {
        return Err(wg_rate_error(
            StatusCode::NOT_FOUND,
            "wireguard peer not found",
        ));
    }
    Ok(peer)
}

fn validate_wg_rate(kbps: u32) -> Result<(), WgRateApiError> {
    if kbps > MAX_WG_RATE_KBPS {
        return Err(wg_rate_error(StatusCode::BAD_REQUEST, WG_RATE_OUT_OF_RANGE));
    }
    Ok(())
}

fn map_wg_rate_apply_error(err: WgError) -> WgRateApiError {
    tracing::error!(error = %err, "wg rate runtime apply failed");
    wg_rate_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "wireguard rate apply failed",
    )
}

#[cfg(not(test))]
async fn sync_wg_rate_update(
    d: &WgDriver,
    _user_id: &str,
    _rate_kbps: u32,
) -> Result<(), WgRateApiError> {
    d.sync_from_db().await.map_err(map_wg_rate_apply_error)
}

#[cfg(test)]
async fn sync_wg_rate_update(
    d: &WgDriver,
    user_id: &str,
    rate_kbps: u32,
) -> Result<(), WgRateApiError> {
    tests::maybe_sync_wg_rate_update(d, user_id, rate_kbps).await
}

fn parse_wg_public_key(raw: Option<String>) -> Result<Option<[u8; 32]>, ApiError> {
    let Some(s) = raw else { return Ok(None) };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let bytes = B64
        .decode(trimmed)
        .map_err(|e| ApiError::BadRequest(format!("public_key base64: {e}")))?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map(Some)
        .map_err(|_| ApiError::BadRequest("public_key must decode to exactly 32 bytes".into()))
}

async fn ensure_user_exists(state: &AppState, user_id: &str) -> Result<UserRow, ApiError> {
    UsersRepo::new(&state.db)
        .get(user_id)
        .await?
        .ok_or(ApiError::NotFound)
}

async fn wg_peer_dto(state: &AppState, peer: PeerView) -> Result<WgPeerDto, ApiError> {
    let rate_kbps = WgRepo::new(&state.db).get_rate(&peer.id).await?;
    Ok(WgPeerDto::from(peer).with_rate_kbps(rate_kbps))
}

async fn wg_peer_rate_map(
    state: &AppState,
    user_id: &str,
) -> Result<std::collections::HashMap<String, u32>, ApiError> {
    Ok(WgRepo::new(&state.db)
        .list_by_user(user_id)
        .await?
        .into_iter()
        .map(|row| (row.id, row.rate_kbps))
        .collect())
}

fn latest_epoch(current: Option<i64>, next: Option<i64>) -> Option<i64> {
    match (current, next) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

// ---------- handlers ----------

fn validate_name(name: &str) -> Result<(), ApiError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(ApiError::BadRequest("name is required".to_owned()));
    }
    if trimmed.len() > 128 {
        return Err(ApiError::BadRequest(
            "name must be 128 characters or fewer".to_owned(),
        ));
    }
    Ok(())
}

async fn list_users(State(state): State<Arc<AppState>>) -> Result<Json<Vec<UserDto>>, ApiError> {
    let repo = UsersRepo::new(&state.db);
    // Admin sees the whole table — both `local` and `control` rows —
    // with the source tag in the DTO so the UI can gate affordances.
    let rows = repo.list(None).await?;
    Ok(Json(rows.into_iter().map(UserDto::from).collect()))
}

/// Reject mutations on rows that the admin API doesn't own. The
/// control center is the sole writer for `source = control`, so an
/// admin PATCH/DELETE there would silently get clobbered on the next
/// reconcile tick — refusing up front is the honest behavior.
fn assert_locally_writable(row: &UserRow) -> Result<(), ApiError> {
    if row.source != UserSource::Local {
        return Err(ApiError::Forbidden(format!(
            "user {} is owned by `{}` and is not editable through the local API",
            row.id,
            row.source.as_tag()
        )));
    }
    Ok(())
}

async fn get_user(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<UserDto>, ApiError> {
    let repo = UsersRepo::new(&state.db);
    let row = repo.get(&id).await?.ok_or(ApiError::NotFound)?;
    Ok(Json(UserDto::from(row)))
}

async fn create_user(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateUserRequest>,
) -> Result<(StatusCode, Json<UserDto>), ApiError> {
    validate_name(&req.name)?;
    let name = req.name.trim().to_owned();
    let id = Uuid::now_v7().to_string();
    let repo = UsersRepo::new(&state.db);
    repo.create(&id, &name, req.note.as_deref(), req.expires_at)
        .await?;
    let row = repo.get(&id).await?.ok_or(ApiError::Internal)?;
    Ok((StatusCode::CREATED, Json(UserDto::from(row))))
}

async fn update_user(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<UpdateUserRequest>,
) -> Result<Json<UserDto>, ApiError> {
    let repo = UsersRepo::new(&state.db);
    let existing = repo.get(&id).await?.ok_or(ApiError::NotFound)?;
    assert_locally_writable(&existing)?;
    if let Some(new_name) = req.name.as_deref() {
        validate_name(new_name)?;
        let trimmed = new_name.trim();
        if !repo.rename(&id, trimmed).await? {
            return Err(ApiError::NotFound);
        }
    }
    if let Some(note) = req.note.as_ref() {
        if !repo.update_note(&id, note.as_deref()).await? {
            return Err(ApiError::NotFound);
        }
    }
    if let Some(expires_at) = req.expires_at.as_ref() {
        if !repo.update_expires_at(&id, *expires_at).await? {
            return Err(ApiError::NotFound);
        }
    }
    let row = repo.get(&id).await?.ok_or(ApiError::NotFound)?;
    Ok(Json(UserDto::from(row)))
}

/// Delete a user. The `ON DELETE CASCADE` foreign keys on
/// `ss_credentials` and `wg_peers` remove protocol state in the same
/// transaction, so the reconciler is notified to pull live WG peers
/// on its next cycle. Refuses to delete `control`-source rows so the
/// admin can't subvert the control center's authority.
async fn delete_user(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let repo = UsersRepo::new(&state.db);
    let existing = repo.get(&id).await?.ok_or(ApiError::NotFound)?;
    assert_locally_writable(&existing)?;
    if !repo.delete(&id).await? {
        return Err(ApiError::NotFound);
    }
    state.notify_reconciler();
    Ok(StatusCode::NO_CONTENT)
}

// ---------- SS per-user ----------

/// Public SS detail for a user. Excludes the PSK; callers must call
/// `POST /ss` or `POST /ss/rotate` to obtain fresh secret material.
#[derive(Debug, Serialize)]
pub struct SsDetailResponse {
    pub user_id: String,
    pub name: String,
    pub created_at: i64,
    pub url: String,
}

async fn get_ss_detail(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<SsDetailResponse>, ApiError> {
    let users = UsersRepo::new(&state.db);
    let user = users.get(&id).await?.ok_or(ApiError::NotFound)?;
    if !user.ss_enabled {
        return Err(ApiError::NotFound);
    }
    let d = ss_driver(&state)?;
    let material = d.user_client_material(&id).await?;
    Ok(Json(SsDetailResponse {
        user_id: material.id,
        name: material.name,
        created_at: user.created_at,
        url: material.url,
    }))
}

async fn enable_ss(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<(StatusCode, Json<SsEnableResponse>), ApiError> {
    let d = ss_driver(&state)?;
    let material = d.enable_user(&id).await?;
    state.notify_reconciler();
    let pending = !d.is_running().await;
    Ok((
        StatusCode::CREATED,
        Json(SsEnableResponse {
            user_id: material.id,
            name: material.name,
            psk: material.psk_hex,
            server_psk: material.server_psk_hex,
            url: material.url,
            pending,
        }),
    ))
}

async fn disable_ss(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<AckResponse>, ApiError> {
    let d = ss_driver(&state)?;
    let removed = d.disable_user(&id).await?;
    state.notify_reconciler();
    if !removed {
        return Err(ApiError::NotFound);
    }
    let pending = !d.is_running().await;
    Ok(Json(AckResponse { pending }))
}

async fn rotate_ss(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<SsEnableResponse>, ApiError> {
    let users = UsersRepo::new(&state.db);
    let user = users.get(&id).await?.ok_or(ApiError::NotFound)?;
    if !user.ss_enabled {
        return Err(ApiError::NotFound);
    }
    if nsp_db::SsRepo::new(&state.db)
        .get_user(&id)
        .await?
        .is_some_and(|row| row.method != "2022-blake3-aes-128-gcm")
    {
        return Err(ApiError::Conflict(
            "legacy SS passwords cannot be rotated".into(),
        ));
    }
    let d = ss_driver(&state)?;
    let material = d.rotate_user(&id).await?;
    state.notify_reconciler();
    let pending = !d.is_running().await;
    Ok(Json(SsEnableResponse {
        user_id: material.id,
        name: material.name,
        psk: material.psk_hex,
        server_psk: material.server_psk_hex,
        url: material.url,
        pending,
    }))
}

async fn ss_qr(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let users = UsersRepo::new(&state.db);
    let user = users.get(&id).await?.ok_or(ApiError::NotFound)?;
    if !user.ss_enabled {
        return Err(ApiError::NotFound);
    }
    let d = ss_driver(&state)?;
    let png = d.user_qr_png(&id).await?;
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        png,
    )
        .into_response())
}

#[derive(Debug, Serialize)]
pub struct SsTrafficResponse {
    pub user_id: String,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub updated_at: i64,
    pub samples: Vec<SsTrafficSampleDto>,
}

#[derive(Debug, Serialize)]
pub struct SsTrafficSampleDto {
    pub bucket_ts: i64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

impl From<SsTrafficSample> for SsTrafficSampleDto {
    fn from(s: SsTrafficSample) -> Self {
        Self {
            bucket_ts: s.bucket_ts,
            rx_bytes: s.rx_bytes,
            tx_bytes: s.tx_bytes,
        }
    }
}

fn empty_ss_summary(user_id: &str) -> SsTrafficSummary {
    SsTrafficSummary {
        user_id: user_id.to_owned(),
        ..Default::default()
    }
}

async fn ss_traffic(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    axum::extract::Query(q): axum::extract::Query<TrafficQuery>,
) -> Result<Json<SsTrafficResponse>, ApiError> {
    let users = UsersRepo::new(&state.db);
    let user = users.get(&id).await?.ok_or(ApiError::NotFound)?;
    if !user.ss_enabled {
        return Err(ApiError::NotFound);
    }
    let d = ss_driver(&state)?;
    let summary = d
        .traffic_summary(&id)
        .await?
        .unwrap_or_else(|| empty_ss_summary(&id));
    let samples = d
        .traffic_samples(&id, q.since.unwrap_or(0), q.limit.unwrap_or(168))
        .await?;
    Ok(Json(SsTrafficResponse {
        user_id: id,
        total_rx_bytes: summary.total_rx_bytes,
        total_tx_bytes: summary.total_tx_bytes,
        updated_at: summary.updated_at,
        samples: samples.into_iter().map(SsTrafficSampleDto::from).collect(),
    }))
}

// ---------- WG per-user ----------

async fn get_wg_detail(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<WgPeerDto>, ApiError> {
    let user = ensure_user_exists(&state, &id).await?;
    if !user.wg_enabled {
        return Err(ApiError::NotFound);
    }
    let d = wg_driver(&state)?;
    let peer = d
        .list_user_peers(&id)
        .await?
        .into_iter()
        .next()
        .ok_or(ApiError::NotFound)?;
    Ok(Json(wg_peer_dto(&state, peer).await?))
}

async fn list_wg_peers(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<Vec<WgPeerDto>>, ApiError> {
    ensure_user_exists(&state, &id).await?;
    let d = wg_driver(&state)?;
    let rates = wg_peer_rate_map(&state, &id).await?;
    let peers = d
        .list_user_peers(&id)
        .await?
        .into_iter()
        .map(|peer| {
            let rate_kbps = rates.get(&peer.id).copied().unwrap_or(0);
            WgPeerDto::from(peer).with_rate_kbps(rate_kbps)
        })
        .collect();
    Ok(Json(peers))
}

async fn get_wg_peer(
    State(state): State<Arc<AppState>>,
    Path((id, peer_id)): Path<(String, String)>,
) -> Result<Json<WgPeerDto>, ApiError> {
    ensure_user_exists(&state, &id).await?;
    let d = wg_driver(&state)?;
    let peer = d.get_user_peer(&id, &peer_id).await?;
    Ok(Json(wg_peer_dto(&state, peer).await?))
}

async fn get_wg_rate(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<WgRateResponse>, WgRateApiError> {
    let kbps = WgRepo::new(&state.db)
        .get_by_user(&id)
        .await
        .map_err(map_wg_rate_db_error)?
        .map(|peer| peer.rate_kbps)
        .unwrap_or(0);
    Ok(Json(WgRateResponse { kbps }))
}

async fn get_wg_peer_rate(
    State(state): State<Arc<AppState>>,
    Path((id, peer_id)): Path<(String, String)>,
) -> Result<Json<WgRateResponse>, WgRateApiError> {
    let peer = load_wg_peer_row_for_rate(&state, &id, &peer_id).await?;
    Ok(Json(WgRateResponse {
        kbps: peer.rate_kbps,
    }))
}

// The API request field is named kbps while database rows use rate_kbps.
#[allow(clippy::suspicious_operation_groupings)]
async fn put_wg_rate(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    req: Result<Json<WgRateRequest>, JsonRejection>,
) -> Result<StatusCode, WgRateApiError> {
    let Json(req) = req.map_err(map_wg_rate_json_rejection)?;
    validate_wg_rate(req.kbps)?;

    let users = UsersRepo::new(&state.db);
    if users
        .get(&id)
        .await
        .map_err(map_wg_rate_db_error)?
        .is_none()
    {
        return Err(wg_rate_error(StatusCode::NOT_FOUND, "user not found"));
    }
    let d = state
        .wg
        .as_ref()
        .ok_or_else(|| wg_rate_error(StatusCode::SERVICE_UNAVAILABLE, "wireguard disabled"))?;

    let repo = WgRepo::new(&state.db);
    let peer = repo
        .get_by_user(&id)
        .await
        .map_err(map_wg_rate_db_error)?
        .ok_or_else(|| wg_rate_error(StatusCode::NOT_FOUND, "wireguard peer not found"))?;
    let old_rate = peer.rate_kbps;
    repo.set_rate(&peer.id, req.kbps)
        .await
        .map_err(map_wg_rate_db_error)?;
    if let Err(err) = sync_wg_rate_update(d, &id, req.kbps).await {
        match repo.get_by_user(&id).await {
            Ok(Some(current)) if current.id == peer.id && current.rate_kbps == req.kbps => {
                match repo.set_rate(&peer.id, old_rate).await {
                    Ok(()) => {
                        if let Err(resync_err) = sync_wg_rate_update(d, &id, old_rate).await {
                            tracing::error!(
                                user_id = %id,
                                error = ?resync_err,
                                "wg rate rollback resync failed"
                            );
                        }
                    }
                    Err(rollback_err) => {
                        tracing::error!(
                            user_id = %id,
                            error = %rollback_err,
                            "wg rate rollback failed"
                        );
                    }
                }
            }
            Ok(_) => {
                tracing::warn!(user_id = %id, "wg rate rollback skipped: peer changed");
            }
            Err(read_err) => {
                tracing::error!(user_id = %id, error = %read_err, "wg rate rollback read failed");
            }
        }
        return Err(err);
    }
    state.notify_reconciler();
    Ok(StatusCode::NO_CONTENT)
}

async fn put_wg_peer_rate(
    State(state): State<Arc<AppState>>,
    Path((id, peer_id)): Path<(String, String)>,
    req: Result<Json<WgRateRequest>, JsonRejection>,
) -> Result<StatusCode, WgRateApiError> {
    let Json(req) = req.map_err(map_wg_rate_json_rejection)?;
    validate_wg_rate(req.kbps)?;

    let d = state
        .wg
        .as_ref()
        .ok_or_else(|| wg_rate_error(StatusCode::SERVICE_UNAVAILABLE, "wireguard disabled"))?;
    let peer = load_wg_peer_row_for_rate(&state, &id, &peer_id).await?;
    let old_rate = peer.rate_kbps;
    let repo = WgRepo::new(&state.db);
    repo.set_rate(&peer.id, req.kbps)
        .await
        .map_err(map_wg_rate_db_error)?;
    if let Err(err) = sync_wg_rate_update(d, &id, req.kbps).await {
        match repo.get(&peer.id).await {
            Ok(Some(current))
                if current.user_id.as_deref() == Some(id.as_str())
                    && current.rate_kbps == req.kbps =>
            {
                match repo.set_rate(&peer.id, old_rate).await {
                    Ok(()) => {
                        if let Err(resync_err) = sync_wg_rate_update(d, &id, old_rate).await {
                            tracing::error!(
                                user_id = %id,
                                peer_id = %peer.id,
                                error = ?resync_err,
                                "wg peer rate rollback resync failed"
                            );
                        }
                    }
                    Err(rollback_err) => {
                        tracing::error!(
                            user_id = %id,
                            peer_id = %peer.id,
                            error = %rollback_err,
                            "wg peer rate rollback failed"
                        );
                    }
                }
            }
            Ok(_) => {
                tracing::warn!(user_id = %id, peer_id = %peer.id, "wg peer rate rollback skipped: peer changed");
            }
            Err(read_err) => {
                tracing::error!(user_id = %id, peer_id = %peer.id, error = %read_err, "wg peer rate rollback read failed");
            }
        }
        return Err(err);
    }
    state.notify_reconciler();
    Ok(StatusCode::NO_CONTENT)
}

async fn enable_wg(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Option<Json<WgEnableRequest>>,
) -> Result<(StatusCode, Json<WgEnableResponse>), ApiError> {
    ensure_user_exists(&state, &id).await?;

    let req = body.map(|Json(r)| r).unwrap_or_default();
    if req.label.is_some() {
        return Err(ApiError::CodeMessage {
            code: "wg-label-not-supported-on-legacy-endpoint",
            message: "Use POST /api/users/:id/wg/peers to create labeled WireGuard peers.",
            status: StatusCode::BAD_REQUEST,
        });
    }
    let public_key = parse_wg_public_key(req.public_key)?;

    let d = wg_driver(&state)?;
    let (view, secrets) = d.enable_user_wg(&id, public_key).await?;
    state.notify_reconciler();
    let pending = !d.is_running().await;
    let status = if secrets.is_some() {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        Json(WgEnableResponse {
            user_id: id,
            peer: wg_peer_dto(&state, view).await?,
            secrets: secrets.map(WgPeerSecretsDto::from),
            pending,
        }),
    ))
}

async fn create_wg_peer(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Option<Json<WgEnableRequest>>,
) -> Result<(StatusCode, Json<WgEnableResponse>), ApiError> {
    ensure_user_exists(&state, &id).await?;
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let public_key = parse_wg_public_key(req.public_key)?;

    let d = wg_driver(&state)?;
    let (view, secrets) = d
        .add_user_peer(
            &id,
            UserPeerCreate {
                public_key,
                label: req.label,
                ..UserPeerCreate::default()
            },
        )
        .await?;
    state.notify_reconciler();
    let pending = !d.is_running().await;
    Ok((
        StatusCode::CREATED,
        Json(WgEnableResponse {
            user_id: id,
            peer: wg_peer_dto(&state, view).await?,
            secrets: Some(WgPeerSecretsDto::from(secrets)),
            pending,
        }),
    ))
}

async fn disable_wg(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<AckResponse>, ApiError> {
    ensure_user_exists(&state, &id).await?;
    let d = wg_driver(&state)?;
    d.disable_user_wg(&id).await?;
    state.notify_reconciler();
    let pending = !d.is_running().await;
    Ok(Json(AckResponse { pending }))
}

async fn delete_wg_peer(
    State(state): State<Arc<AppState>>,
    Path((id, peer_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    ensure_user_exists(&state, &id).await?;
    let d = wg_driver(&state)?;
    d.delete_user_peer(&id, &peer_id).await?;
    state.notify_reconciler();
    Ok(StatusCode::NO_CONTENT)
}

// RX/TX names mirror WireGuard traffic terminology and response fields.
#[allow(clippy::similar_names)]
async fn wg_traffic(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    axum::extract::Query(q): axum::extract::Query<TrafficQuery>,
) -> Result<Json<WgTrafficResponse>, ApiError> {
    ensure_user_exists(&state, &id).await?;
    let d = wg_driver(&state)?;
    let peers = d.list_user_peers(&id).await?;
    let oldest = peers.first().ok_or(ApiError::NotFound)?;
    let mut total_rx_bytes = 0u64;
    let mut total_tx_bytes = 0u64;
    let mut last_rx_seen = 0u64;
    let mut last_tx_seen = 0u64;
    let mut last_handshake_at = None;
    let mut updated_at = 0i64;
    for peer in &peers {
        let summary = d
            .traffic_summary(&peer.id)
            .await?
            .unwrap_or_else(|| empty_summary(&peer.id));
        total_rx_bytes = total_rx_bytes.saturating_add(summary.total_rx_bytes);
        total_tx_bytes = total_tx_bytes.saturating_add(summary.total_tx_bytes);
        last_rx_seen = last_rx_seen.max(summary.last_rx_seen);
        last_tx_seen = last_tx_seen.max(summary.last_tx_seen);
        last_handshake_at = latest_epoch(last_handshake_at, summary.last_handshake_at);
        updated_at = updated_at.max(summary.updated_at);
    }
    let samples = d
        .traffic_samples(&oldest.id, q.since.unwrap_or(0), q.limit.unwrap_or(168))
        .await?;
    Ok(Json(WgTrafficResponse {
        user_id: id,
        peer_id: oldest.id.clone(),
        total_rx_bytes,
        total_tx_bytes,
        last_rx_seen,
        last_tx_seen,
        last_handshake_at,
        updated_at,
        samples: samples.into_iter().map(WgTrafficSampleDto::from).collect(),
    }))
}

async fn wg_peer_traffic(
    State(state): State<Arc<AppState>>,
    Path((id, peer_id)): Path<(String, String)>,
    axum::extract::Query(q): axum::extract::Query<TrafficQuery>,
) -> Result<Json<WgTrafficResponse>, ApiError> {
    ensure_user_exists(&state, &id).await?;
    let d = wg_driver(&state)?;
    d.get_user_peer(&id, &peer_id).await?;
    let summary = d
        .traffic_summary(&peer_id)
        .await?
        .unwrap_or_else(|| empty_summary(&peer_id));
    let samples = d
        .traffic_samples(&peer_id, q.since.unwrap_or(0), q.limit.unwrap_or(168))
        .await?;
    Ok(Json(WgTrafficResponse {
        user_id: id,
        peer_id,
        total_rx_bytes: summary.total_rx_bytes,
        total_tx_bytes: summary.total_tx_bytes,
        last_rx_seen: summary.last_rx_seen,
        last_tx_seen: summary.last_tx_seen,
        last_handshake_at: summary.last_handshake_at,
        updated_at: summary.updated_at,
        samples: samples.into_iter().map(WgTrafficSampleDto::from).collect(),
    }))
}

async fn rotate_wg(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Option<Json<WgEnableRequest>>,
) -> Result<Json<WgEnableResponse>, ApiError> {
    let user = ensure_user_exists(&state, &id).await?;
    if !user.wg_enabled {
        return Err(ApiError::NotFound);
    }
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let public_key = parse_wg_public_key(req.public_key)?;

    let d = wg_driver(&state)?;
    let (view, secrets) = d.rotate_user_wg(&id, public_key).await?;
    state.notify_reconciler();
    let pending = !d.is_running().await;
    Ok(Json(WgEnableResponse {
        user_id: id,
        peer: wg_peer_dto(&state, view).await?,
        secrets: Some(WgPeerSecretsDto::from(secrets)),
        pending,
    }))
}

async fn rotate_wg_peer(
    State(state): State<Arc<AppState>>,
    Path((id, peer_id)): Path<(String, String)>,
    body: Option<Json<WgEnableRequest>>,
) -> Result<Json<WgEnableResponse>, ApiError> {
    let user = ensure_user_exists(&state, &id).await?;
    if !user.wg_enabled {
        return Err(ApiError::NotFound);
    }
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let public_key = parse_wg_public_key(req.public_key)?;

    let d = wg_driver(&state)?;
    d.get_user_peer(&id, &peer_id).await?;
    let (view, secrets) = d.rotate_peer(&peer_id, public_key).await?;
    state.notify_reconciler();
    let pending = !d.is_running().await;
    Ok(Json(WgEnableResponse {
        user_id: id,
        peer: wg_peer_dto(&state, view).await?,
        secrets: Some(WgPeerSecretsDto::from(secrets)),
        pending,
    }))
}

async fn patch_wg_peer(
    State(state): State<Arc<AppState>>,
    Path((id, peer_id)): Path<(String, String)>,
    body: Option<Json<WgPeerLabelRequest>>,
) -> Result<StatusCode, ApiError> {
    ensure_user_exists(&state, &id).await?;
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let d = wg_driver(&state)?;
    d.update_user_peer_label(&id, &peer_id, req.label).await?;
    state.notify_reconciler();
    Ok(StatusCode::NO_CONTENT)
}

async fn enable_wg_tunnel(
    State(state): State<Arc<AppState>>,
    Path((id, peer_id)): Path<(String, String)>,
) -> Result<(StatusCode, Json<WgTunnelResponse>), ApiError> {
    ensure_obfuscation_enabled(&state)?;
    let d = wg_driver(&state)?;
    let peer = d.get_user_peer(&id, &peer_id).await?;
    let secrets = d.enable_peer_tunnel(&peer_id).await?;
    let response = tunnel_response(&state, d, &peer, secrets.psk).await?;
    Ok((StatusCode::CREATED, Json(response)))
}

async fn disable_wg_tunnel(
    State(state): State<Arc<AppState>>,
    Path((id, peer_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    ensure_obfuscation_enabled(&state)?;
    let d = wg_driver(&state)?;
    d.get_user_peer(&id, &peer_id).await?;
    d.disable_peer_tunnel(&peer_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn rotate_wg_tunnel(
    State(state): State<Arc<AppState>>,
    Path((id, peer_id)): Path<(String, String)>,
) -> Result<Json<WgTunnelResponse>, ApiError> {
    ensure_obfuscation_enabled(&state)?;
    let d = wg_driver(&state)?;
    let peer = d.get_user_peer(&id, &peer_id).await?;
    let secrets = d.rotate_peer_tunnel(&peer_id).await?;
    Ok(Json(tunnel_response(&state, d, &peer, secrets.psk).await?))
}

async fn get_wg_tunnel_profile(
    State(state): State<Arc<AppState>>,
    Path((id, peer_id)): Path<(String, String)>,
    Query(query): Query<WgTunnelProfileQuery>,
) -> Result<Json<WgTunnelProfile>, ApiError> {
    validate_quic_profile_query(&query)?;
    ensure_obfuscation_enabled(&state)?;
    ensure_tunnel_enabled(&state, &peer_id).await?;
    let d = wg_driver(&state)?;
    let peer = d.get_user_peer(&id, &peer_id).await?;
    Ok(Json(tunnel_profile(&state, d, &peer, None).await?))
}

async fn get_wg_tunnel_profile_qr(
    State(state): State<Arc<AppState>>,
    Path((id, peer_id)): Path<(String, String)>,
    Query(query): Query<WgTunnelProfileQuery>,
) -> Result<Response, ApiError> {
    validate_quic_profile_query(&query)?;
    ensure_obfuscation_enabled(&state)?;
    ensure_tunnel_enabled(&state, &peer_id).await?;
    let d = wg_driver(&state)?;
    let peer = d.get_user_peer(&id, &peer_id).await?;
    let profile = tunnel_profile(&state, d, &peer, None).await?;
    let png = tunnel_profile_qr_png(&profile)?;
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        png,
    )
        .into_response())
}

fn ensure_obfuscation_enabled(state: &AppState) -> Result<(), ApiError> {
    if !state
        .obfuscation
        .policy
        .read()
        .expect("obfuscation policy lock poisoned")
        .enabled
    {
        return Err(ApiError::Unavailable(
            "wireguard QUIC obfuscation disabled".into(),
        ));
    }
    Ok(())
}

fn validate_quic_profile_query(query: &WgTunnelProfileQuery) -> Result<(), ApiError> {
    if query.mode == "quic" {
        Ok(())
    } else {
        Err(ApiError::BadRequest("profile mode must be quic".to_owned()))
    }
}

async fn ensure_tunnel_enabled(state: &AppState, peer_id: &str) -> Result<(), ApiError> {
    if WgRepo::new(&state.db)
        .tunnel_lookup_hash_for_peer(peer_id)
        .await?
        .is_some()
    {
        Ok(())
    } else {
        Err(ApiError::NotFound)
    }
}

async fn tunnel_response(
    state: &AppState,
    d: &WgDriver,
    peer: &PeerView,
    psk: [u8; 32],
) -> Result<WgTunnelResponse, ApiError> {
    let psk = B64.encode(psk);
    let profile = tunnel_profile(state, d, peer, Some(psk.clone())).await?;
    Ok(WgTunnelResponse { psk, profile })
}

async fn tunnel_profile(
    state: &AppState,
    d: &WgDriver,
    peer: &PeerView,
    psk: Option<String>,
) -> Result<WgTunnelProfile, ApiError> {
    let tunnel_status = d.tunnel_status().await;
    let (host, endpoint, local, mode) = {
        let policy = state
            .obfuscation
            .policy
            .read()
            .expect("obfuscation policy lock poisoned");
        let host = tunnel_status
            .obfuscation_endpoint_host
            .unwrap_or_else(|| policy.listen.ip().to_string());
        let endpoint = format!("{host}:{}", policy.listen.port());
        let local = format!("127.0.0.1:{}", policy.upstream.port());
        (host, endpoint, local, policy.mode)
    };
    let server_public_key = d.status_view().await?.server_public_key;
    let mode = match mode {
        nsp_core::config::ObfuscationMode::Auto => "auto",
        nsp_core::config::ObfuscationMode::Datagram => "datagram",
        nsp_core::config::ObfuscationMode::Stream => "stream",
    };
    let preshared = if peer.has_psk {
        "PresharedKey = <client-preshared-key>\n"
    } else {
        ""
    };
    let wg_quick = format!(
        "[Interface]\nPrivateKey = <client-private-key>\nAddress = {}/32\nMTU = 1280\n\n[Peer]\nPublicKey = {}\n{}AllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {}\nPersistentKeepalive = 25\n",
        peer.allowed_ip, server_public_key, preshared, local
    );
    Ok(WgTunnelProfile {
        endpoint,
        sni: host,
        alpn: "nspwg/1",
        pin: tunnel_status.pin,
        psk,
        mode: mode.to_owned(),
        local,
        wg_quick,
    })
}

fn tunnel_profile_qr_png(profile: &WgTunnelProfile) -> Result<Vec<u8>, ApiError> {
    const MAX_PROFILE_JSON_BYTES: usize = 2048;

    let json = serde_json::to_vec(profile).map_err(|err| {
        tracing::error!(error = %err, "serialize wg tunnel profile failed");
        ApiError::Internal
    })?;
    if json.len() > MAX_PROFILE_JSON_BYTES {
        return Err(ApiError::BadRequest(
            "profile too large for QR rendering".to_owned(),
        ));
    }

    let payload = B64.encode(json);
    let code = QrCode::new(payload.as_bytes()).map_err(|err| {
        tracing::error!(error = %err, "encode wg tunnel profile QR failed");
        ApiError::Internal
    })?;
    let image = code.render::<Luma<u8>>().min_dimensions(256, 256).build();
    let mut out = Cursor::new(Vec::new());
    image::DynamicImage::ImageLuma8(image)
        .write_to(&mut out, ImageFormat::Png)
        .map_err(|err| {
            tracing::error!(error = %err, "encode wg tunnel profile PNG failed");
            ApiError::Internal
        })?;
    Ok(out.into_inner())
}

// ---------- Proxy per-user ----------

#[derive(Debug, Serialize)]
pub struct ProxyEnableResponse {
    pub user_id: String,
    pub name: String,
    pub username: String,
    /// One-shot password. The server stores only the encrypted blob and
    /// never returns the plaintext again — rotate to obtain a fresh one.
    pub password: String,
    pub socks5_url: String,
    pub http_url: String,
    /// `true` when the proxy driver was not running at write time — the
    /// reconciler converges on next start.
    pub pending: bool,
}

#[derive(Debug, Serialize)]
pub struct ProxyDetailResponse {
    pub user_id: String,
    pub name: String,
    pub username: String,
    pub socks5_url: String,
    pub http_url: String,
    pub created_at: i64,
    pub updated_at: i64,
}

async fn get_proxy_detail(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<ProxyDetailResponse>, ApiError> {
    let users = UsersRepo::new(&state.db);
    let user = users.get(&id).await?.ok_or(ApiError::NotFound)?;
    if !user.proxy_enabled {
        return Err(ApiError::NotFound);
    }
    let d = proxy_driver(&state)?;
    let repo = nsp_db::ProxyRepo::new(&state.db);
    let cred = repo.get_by_user(&id).await?.ok_or(ApiError::NotFound)?;
    let host = d.public_host().await;
    let socks5_port = d.socks5_port().await;
    let http_port = d.http_port().await;
    Ok(Json(ProxyDetailResponse {
        user_id: user.id,
        name: user.name,
        username: cred.username.clone(),
        // The detail endpoint does NOT include the password — the
        // server cannot retrieve plaintext credentials after enable;
        // the URLs are rendered with a placeholder that signals the
        // caller must rotate to obtain fresh material.
        socks5_url: format!("socks5://{}@{host}:{socks5_port}", cred.username),
        http_url: format!("http://{}@{host}:{http_port}", cred.username),
        created_at: cred.created_at,
        updated_at: cred.updated_at,
    }))
}

async fn enable_proxy(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<(StatusCode, Json<ProxyEnableResponse>), ApiError> {
    let d = proxy_driver(&state)?;
    let material = d.enable_user(&id).await?;
    state.notify_reconciler();
    let pending = !d.is_running().await;
    Ok((
        StatusCode::CREATED,
        Json(ProxyEnableResponse {
            user_id: material.user_id,
            name: material.name,
            username: material.username,
            password: material.password,
            socks5_url: material.socks5_url,
            http_url: material.http_url,
            pending,
        }),
    ))
}

async fn disable_proxy(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<AckResponse>, ApiError> {
    let d = proxy_driver(&state)?;
    let removed = d.disable_user(&id).await?;
    state.notify_reconciler();
    if !removed {
        return Err(ApiError::NotFound);
    }
    let pending = !d.is_running().await;
    Ok(Json(AckResponse { pending }))
}

async fn rotate_proxy(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<ProxyEnableResponse>, ApiError> {
    let users = UsersRepo::new(&state.db);
    let user = users.get(&id).await?.ok_or(ApiError::NotFound)?;
    if !user.proxy_enabled {
        return Err(ApiError::NotFound);
    }
    let d = proxy_driver(&state)?;
    let material = d.rotate_user(&id).await?;
    state.notify_reconciler();
    let pending = !d.is_running().await;
    Ok(Json(ProxyEnableResponse {
        user_id: material.user_id,
        name: material.name,
        username: material.username,
        password: material.password,
        socks5_url: material.socks5_url,
        http_url: material.http_url,
        pending,
    }))
}

#[cfg(test)]
mod tests {
    //! P11 coverage audit: WG rate API tests live here because
    //! `/api/users/:id/wg/rate` is user-scoped. The handler owns the DB
    //! update, synchronous runtime apply, and compensating rollback behavior.

    use super::*;

    use axum::body::to_bytes;
    use nsp_core::crypto::MasterKey;
    use nsp_db::{WgPeerInsert, WgTrafficRepo};
    use nsp_wg_driver::{BackendKind, WgConfig};
    use secrecy::SecretString;
    use std::sync::{Arc, Mutex, OnceLock};

    struct WgRateSyncHook {
        user_id: String,
        rate_kbps: u32,
        fired: bool,
    }

    fn wg_rate_sync_hook() -> &'static Mutex<Option<WgRateSyncHook>> {
        static HOOK: OnceLock<Mutex<Option<WgRateSyncHook>>> = OnceLock::new();
        HOOK.get_or_init(|| Mutex::new(None))
    }

    fn wg_rate_sync_hook_lock() -> &'static tokio::sync::Mutex<()> {
        static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    fn install_wg_rate_sync_abort(user_id: &str, rate_kbps: u32) {
        *wg_rate_sync_hook().lock().expect("hook lock") = Some(WgRateSyncHook {
            user_id: user_id.to_owned(),
            rate_kbps,
            fired: false,
        });
    }

    fn clear_wg_rate_sync_abort() {
        *wg_rate_sync_hook().lock().expect("hook lock") = None;
    }

    pub(super) async fn maybe_sync_wg_rate_update(
        d: &WgDriver,
        user_id: &str,
        rate_kbps: u32,
    ) -> Result<(), WgRateApiError> {
        let should_abort = {
            let mut hook = wg_rate_sync_hook().lock().expect("hook lock");
            hook.as_mut().is_some_and(|hook| {
                if hook.user_id == user_id && hook.rate_kbps == rate_kbps && !hook.fired {
                    hook.fired = true;
                    true
                } else {
                    false
                }
            })
        };

        if should_abort {
            return Err(wg_rate_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "apply aborted",
            ));
        }

        d.sync_from_db().await.map_err(map_wg_rate_apply_error)
    }

    fn master_key() -> Arc<MasterKey> {
        let generated = MasterKey::generate();
        let b64 = SecretString::from(generated.to_base64());
        Arc::new(MasterKey::from_base64(&b64).expect("decode master key"))
    }

    fn wg_config() -> WgConfig {
        WgConfig {
            interface: "wg-test".to_owned(),
            listen_port: 51820,
            subnet: Some("10.66.66.0/24".parse().expect("subnet")),
            endpoint_host: Some("proxy.example.com".to_owned()),
            wan_interface: None,
            backend: BackendKind::Userspace,
        }
    }

    async fn pool() -> (tempfile::TempDir, nsp_db::Pool) {
        let dir = tempfile::Builder::new()
            .prefix("nsp-wg-rate-api-test-")
            .tempdir()
            .expect("temp dir");
        let pool = nsp_db::open(&dir.path().join("test.db"))
            .await
            .expect("open db");
        (dir, pool)
    }

    async fn test_state() -> (tempfile::TempDir, Arc<AppState>) {
        test_state_with_cap(5).await
    }

    async fn test_state_with_cap(max_peers_per_user: u32) -> (tempfile::TempDir, Arc<AppState>) {
        let (dir, db) = pool().await;
        let master_key = master_key();
        let wg = WgDriver::new_with_max_peers_per_user(
            wg_config(),
            db.clone(),
            master_key.clone(),
            max_peers_per_user,
            None,
        );
        wg.prepare().await.expect("prepare wg");
        (
            dir,
            Arc::new(AppState::new(db, master_key, 60, "test").with_wg(wg)),
        )
    }

    async fn test_state_with_obfuscation(enabled: bool) -> (tempfile::TempDir, Arc<AppState>) {
        const TEST_SELF_SIGNED_PIN: &str =
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let (dir, db) = pool().await;
        let master_key = master_key();
        let wg = WgDriver::new(wg_config(), db.clone(), master_key.clone(), None);
        wg.prepare().await.expect("prepare wg");
        if enabled {
            wg.set_tunnel_cert_metadata("self-signed", Some(TEST_SELF_SIGNED_PIN.to_owned()))
                .await;
        }
        (
            dir,
            Arc::new(
                AppState::new(db, master_key, 60, "test")
                    .with_wg(wg)
                    .with_obfuscation(crate::state::ObfuscationApiState {
                        policy: std::sync::Arc::new(std::sync::RwLock::new(
                            nsp_core::config::ObfuscationConfig {
                                enabled,
                                ..Default::default()
                            },
                        )),
                        cert_source: "self-signed",
                    }),
            ),
        )
    }

    async fn seed_user(state: &AppState, id: &str, name: &str) {
        UsersRepo::new(&state.db)
            .create(id, name, None, None)
            .await
            .expect("create user");
    }

    async fn seed_peer(state: &AppState) {
        seed_user(state, "u1", "alice").await;
        WgRepo::new(&state.db)
            .enable_user(
                "u1",
                WgPeerInsert {
                    id: "peer-u1".to_owned(),
                    user_id: Some("u1".to_owned()),
                    name: Some("alice".to_owned()),
                    label: None,
                    public_key: [7; 32],
                    preshared_key_enc: None,
                    allowed_ip: "10.66.66.2".to_owned(),
                    endpoint: None,
                    keepalive: None,
                },
            )
            .await
            .expect("seed wg peer");
    }

    async fn add_wg_peer_for_test(
        state: Arc<AppState>,
        user_id: &str,
        label: Option<&str>,
    ) -> WgEnableResponse {
        let body = label.map(|label| {
            Json(WgEnableRequest {
                public_key: None,
                label: Some(label.to_owned()),
            })
        });
        let (status, Json(response)) = create_wg_peer(State(state), Path(user_id.to_owned()), body)
            .await
            .expect("create wg peer");
        assert_eq!(status, StatusCode::CREATED);
        response
    }

    async fn api_error_body(err: ApiError) -> (StatusCode, serde_json::Value) {
        let response = err.into_response();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("json body");
        (status, body)
    }

    async fn api_error_code(err: ApiError) -> (StatusCode, String) {
        let (status, body) = api_error_body(err).await;
        (
            status,
            body.get("code")
                .and_then(serde_json::Value::as_str)
                .expect("code")
                .to_owned(),
        )
    }

    async fn put_rate(
        state: Arc<AppState>,
        user_id: &str,
        kbps: u32,
    ) -> Result<StatusCode, WgRateApiError> {
        put_wg_rate(
            State(state),
            Path(user_id.to_owned()),
            Ok(Json(WgRateRequest { kbps })),
        )
        .await
    }

    #[tokio::test]
    async fn create_wg_peers_enforces_cap_without_extra_row() {
        let (_dir, state) = test_state_with_cap(2).await;
        seed_user(&state, "u1", "alice").await;

        add_wg_peer_for_test(state.clone(), "u1", Some("phone")).await;
        add_wg_peer_for_test(state.clone(), "u1", Some("laptop")).await;
        let err = create_wg_peer(State(state.clone()), Path("u1".to_owned()), None)
            .await
            .expect_err("third peer exceeds cap");
        let (status, body) = api_error_body(err).await;

        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["code"], "wg-max-peers-exceeded");
        assert_eq!(body["cap"], 2);
        let Json(peers) = list_wg_peers(State(state), Path("u1".to_owned()))
            .await
            .expect("list peers");
        assert_eq!(peers.len(), 2);
    }

    #[tokio::test]
    async fn enable_wg_rejects_label_on_legacy_endpoint() {
        let (_dir, state) = test_state().await;
        seed_user(&state, "u1", "alice").await;

        let err = enable_wg(
            State(state.clone()),
            Path("u1".to_owned()),
            Some(Json(WgEnableRequest {
                public_key: None,
                label: Some("phone".to_owned()),
            })),
        )
        .await
        .expect_err("legacy endpoint rejects labels");
        let (status, body) = api_error_body(err).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], "wg-label-not-supported-on-legacy-endpoint");
        assert!(body["message"]
            .as_str()
            .expect("message")
            .contains("POST /api/users/:id/wg/peers"));
        assert_eq!(
            WgRepo::new(&state.db)
                .count_by_user("u1")
                .await
                .expect("peer count"),
            0
        );
    }

    #[tokio::test]
    async fn list_wg_peers_returns_creation_order() {
        let (_dir, state) = test_state().await;
        seed_user(&state, "u1", "alice").await;

        let first = add_wg_peer_for_test(state.clone(), "u1", Some("phone")).await;
        let second = add_wg_peer_for_test(state.clone(), "u1", Some("laptop")).await;
        let Json(peers) = list_wg_peers(State(state), Path("u1".to_owned()))
            .await
            .expect("list peers");

        assert_eq!(
            peers.into_iter().map(|p| p.id).collect::<Vec<_>>(),
            vec![first.peer.id, second.peer.id]
        );
    }

    #[tokio::test]
    async fn get_wg_peer_returns_404_for_cross_user_peer() {
        let (_dir, state) = test_state().await;
        seed_user(&state, "u1", "alice").await;
        seed_user(&state, "u2", "bob").await;
        let peer = add_wg_peer_for_test(state.clone(), "u2", None).await;

        let err = get_wg_peer(State(state), Path(("u1".to_owned(), peer.peer.id.clone())))
            .await
            .expect_err("cross-user peer must 404");

        assert_eq!(err.into_response().status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn wg_tunnel_enable_rotate_disable_roundtrip() {
        let (_dir, state) = test_state_with_obfuscation(true).await;
        seed_user(&state, "u1", "alice").await;
        let peer = add_wg_peer_for_test(state.clone(), "u1", None).await;

        let (status, Json(created)) = enable_wg_tunnel(
            State(state.clone()),
            Path(("u1".to_owned(), peer.peer.id.clone())),
        )
        .await
        .expect("enable tunnel");
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(created.profile.psk.as_deref(), Some(created.psk.as_str()));
        assert_eq!(created.profile.alpn, "nspwg/1");
        assert_eq!(
            created.profile.pin.as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert!(created.profile.wg_quick.contains("MTU = 1280"));

        let Json(rotated) = rotate_wg_tunnel(
            State(state.clone()),
            Path(("u1".to_owned(), peer.peer.id.clone())),
        )
        .await
        .expect("rotate tunnel");
        assert_ne!(created.psk, rotated.psk);

        assert_eq!(
            disable_wg_tunnel(
                State(state.clone()),
                Path(("u1".to_owned(), peer.peer.id.clone())),
            )
            .await
            .expect("disable tunnel"),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            WgRepo::new(&state.db)
                .count_tunnel_enabled()
                .await
                .expect("count tunnel enabled"),
            0
        );
    }

    #[tokio::test]
    async fn wg_tunnel_cross_user_peer_returns_404() {
        let (_dir, state) = test_state_with_obfuscation(true).await;
        seed_user(&state, "u1", "alice").await;
        seed_user(&state, "u2", "bob").await;
        let peer = add_wg_peer_for_test(state.clone(), "u2", None).await;

        let err = enable_wg_tunnel(State(state), Path(("u1".to_owned(), peer.peer.id.clone())))
            .await
            .expect_err("cross-user peer must 404");
        assert_eq!(err.into_response().status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn wg_tunnel_mutation_returns_503_when_obfuscation_disabled() {
        let (_dir, state) = test_state_with_obfuscation(false).await;
        seed_user(&state, "u1", "alice").await;
        let peer = add_wg_peer_for_test(state.clone(), "u1", None).await;

        let err = enable_wg_tunnel(State(state), Path(("u1".to_owned(), peer.peer.id.clone())))
            .await
            .expect_err("disabled obfuscation must reject mutations");
        assert_eq!(
            err.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn delete_wg_peer_updates_user_enabled_only_for_last_peer() {
        let (_dir, state) = test_state().await;
        seed_user(&state, "u1", "alice").await;
        let first = add_wg_peer_for_test(state.clone(), "u1", Some("phone")).await;
        let second = add_wg_peer_for_test(state.clone(), "u1", Some("laptop")).await;

        assert_eq!(
            delete_wg_peer(
                State(state.clone()),
                Path(("u1".to_owned(), first.peer.id.clone())),
            )
            .await
            .expect("delete first"),
            StatusCode::NO_CONTENT
        );
        let Json(user) = get_user(State(state.clone()), Path("u1".to_owned()))
            .await
            .expect("get user");
        assert!(user.wg_enabled);

        assert_eq!(
            delete_wg_peer(
                State(state.clone()),
                Path(("u1".to_owned(), second.peer.id.clone())),
            )
            .await
            .expect("delete second"),
            StatusCode::NO_CONTENT
        );
        let Json(user) = get_user(State(state), Path("u1".to_owned()))
            .await
            .expect("get user");
        assert!(!user.wg_enabled);
    }

    #[tokio::test]
    async fn rotate_wg_requires_peer_id_when_user_has_multiple_peers() {
        let (_dir, state) = test_state().await;
        seed_user(&state, "u1", "alice").await;
        add_wg_peer_for_test(state.clone(), "u1", None).await;
        add_wg_peer_for_test(state.clone(), "u1", None).await;

        let err = rotate_wg(State(state), Path("u1".to_owned()), None)
            .await
            .expect_err("multi-peer rotate needs peer id");
        let (status, code) = api_error_code(err).await;

        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(code, "wg-multi-peer-needs-peer-id");
    }

    #[tokio::test]
    async fn patch_wg_peer_label_sets_and_clears_label() {
        let (_dir, state) = test_state().await;
        seed_user(&state, "u1", "alice").await;
        let peer = add_wg_peer_for_test(state.clone(), "u1", None).await;

        assert_eq!(
            patch_wg_peer(
                State(state.clone()),
                Path(("u1".to_owned(), peer.peer.id.clone())),
                Some(Json(WgPeerLabelRequest {
                    label: Some("phone".to_owned()),
                })),
            )
            .await
            .expect("patch label"),
            StatusCode::NO_CONTENT
        );
        let Json(detail) = get_wg_peer(
            State(state.clone()),
            Path(("u1".to_owned(), peer.peer.id.clone())),
        )
        .await
        .expect("get peer");
        assert_eq!(detail.label.as_deref(), Some("phone"));

        assert_eq!(
            patch_wg_peer(
                State(state.clone()),
                Path(("u1".to_owned(), peer.peer.id.clone())),
                Some(Json(WgPeerLabelRequest {
                    label: Some(String::new()),
                })),
            )
            .await
            .expect("clear label"),
            StatusCode::NO_CONTENT
        );
        let Json(detail) = get_wg_peer(State(state), Path(("u1".to_owned(), peer.peer.id.clone())))
            .await
            .expect("get peer");
        assert!(detail.label.is_none());
    }

    #[tokio::test]
    async fn put_wg_peer_rate_updates_only_target_peer() {
        let (_dir, state) = test_state().await;
        seed_user(&state, "u1", "alice").await;
        let first = add_wg_peer_for_test(state.clone(), "u1", None).await;
        let second = add_wg_peer_for_test(state.clone(), "u1", None).await;

        assert_eq!(
            put_wg_peer_rate(
                State(state.clone()),
                Path(("u1".to_owned(), first.peer.id.clone())),
                Ok(Json(WgRateRequest { kbps: 2048 })),
            )
            .await
            .expect("put peer rate"),
            StatusCode::NO_CONTENT
        );

        let repo = WgRepo::new(&state.db);
        assert_eq!(
            repo.get_rate(&first.peer.id).await.expect("first rate"),
            2048
        );
        assert_eq!(
            repo.get_rate(&second.peer.id).await.expect("second rate"),
            0
        );
    }

    #[tokio::test]
    async fn wg_traffic_sums_peers_and_uses_latest_handshake() {
        let (_dir, state) = test_state().await;
        seed_user(&state, "u1", "alice").await;
        let first = add_wg_peer_for_test(state.clone(), "u1", None).await;
        let second = add_wg_peer_for_test(state.clone(), "u1", None).await;
        let traffic = WgTrafficRepo::new(&state.db);
        traffic
            .record(&first.peer.id, 100, 200, Some(1_700_000_010), 1_700_000_100)
            .await
            .expect("record first traffic");
        traffic
            .record(&second.peer.id, 50, 75, Some(1_700_000_020), 1_700_000_100)
            .await
            .expect("record second traffic");

        let Json(body) = wg_traffic(
            State(state),
            Path("u1".to_owned()),
            axum::extract::Query(TrafficQuery {
                since: Some(0),
                limit: Some(10),
            }),
        )
        .await
        .expect("wg traffic");

        assert_eq!(body.peer_id, first.peer.id);
        assert_eq!(body.total_rx_bytes, 150);
        assert_eq!(body.total_tx_bytes, 275);
        assert_eq!(body.last_handshake_at, Some(1_700_000_020));
        assert_eq!(body.samples.len(), 1);
        assert_eq!(body.samples[0].rx_bytes, 100);
        assert_eq!(body.samples[0].tx_bytes, 200);
    }

    #[tokio::test]
    async fn put_user_rate_persists_and_returns_204() {
        let (_dir, state) = test_state().await;
        seed_peer(&state).await;

        assert_eq!(
            put_rate(state.clone(), "u1", 768).await.expect("put rate"),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            WgRepo::new(&state.db)
                .get_by_user("u1")
                .await
                .expect("get peer")
                .expect("peer")
                .rate_kbps,
            768
        );
    }

    #[tokio::test]
    async fn enable_wg_is_idempotent_under_concurrent_first_enables() {
        let (_dir, state) = test_state().await;
        seed_user(&state, "u1", "alice").await;

        let barrier = Arc::new(tokio::sync::Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let state = Arc::clone(&state);
            let barrier = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                let (status, Json(response)) = enable_wg(State(state), Path("u1".to_owned()), None)
                    .await
                    .expect("enable wg");
                (status, response)
            }));
        }

        let mut responses = Vec::new();
        for handle in handles {
            responses.push(handle.await.expect("enable task"));
        }

        assert_eq!(
            WgRepo::new(&state.db)
                .count_by_user("u1")
                .await
                .expect("peer count"),
            1
        );
        let created = responses
            .iter()
            .filter(|(status, response)| {
                *status == StatusCode::CREATED && response.secrets.is_some()
            })
            .collect::<Vec<_>>();
        assert_eq!(created.len(), 1);
        let created_peer_id = created[0].1.peer.id.as_str();
        let existing = responses
            .iter()
            .filter(|(status, response)| *status == StatusCode::OK && response.secrets.is_none())
            .collect::<Vec<_>>();
        assert_eq!(existing.len(), 3);
        assert!(existing
            .iter()
            .all(|(_, response)| response.peer.id == created_peer_id));
    }

    #[tokio::test]
    async fn enable_wg_response_includes_existing_rate() {
        let (_dir, state) = test_state().await;
        seed_peer(&state).await;
        WgRepo::new(&state.db)
            .set_rate("peer-u1", 768)
            .await
            .expect("set rate");

        let (status, Json(response)) = enable_wg(State(state), Path("u1".to_owned()), None)
            .await
            .expect("enable wg");

        assert_eq!(status, StatusCode::OK);
        assert_eq!(response.peer.rate_kbps, 768);
        assert!(response.secrets.is_none());
    }

    #[tokio::test]
    async fn rotate_wg_response_includes_existing_rate() {
        let (_dir, state) = test_state().await;
        seed_peer(&state).await;
        WgRepo::new(&state.db)
            .set_rate("peer-u1", 512)
            .await
            .expect("set rate");

        let Json(response) = rotate_wg(State(state), Path("u1".to_owned()), None)
            .await
            .expect("rotate wg");

        assert_eq!(response.peer.rate_kbps, 512);
        assert!(response.secrets.is_some());
    }

    #[test]
    fn nsp_example_omits_dev_only_wireguard_rate_doc_path() {
        assert!(!include_str!("../../../nsp.example.toml")
            .contains("docs/operations/wireguard-rate.md"));
    }

    #[tokio::test]
    async fn put_user_wg_rate_rolls_back_db_when_runtime_apply_aborts() {
        let _hook_guard = wg_rate_sync_hook_lock().lock().await;
        let (_dir, state) = test_state().await;
        seed_peer(&state).await;
        let repo = WgRepo::new(&state.db);
        repo.set_rate("peer-u1", 256)
            .await
            .expect("set old wg rate");
        install_wg_rate_sync_abort("u1", 913);

        let err = put_rate(state.clone(), "u1", 913)
            .await
            .expect_err("apply abort should fail");
        clear_wg_rate_sync_abort();

        assert_eq!(
            err.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            WgRepo::new(&state.db)
                .get_by_user("u1")
                .await
                .expect("get peer")
                .expect("peer")
                .rate_kbps,
            256
        );
    }

    #[tokio::test]
    async fn put_user_rate_rejects_over_1_000_000() {
        let (_dir, state) = test_state().await;
        let err = put_rate(state, "u1", 1_000_001)
            .await
            .expect_err("rate must reject");
        assert_eq!(err.into_response().status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn put_user_rate_returns_404_when_user_missing() {
        let (_dir, state) = test_state().await;
        let err = put_rate(state, "missing", 768)
            .await
            .expect_err("missing user");
        assert_eq!(err.into_response().status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn get_user_rate_returns_zero_when_no_row() {
        let (_dir, state) = test_state().await;
        let Json(body) = get_wg_rate(State(state), Path("u1".to_owned()))
            .await
            .expect("get rate");
        assert_eq!(body.kbps, 0);
    }

    #[tokio::test]
    async fn get_user_rate_round_trip() {
        let (_dir, state) = test_state().await;
        seed_peer(&state).await;
        assert_eq!(
            put_rate(state.clone(), "u1", 2048).await.expect("put rate"),
            StatusCode::NO_CONTENT
        );
        let Json(body) = get_wg_rate(State(state), Path("u1".to_owned()))
            .await
            .expect("get rate");
        assert_eq!(body.kbps, 2048);
    }
}

#[derive(Debug, Serialize)]
pub struct ProxyTrafficResponse {
    pub user_id: String,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub updated_at: i64,
    pub samples: Vec<ProxyTrafficSampleDto>,
}

#[derive(Debug, Serialize)]
pub struct ProxyTrafficSampleDto {
    pub bucket_ts: i64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

impl From<ProxyTrafficSample> for ProxyTrafficSampleDto {
    fn from(s: ProxyTrafficSample) -> Self {
        Self {
            bucket_ts: s.bucket_ts,
            rx_bytes: s.rx_bytes,
            tx_bytes: s.tx_bytes,
        }
    }
}

fn empty_proxy_summary(user_id: &str) -> ProxyTrafficSummary {
    ProxyTrafficSummary {
        user_id: user_id.to_owned(),
        ..Default::default()
    }
}

async fn proxy_traffic(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    axum::extract::Query(q): axum::extract::Query<TrafficQuery>,
) -> Result<Json<ProxyTrafficResponse>, ApiError> {
    let users = UsersRepo::new(&state.db);
    let user = users.get(&id).await?.ok_or(ApiError::NotFound)?;
    if !user.proxy_enabled {
        return Err(ApiError::NotFound);
    }
    let d = proxy_driver(&state)?;
    let summary = d
        .traffic_summary(&id)
        .await?
        .unwrap_or_else(|| empty_proxy_summary(&id));
    let samples = d
        .traffic_samples(&id, q.since.unwrap_or(0), q.limit.unwrap_or(168))
        .await?;
    Ok(Json(ProxyTrafficResponse {
        user_id: id,
        total_rx_bytes: summary.total_rx_bytes,
        total_tx_bytes: summary.total_tx_bytes,
        updated_at: summary.updated_at,
        samples: samples
            .into_iter()
            .map(ProxyTrafficSampleDto::from)
            .collect(),
    }))
}
