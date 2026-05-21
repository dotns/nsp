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

use std::sync::Arc;

use axum::{
    extract::{rejection::JsonRejection, Path, State},
    http::{header, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use nsp_db::{DbError, UserRow, UserSource, UsersRepo, WgRepo};
use nsp_proxy_driver::{ProxyDriver, ProxyTrafficSample, ProxyTrafficSummary};
use nsp_ss_driver::{SsDriver, SsTrafficSample, SsTrafficSummary};
use nsp_wg_driver::{PeerSecrets, PeerView, WgDriver, WgError, WgTrafficSample, WgTrafficSummary};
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
            public_key: B64.encode(p.public_key.to_bytes()),
            allowed_ip: p.allowed_ip.to_string(),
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
    let users = UsersRepo::new(&state.db);
    let user = users.get(&id).await?.ok_or(ApiError::NotFound)?;
    if !user.wg_enabled {
        return Err(ApiError::NotFound);
    }
    let row = WgRepo::new(&state.db)
        .get_by_user(&id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let d = wg_driver(&state)?;
    let peers = d.list_peers().await?;
    let peer = peers
        .into_iter()
        .find(|p| p.id == row.id)
        .ok_or(ApiError::NotFound)?;
    Ok(Json(WgPeerDto::from(peer).with_rate_kbps(row.rate_kbps)))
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

async fn enable_wg(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Option<Json<WgEnableRequest>>,
) -> Result<(StatusCode, Json<WgEnableResponse>), ApiError> {
    // Verify the user exists up-front so 404 beats any driver-level state.
    let users = UsersRepo::new(&state.db);
    if users.get(&id).await?.is_none() {
        return Err(ApiError::NotFound);
    }

    let req = body.map(|Json(r)| r).unwrap_or_default();
    let public_key = parse_wg_public_key(req.public_key)?;

    let d = wg_driver(&state)?;
    let (view, secrets) = d.enable_user_wg(&id, public_key).await?;
    let rate_kbps = WgRepo::new(&state.db).get_rate(&view.id).await?;
    state.notify_reconciler();
    let pending = !d.is_running().await;
    Ok((
        StatusCode::CREATED,
        Json(WgEnableResponse {
            user_id: id,
            peer: WgPeerDto::from(view).with_rate_kbps(rate_kbps),
            secrets: secrets.map(WgPeerSecretsDto::from),
            pending,
        }),
    ))
}

async fn disable_wg(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<AckResponse>, ApiError> {
    let users = UsersRepo::new(&state.db);
    if users.get(&id).await?.is_none() {
        return Err(ApiError::NotFound);
    }
    let d = wg_driver(&state)?;
    d.disable_user_wg(&id).await?;
    state.notify_reconciler();
    let pending = !d.is_running().await;
    Ok(Json(AckResponse { pending }))
}

async fn wg_traffic(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    axum::extract::Query(q): axum::extract::Query<TrafficQuery>,
) -> Result<Json<WgTrafficResponse>, ApiError> {
    let users = UsersRepo::new(&state.db);
    if users.get(&id).await?.is_none() {
        return Err(ApiError::NotFound);
    }
    let peer = WgRepo::new(&state.db)
        .get_by_user(&id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let d = wg_driver(&state)?;
    let summary = d
        .traffic_summary(&peer.id)
        .await?
        .unwrap_or_else(|| empty_summary(&peer.id));
    let samples = d
        .traffic_samples(&peer.id, q.since.unwrap_or(0), q.limit.unwrap_or(168))
        .await?;
    Ok(Json(WgTrafficResponse {
        user_id: id,
        peer_id: peer.id,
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
    let users = UsersRepo::new(&state.db);
    let user = users.get(&id).await?.ok_or(ApiError::NotFound)?;
    if !user.wg_enabled {
        return Err(ApiError::NotFound);
    }
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let public_key = parse_wg_public_key(req.public_key)?;

    let d = wg_driver(&state)?;
    let (view, secrets) = d.rotate_user_wg(&id, public_key).await?;
    let rate_kbps = WgRepo::new(&state.db).get_rate(&view.id).await?;
    state.notify_reconciler();
    let pending = !d.is_running().await;
    Ok(Json(WgEnableResponse {
        user_id: id,
        peer: WgPeerDto::from(view).with_rate_kbps(rate_kbps),
        secrets: Some(WgPeerSecretsDto::from(secrets)),
        pending,
    }))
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

    use nsp_core::crypto::MasterKey;
    use nsp_db::WgPeerInsert;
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

    async fn pool() -> nsp_db::Pool {
        let dir = std::env::temp_dir().join(format!(
            "nsp-wg-rate-api-test-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        nsp_db::open(&dir.join("test.db")).await.expect("open db")
    }

    async fn test_state() -> Arc<AppState> {
        let db = pool().await;
        let master_key = master_key();
        let wg = WgDriver::new(wg_config(), db.clone(), master_key.clone());
        wg.prepare().await.expect("prepare wg");
        Arc::new(AppState::new(db, master_key, 60, "test").with_wg(wg))
    }

    async fn seed_peer(state: &AppState) {
        UsersRepo::new(&state.db)
            .create("u1", "alice", None, None)
            .await
            .expect("create user");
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
    async fn put_user_rate_persists_and_returns_204() {
        let state = test_state().await;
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
    async fn enable_wg_response_includes_existing_rate() {
        let state = test_state().await;
        seed_peer(&state).await;
        WgRepo::new(&state.db)
            .set_rate("peer-u1", 768)
            .await
            .expect("set rate");

        let (status, Json(response)) = enable_wg(State(state), Path("u1".to_owned()), None)
            .await
            .expect("enable wg");

        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(response.peer.rate_kbps, 768);
        assert!(response.secrets.is_none());
    }

    #[tokio::test]
    async fn rotate_wg_response_includes_existing_rate() {
        let state = test_state().await;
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
        let state = test_state().await;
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
        let err = put_rate(test_state().await, "u1", 1_000_001)
            .await
            .expect_err("rate must reject");
        assert_eq!(err.into_response().status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn put_user_rate_returns_404_when_user_missing() {
        let err = put_rate(test_state().await, "missing", 768)
            .await
            .expect_err("missing user");
        assert_eq!(err.into_response().status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn get_user_rate_returns_zero_when_no_row() {
        let state = test_state().await;
        let Json(body) = get_wg_rate(State(state), Path("u1".to_owned()))
            .await
            .expect("get rate");
        assert_eq!(body.kbps, 0);
    }

    #[tokio::test]
    async fn get_user_rate_round_trip() {
        let state = test_state().await;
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
