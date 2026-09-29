//! `/api/protocol/ss/{status,start,stop}` — protocol-service routes for
//! the Shadowsocks driver.
//!
//! User-scoped operations (list, create, delete, rotate, config, QR)
//! live on `/api/users/:id/ss/*` and are served from `users.rs`. Keeping
//! this module protocol-only means there is exactly one way to reach
//! any given user resource.

use std::sync::Arc;

use axum::{
    extract::{rejection::JsonRejection, Path, State},
    http::{header, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use nsp_db::{AuditRepo, DbError, SsRepo};
use nsp_ss_driver::{driver::SsSlotSnapshot, validate_port_bind, SsDriver, SsSnapshot};
use serde::{de, Deserialize, Serialize};

use crate::{error::ApiError, routes::require_auth, state::AppState};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/status", get(status))
        .route("/start", post(start))
        .route("/stop", post(stop))
}

/// Router with the JWT auth middleware applied. Used by the top-level
/// `nest("/api/protocol/ss", ...)` call in `lib.rs`.
pub fn protected_router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    router().route_layer(middleware::from_fn_with_state(state, require_auth))
}

pub fn admin_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/ss/status", get(status))
        .route("/api/ss/users/:id/port-preflight", post(port_preflight))
        .route("/api/users/:id/ss/port", put(put_user_port))
        .route(
            "/api/users/:id/ss/rate",
            get(get_user_rate).put(put_user_rate),
        )
}

pub fn protected_admin_router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    admin_router().route_layer(middleware::from_fn_with_state(state, require_auth))
}

fn driver(state: &AppState) -> Result<&SsDriver, ApiError> {
    state
        .ss_driver
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("shadowsocks driver not initialised".to_owned()))
}

// ---------- payloads ----------

#[derive(Debug, Serialize)]
pub struct StatusResponse {
    pub running: bool,
    pub listen_port: u16,
    pub public_host: String,
    pub method: String,
    pub users: u64,
    pub reload_count: u64,
    pub last_swap_ms: u64,
    pub slots: Vec<StatusSlot>,
    pub udp_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_disabled_reason: Option<String>,
    /// Preflight availability (cached briefly). `false` when the driver
    /// cannot be (re)started right now.
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct StatusSlot {
    pub port: u16,
    pub users: Vec<String>,
    pub rate_kbps: u32,
    pub shaper_backend: &'static str,
}

impl From<SsSnapshot> for StatusResponse {
    fn from(s: SsSnapshot) -> Self {
        Self {
            running: s.running,
            listen_port: s.listen_port,
            public_host: s.public_host,
            method: s.method,
            users: s.users,
            reload_count: s.reload_count,
            last_swap_ms: s.last_swap_ms,
            slots: slot_response(s.slots),
            udp_enabled: s.udp_enabled,
            udp_disabled_reason: s.udp_disabled_reason,
            available: true,
            reason: None,
        }
    }
}

const PORT_FIELD_REQUIRED: &str = "port field is required (use null to clear)";
const MAX_RATE_KBPS: u32 = 1_000_000;
const RATE_OUT_OF_RANGE: &str = "ss rate_kbps must be between 0 and 1000000";
const RATE_REQUIRES_OWN_PORT: &str =
    "per-user SS rate requires the user to own a port; set one via PUT /api/users/{id}/ss/port first";
const PORT_CLEAR_REQUIRES_ZERO_RATE: &str =
    "clearing the SS port requires the rate cap to be 0; set rate to 0 first via PUT /api/users/{id}/ss/rate or pass a non-null port";

#[derive(Debug)]
struct SetPortRequest {
    port: Option<u16>,
}

#[derive(Debug, Default)]
enum ExplicitOption<T> {
    #[default]
    Absent,
    Present(Option<T>),
}

fn deserialize_explicit_option<'de, D, T>(de: D) -> Result<ExplicitOption<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(ExplicitOption::Present(Option::<T>::deserialize(de)?))
}

impl<'de> Deserialize<'de> for SetPortRequest {
    fn deserialize<D>(de: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawSetPortRequest {
            #[serde(default, deserialize_with = "deserialize_explicit_option")]
            port: ExplicitOption<u16>,
        }

        match RawSetPortRequest::deserialize(de)?.port {
            ExplicitOption::Present(port) => Ok(Self { port }),
            ExplicitOption::Absent => Err(de::Error::custom(PORT_FIELD_REQUIRED)),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PortPreflightRequest {
    port: u16,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetRateRequest {
    kbps: u32,
}

#[derive(Debug, Serialize)]
struct PortPreflightResponse {
    ok: bool,
}

#[derive(Debug, Serialize)]
struct RateResponse {
    kbps: u32,
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
}

#[derive(Debug)]
enum PortApiError {
    BadRequest(String),
    Conflict(String),
    NotFound,
    ApplyAborted(String),
    Unavailable(String),
    Internal(String),
}

impl PortApiError {
    fn bad_request(msg: &'static str) -> Self {
        Self::BadRequest(msg.to_owned())
    }

    fn conflict(msg: &'static str) -> Self {
        Self::Conflict(msg.to_owned())
    }
}

impl From<DbError> for PortApiError {
    fn from(err: DbError) -> Self {
        match err {
            DbError::NotFound => Self::NotFound,
            DbError::Invalid(msg) if msg.contains("already in use") => {
                Self::conflict("port already in use")
            }
            DbError::Invalid(msg) if msg.contains("default listener") => {
                Self::Conflict("use null to share the default port".to_owned())
            }
            DbError::Invalid(msg) => Self::BadRequest(msg),
            other => {
                tracing::error!(error = %other, "ss port api database error");
                Self::Internal("internal error".to_owned())
            }
        }
    }
}

impl From<nsp_ss_driver::SsError> for PortApiError {
    fn from(err: nsp_ss_driver::SsError) -> Self {
        match err {
            nsp_ss_driver::SsError::NotFound => Self::NotFound,
            nsp_ss_driver::SsError::Invalid(msg) => Self::BadRequest(msg),
            nsp_ss_driver::SsError::Db(db) => Self::from(db),
            nsp_ss_driver::SsError::NotRunning | nsp_ss_driver::SsError::Apply(_) => {
                Self::Unavailable(err.to_string())
            }
            nsp_ss_driver::SsError::ApplyAborted => Self::ApplyAborted(err.to_string()),
            other => {
                tracing::error!(error = %other, "ss port api driver error");
                Self::Internal("internal error".to_owned())
            }
        }
    }
}

impl IntoResponse for PortApiError {
    fn into_response(self) -> Response {
        let (status, error) = match self {
            Self::BadRequest(error) => (StatusCode::BAD_REQUEST, error),
            Self::Conflict(error) => (StatusCode::CONFLICT, error),
            Self::NotFound => (StatusCode::NOT_FOUND, "user not found".to_owned()),
            Self::ApplyAborted(error) => {
                let mut response =
                    (StatusCode::SERVICE_UNAVAILABLE, Json(ErrorBody { error })).into_response();
                response.headers_mut().insert(
                    header::RETRY_AFTER,
                    "5".parse().expect("static Retry-After header is valid"),
                );
                return response;
            }
            Self::Unavailable(error) => (StatusCode::SERVICE_UNAVAILABLE, error),
            Self::Internal(error) => (StatusCode::INTERNAL_SERVER_ERROR, error),
        };
        (status, Json(ErrorBody { error })).into_response()
    }
}

struct PortPolicy {
    bind: std::net::IpAddr,
    default_port: u16,
    range: nsp_core::config::PortRange,
}

async fn port_policy(driver: &SsDriver) -> PortPolicy {
    PortPolicy {
        bind: driver.listen_bind().await,
        default_port: driver.listen_port().await,
        range: driver.port_range(),
    }
}

fn validate_port_policy(port: u16, policy: &PortPolicy) -> Result<(), PortApiError> {
    if port < policy.range.low || port > policy.range.high {
        return Err(PortApiError::bad_request(
            "port outside shadowsocks.port_range",
        ));
    }
    if port == policy.default_port {
        return Err(PortApiError::bad_request(
            "use null to share the default port",
        ));
    }
    Ok(())
}

async fn ensure_port_available_for_user(
    repo: &SsRepo<'_>,
    user_id: &str,
    port: u16,
) -> Result<(), PortApiError> {
    if repo.get_port(user_id).await? == Some(port) {
        return Ok(());
    }
    if repo.port_in_use(port).await? {
        return Err(PortApiError::conflict("port already in use"));
    }
    Ok(())
}

async fn ensure_ss_user_exists(repo: &SsRepo<'_>, user_id: &str) -> Result<(), PortApiError> {
    if repo.get_user(user_id).await?.is_none() {
        return Err(PortApiError::NotFound);
    }
    Ok(())
}

fn map_port_bind_error(err: std::io::Error) -> PortApiError {
    if err.kind() == std::io::ErrorKind::AddrInUse {
        PortApiError::conflict("port already in use")
    } else {
        PortApiError::Unavailable(err.to_string())
    }
}

fn ensure_port_bindable(bind: std::net::IpAddr, port: u16) -> Result<(), PortApiError> {
    validate_port_bind(bind, port).map_err(map_port_bind_error)
}

fn map_set_port_json_rejection(err: JsonRejection) -> PortApiError {
    let detail = err.body_text();
    if detail.contains(PORT_FIELD_REQUIRED) {
        PortApiError::BadRequest(PORT_FIELD_REQUIRED.to_owned())
    } else {
        PortApiError::BadRequest(detail)
    }
}

fn map_json_rejection(err: JsonRejection) -> PortApiError {
    PortApiError::BadRequest(err.body_text())
}

fn validate_rate(kbps: u32) -> Result<(), PortApiError> {
    if kbps > MAX_RATE_KBPS {
        return Err(PortApiError::BadRequest(RATE_OUT_OF_RANGE.to_owned()));
    }
    Ok(())
}

fn slot_response(mut slots: Vec<SsSlotSnapshot>) -> Vec<StatusSlot> {
    for slot in &mut slots {
        slot.users.sort();
    }
    slots.sort_by_key(|slot| slot.port);
    slots
        .into_iter()
        .map(|slot| StatusSlot {
            port: slot.port,
            users: slot.users,
            rate_kbps: slot.rate_kbps,
            shaper_backend: slot.shaper_backend,
        })
        .collect()
}

// ---------- handlers ----------

async fn status(State(state): State<Arc<AppState>>) -> Json<StatusResponse> {
    let Some(d) = state.ss_driver.as_ref() else {
        return Json(StatusResponse {
            running: false,
            listen_port: 0,
            public_host: String::new(),
            method: String::new(),
            users: 0,
            reload_count: 0,
            last_swap_ms: 0,
            slots: Vec::new(),
            udp_enabled: false,
            udp_disabled_reason: None,
            available: false,
            reason: Some("shadowsocks disabled in configuration".to_owned()),
        });
    };
    let snap = d.status().await;
    let avail = d.availability().await;
    let mut resp: StatusResponse = snap.into();
    resp.available = avail.available;
    resp.reason = avail.reason;
    Json(resp)
}

async fn get_user_rate(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<RateResponse>, PortApiError> {
    let repo = SsRepo::new(&state.db);
    let kbps = repo.get_rate(&id).await?.unwrap_or(0);
    Ok(Json(RateResponse { kbps }))
}

async fn put_user_rate(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    req: Result<Json<SetRateRequest>, JsonRejection>,
) -> Result<StatusCode, PortApiError> {
    let Json(req) = req.map_err(map_json_rejection)?;
    validate_rate(req.kbps)?;
    let d = state.ss_driver.as_ref().ok_or_else(|| {
        PortApiError::Unavailable("shadowsocks driver not initialised".to_owned())
    })?;
    let _mutation_guard = d.lock_user_mutation(&id).await;
    let repo = SsRepo::new(&state.db);
    ensure_ss_user_exists(&repo, &id).await?;
    if req.kbps != 0 && repo.get_port(&id).await?.is_none() {
        return Err(PortApiError::Conflict(RATE_REQUIRES_OWN_PORT.to_owned()));
    }
    let old_rate = repo.get_rate(&id).await?.unwrap_or(0);
    if !repo.set_rate(&id, req.kbps).await? {
        return Err(PortApiError::NotFound);
    }
    if let Err(err) = sync_rate_update(d, &id, req.kbps).await {
        match repo.set_rate(&id, old_rate).await {
            Ok(true) => {
                if let Err(resync_err) = sync_rate_update(d, &id, old_rate).await {
                    tracing::error!(
                        user_id = %id,
                        error = %resync_err,
                        "ss rate rollback resync failed"
                    );
                }
            }
            Ok(false) => {
                tracing::error!(user_id = %id, "ss rate rollback skipped: credential missing");
            }
            Err(rollback_err) => {
                tracing::error!(
                    user_id = %id,
                    error = %rollback_err,
                    "ss rate rollback failed"
                );
            }
        }
        return Err(err.into());
    }
    state.notify_reconciler();
    Ok(StatusCode::NO_CONTENT)
}

async fn put_user_port(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    req: Result<Json<SetPortRequest>, JsonRejection>,
) -> Result<StatusCode, PortApiError> {
    let Json(req) = req.map_err(map_set_port_json_rejection)?;
    let d = state.ss_driver.as_ref().ok_or_else(|| {
        PortApiError::Unavailable("shadowsocks driver not initialised".to_owned())
    })?;
    let _mutation_guard = d.lock_user_mutation(&id).await;
    let policy = port_policy(d).await;
    let repo = SsRepo::new(&state.db);
    ensure_ss_user_exists(&repo, &id).await?;
    let old_port = repo.get_port(&id).await?;
    let current_rate = repo.get_rate(&id).await?.unwrap_or(0);
    if req.port.is_none() && current_rate > 0 {
        AuditRepo::new(&state.db)
            .append(
                "api",
                "ss.port.clear_rejected",
                Some(&id),
                Some(PORT_CLEAR_REQUIRES_ZERO_RATE),
            )
            .await?;
        return Err(PortApiError::Conflict(
            PORT_CLEAR_REQUIRES_ZERO_RATE.to_owned(),
        ));
    }
    if let Some(port) = req.port {
        validate_port_policy(port, &policy)?;
        if old_port != Some(port) {
            ensure_port_available_for_user(&repo, &id, port).await?;
            ensure_port_bindable(policy.bind, port)?;
        }
    }

    if !repo.set_port(&id, req.port).await? {
        return Err(PortApiError::NotFound);
    }
    if let Err(err) = sync_port_update(d, &id, req.port).await {
        match repo.set_port(&id, old_port).await {
            Ok(true) => {
                if let Err(resync_err) = sync_port_update(d, &id, old_port).await {
                    tracing::error!(
                        user_id = %id,
                        error = %resync_err,
                        "ss port rollback resync failed"
                    );
                }
            }
            Ok(false) => {
                tracing::error!(user_id = %id, "ss port rollback skipped: credential missing");
            }
            Err(rollback_err) => {
                tracing::error!(
                    user_id = %id,
                    error = %rollback_err,
                    "ss port rollback failed"
                );
            }
        }
        return Err(err.into());
    }
    state.notify_reconciler();
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(not(test))]
async fn sync_port_update(
    d: &SsDriver,
    _user_id: &str,
    _port: Option<u16>,
) -> Result<(), nsp_ss_driver::SsError> {
    d.sync_from_db().await
}

#[cfg(test)]
async fn sync_port_update(
    d: &SsDriver,
    user_id: &str,
    port: Option<u16>,
) -> Result<(), nsp_ss_driver::SsError> {
    tests::maybe_sync_port_update(d, user_id, port).await
}

#[cfg(not(test))]
async fn sync_rate_update(
    d: &SsDriver,
    _user_id: &str,
    _rate_kbps: u32,
) -> Result<(), nsp_ss_driver::SsError> {
    d.sync_from_db().await
}

#[cfg(test)]
async fn sync_rate_update(
    d: &SsDriver,
    user_id: &str,
    rate_kbps: u32,
) -> Result<(), nsp_ss_driver::SsError> {
    tests::maybe_sync_rate_update(d, user_id, rate_kbps).await
}

async fn port_preflight(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<PortPreflightRequest>,
) -> Result<Json<PortPreflightResponse>, PortApiError> {
    let d = state.ss_driver.as_ref().ok_or_else(|| {
        PortApiError::Unavailable("shadowsocks driver not initialised".to_owned())
    })?;
    let policy = port_policy(d).await;
    validate_port_policy(req.port, &policy)?;
    let repo = SsRepo::new(&state.db);
    ensure_ss_user_exists(&repo, &id).await?;
    if repo.get_port(&id).await? == Some(req.port) {
        // The same user's already-bound port can't be probed without false conflict.
        return Ok(Json(PortPreflightResponse { ok: true }));
    }
    ensure_port_available_for_user(&repo, &id, req.port).await?;
    ensure_port_bindable(policy.bind, req.port)?;

    Ok(Json(PortPreflightResponse { ok: true }))
}

/// Start the Shadowsocks data plane. Returns 204 on transition, 409 if
/// already running, 503 if preconditions fail.
async fn start(State(state): State<Arc<AppState>>) -> Result<StatusCode, ApiError> {
    let d = driver(&state)?;
    if d.is_running().await {
        return Err(ApiError::Conflict("shadowsocks already running".to_owned()));
    }
    let avail = d.availability().await;
    if !avail.available {
        return Err(ApiError::Unavailable(
            avail
                .reason
                .unwrap_or_else(|| "shadowsocks preconditions unmet".to_owned()),
        ));
    }
    d.start().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Stop the Shadowsocks data plane. Idempotent at the driver layer, but
/// the API returns 409 if already stopped so clients see the transition.
async fn stop(State(state): State<Arc<AppState>>) -> Result<StatusCode, ApiError> {
    let d = driver(&state)?;
    if !d.is_running().await {
        return Err(ApiError::Conflict("shadowsocks not running".to_owned()));
    }
    d.stop().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    use async_trait::async_trait;
    use axum::{
        body::{to_bytes, Body},
        http::{header, Method, Request},
    };
    use nsp_core::{auth, config::PortRange, crypto::MasterKey};
    use nsp_db::{AuditRepo, SettingsPatch, SettingsRepo, SsRepo, UsersRepo};
    use nsp_netctl::{
        DesiredClass, OwnerRanges, ReconcileReport, Result as NetctlResult, TcManager, TcOwner,
    };
    use nsp_ss_driver::SsDriverConfig;
    use secrecy::SecretString;
    use serde_json::{json, Value};
    use std::{
        net::{IpAddr, Ipv4Addr},
        sync::{Mutex, OnceLock},
        time::{Duration, Instant},
    };
    use tokio::net::{TcpListener, UdpSocket};
    use tokio::sync::Notify;
    use tower::ServiceExt as _;

    const TEST_PSK_LEN: usize = 16;

    struct UnavailableTcManager;

    #[async_trait]
    impl TcManager for UnavailableTcManager {
        fn owner_ranges(owner: TcOwner) -> OwnerRanges
        where
            Self: Sized,
        {
            owner.ranges()
        }

        async fn apply(&self, _owner: TcOwner, _desired: Vec<DesiredClass>) -> NetctlResult<()> {
            Ok(())
        }

        async fn ensure_dev_root(&self, _dev: &str) -> NetctlResult<bool> {
            Ok(false)
        }

        async fn reconcile(&self) -> NetctlResult<ReconcileReport> {
            Ok(ReconcileReport::default())
        }

        async fn remove_owner(&self, _owner: TcOwner) -> NetctlResult<()> {
            Ok(())
        }
    }

    struct PortSyncHook {
        user_id: String,
        port: u16,
        entered: Arc<Notify>,
        release: Arc<Notify>,
        fired: bool,
    }

    struct RateSyncHook {
        user_id: String,
        rate_kbps: u32,
        fired: bool,
    }

    fn port_sync_hook() -> &'static Mutex<Option<PortSyncHook>> {
        static HOOK: OnceLock<Mutex<Option<PortSyncHook>>> = OnceLock::new();
        HOOK.get_or_init(|| Mutex::new(None))
    }

    fn port_sync_hook_lock() -> &'static tokio::sync::Mutex<()> {
        static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    fn rate_sync_hook() -> &'static Mutex<Option<RateSyncHook>> {
        static HOOK: OnceLock<Mutex<Option<RateSyncHook>>> = OnceLock::new();
        HOOK.get_or_init(|| Mutex::new(None))
    }

    fn rate_sync_hook_lock() -> &'static tokio::sync::Mutex<()> {
        static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    fn install_port_sync_failure(
        user_id: &str,
        port: u16,
        entered: Arc<Notify>,
        release: Arc<Notify>,
    ) {
        *port_sync_hook().lock().expect("hook lock") = Some(PortSyncHook {
            user_id: user_id.to_owned(),
            port,
            entered,
            release,
            fired: false,
        });
    }

    fn clear_port_sync_failure() {
        *port_sync_hook().lock().expect("hook lock") = None;
    }

    fn install_rate_sync_abort(user_id: &str, rate_kbps: u32) {
        *rate_sync_hook().lock().expect("hook lock") = Some(RateSyncHook {
            user_id: user_id.to_owned(),
            rate_kbps,
            fired: false,
        });
    }

    fn clear_rate_sync_abort() {
        *rate_sync_hook().lock().expect("hook lock") = None;
    }

    pub(super) async fn maybe_sync_port_update(
        d: &SsDriver,
        user_id: &str,
        port: Option<u16>,
    ) -> Result<(), nsp_ss_driver::SsError> {
        let action = {
            let mut hook = port_sync_hook().lock().expect("hook lock");
            hook.as_mut().and_then(|hook| {
                if hook.user_id == user_id && Some(hook.port) == port && !hook.fired {
                    hook.fired = true;
                    Some((hook.entered.clone(), hook.release.clone()))
                } else {
                    None
                }
            })
        };

        if let Some((entered, release)) = action {
            entered.notify_waiters();
            release.notified().await;
            return Err(nsp_ss_driver::SsError::Apply(
                "injected port sync failure".to_owned(),
            ));
        }

        d.sync_from_db().await
    }

    pub(super) async fn maybe_sync_rate_update(
        d: &SsDriver,
        user_id: &str,
        rate_kbps: u32,
    ) -> Result<(), nsp_ss_driver::SsError> {
        let should_abort = {
            let mut hook = rate_sync_hook().lock().expect("hook lock");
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
            return Err(nsp_ss_driver::SsError::ApplyAborted);
        }

        d.sync_from_db().await
    }

    fn master_key() -> Arc<MasterKey> {
        let generated = MasterKey::generate();
        let b64 = SecretString::from(generated.to_base64());
        Arc::new(MasterKey::from_base64(&b64).expect("decode master key"))
    }

    async fn pool() -> (tempfile::TempDir, nsp_db::Pool) {
        let dir = tempfile::Builder::new()
            .prefix("nsp-ss-api-test-")
            .tempdir()
            .expect("temp dir");
        let pool = nsp_db::open(&dir.path().join("test.db"))
            .await
            .expect("open db");
        (dir, pool)
    }

    async fn test_state() -> (tempfile::TempDir, Arc<AppState>) {
        test_state_with_port(4433).await
    }

    async fn test_state_with_port(port: u16) -> (tempfile::TempDir, Arc<AppState>) {
        test_state_with_port_range(port, PortRange::default(), 1).await
    }

    async fn test_state_with_port_range(
        port: u16,
        port_range: PortRange,
        debounce_ms: u64,
    ) -> (tempfile::TempDir, Arc<AppState>) {
        test_state_with_config(
            SsDriverConfig::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                port,
                "127.0.0.1".to_owned(),
                debounce_ms,
            )
            .with_port_range(port_range),
        )
        .await
    }

    async fn test_state_with_config(cfg: SsDriverConfig) -> (tempfile::TempDir, Arc<AppState>) {
        let (dir, db) = pool().await;
        let master_key = master_key();
        let mut state = AppState::new(db.clone(), master_key.clone(), 60, "test");
        let ss = SsDriver::new(cfg, db, master_key);
        state = state.with_ss_driver(ss);
        (dir, Arc::new(state))
    }

    fn token(state: &AppState) -> String {
        auth::issue_jwt("admin", 1, 60, &state.jwt_key)
            .expect("issue jwt")
            .0
    }

    async fn send(
        state: Arc<AppState>,
        method: Method,
        uri: &str,
        bearer: Option<&str>,
        body: Option<&str>,
    ) -> axum::response::Response {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(token) = bearer {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if body.is_some() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        let req = builder
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_owned())))
            .expect("request");
        crate::router(state).oneshot(req).await.expect("response")
    }

    async fn body_json(response: axum::response::Response) -> Value {
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body bytes");
        serde_json::from_slice(&bytes).expect("json body")
    }

    async fn create_ss_user(state: &AppState, id: &str, name: &str, psk_byte: u8) {
        UsersRepo::new(&state.db)
            .create(id, name, None, None)
            .await
            .expect("create user");
        let psk = [psk_byte; TEST_PSK_LEN];
        let enc = state.master_key.data_key().seal(&psk).expect("seal psk");
        SsRepo::new(&state.db)
            .enable_user(id, &enc)
            .await
            .expect("enable ss");
    }

    async fn create_ss_user_with_port(
        state: &AppState,
        id: &str,
        name: &str,
        psk_byte: u8,
        port: Option<u16>,
    ) {
        create_ss_user(state, id, name, psk_byte).await;
        if let Some(port) = port {
            assert!(SsRepo::new(&state.db)
                .set_port(id, Some(port))
                .await
                .expect("set port"));
        }
    }

    async fn free_local_port() -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind ephemeral port");
        let port = listener.local_addr().expect("local addr").port();
        drop(listener);
        port
    }

    fn free_tcp_udp_port() -> u16 {
        loop {
            let tcp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .expect("bind ephemeral tcp port");
            let port = tcp.local_addr().expect("tcp local addr").port();
            let Ok(udp) = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)) else {
                continue;
            };
            drop(udp);
            drop(tcp);
            return port;
        }
    }

    fn distinct_free_tcp_udp_ports(count: usize) -> Vec<u16> {
        let mut ports = Vec::with_capacity(count);
        while ports.len() < count {
            let port = free_tcp_udp_port();
            if !ports.contains(&port) {
                ports.push(port);
            }
        }
        ports
    }

    fn range_for_ports(ports: &[u16]) -> PortRange {
        let low = *ports.iter().min().expect("at least one port");
        let high = *ports.iter().max().expect("at least one port");
        PortRange { low, high }
    }

    #[tokio::test]
    async fn put_port_accepts_in_range() {
        let (_dir, state) = test_state().await;
        create_ss_user(&state, "u1", "alice", 1).await;
        let tok = token(&state);

        let response = send(
            state.clone(),
            Method::PUT,
            "/api/users/u1/ss/port",
            Some(&tok),
            Some(r#"{"port":4500}"#),
        )
        .await;

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            SsRepo::new(&state.db)
                .get_port("u1")
                .await
                .expect("get port"),
            Some(4500)
        );
    }

    #[tokio::test]
    async fn put_user_port_null_accepts_when_rate_zero() {
        let (_dir, state) = test_state().await;
        create_ss_user_with_port(&state, "u1", "alice", 1, Some(4500)).await;
        let tok = token(&state);

        let response = send(
            state.clone(),
            Method::PUT,
            "/api/users/u1/ss/port",
            Some(&tok),
            Some(r#"{"port":null}"#),
        )
        .await;

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            SsRepo::new(&state.db)
                .get_port("u1")
                .await
                .expect("get port"),
            None
        );
    }

    #[tokio::test]
    async fn put_user_port_null_returns_409_when_rate_nonzero() {
        let (_dir, state) = test_state().await;
        create_ss_user_with_port(&state, "u1", "alice", 1, Some(4500)).await;
        let repo = SsRepo::new(&state.db);
        assert!(repo.set_rate("u1", 768).await.expect("seed rate"));
        let tok = token(&state);

        let response = send(
            state.clone(),
            Method::PUT,
            "/api/users/u1/ss/port",
            Some(&tok),
            Some(r#"{"port":null}"#),
        )
        .await;

        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = body_json(response).await;
        assert_eq!(body["error"], PORT_CLEAR_REQUIRES_ZERO_RATE);
        assert_eq!(repo.get_port("u1").await.expect("get port"), Some(4500));
        assert_eq!(repo.get_rate("u1").await.expect("get rate"), Some(768));
        let audit = AuditRepo::new(&state.db).list(10).await.expect("audit");
        assert!(audit.iter().any(|row| {
            row.actor == "api"
                && row.action == "ss.port.clear_rejected"
                && row.target.as_deref() == Some("u1")
                && row.detail.as_deref() == Some(PORT_CLEAR_REQUIRES_ZERO_RATE)
        }));
    }

    #[tokio::test]
    async fn put_port_rejects_missing_port_field_without_clearing_override() {
        let (_dir, state) = test_state().await;
        create_ss_user_with_port(&state, "u1", "alice", 1, Some(4500)).await;
        let tok = token(&state);

        let response = send(
            state.clone(),
            Method::PUT,
            "/api/users/u1/ss/port",
            Some(&tok),
            Some("{}"),
        )
        .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = body_json(response).await;
        assert_eq!(body["error"], PORT_FIELD_REQUIRED);
        assert_eq!(
            SsRepo::new(&state.db)
                .get_port("u1")
                .await
                .expect("get port"),
            Some(4500)
        );
    }

    #[tokio::test]
    async fn put_port_rejects_default_port() {
        let (_dir, state) = test_state().await;
        create_ss_user(&state, "u1", "alice", 1).await;
        let tok = token(&state);

        let response = send(
            state,
            Method::PUT,
            "/api/users/u1/ss/port",
            Some(&tok),
            Some(r#"{"port":4433}"#),
        )
        .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = body_json(response).await;
        assert_eq!(body["error"], "use null to share the default port");
    }

    #[tokio::test]
    async fn put_port_rejects_out_of_range() {
        let (_dir, state) = test_state().await;
        create_ss_user(&state, "u1", "alice", 1).await;
        let tok = token(&state);

        let response = send(
            state,
            Method::PUT,
            "/api/users/u1/ss/port",
            Some(&tok),
            Some(r#"{"port":5000}"#),
        )
        .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = body_json(response).await;
        assert_eq!(body["error"], "port outside shadowsocks.port_range");
    }

    #[tokio::test]
    async fn put_port_rejects_collision() {
        let (_dir, state) = test_state().await;
        create_ss_user_with_port(&state, "u1", "alice", 1, Some(4500)).await;
        create_ss_user(&state, "u2", "bob", 2).await;
        let tok = token(&state);

        let response = send(
            state,
            Method::PUT,
            "/api/users/u2/ss/port",
            Some(&tok),
            Some(r#"{"port":4500}"#),
        )
        .await;

        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = body_json(response).await;
        assert_eq!(body["error"], "port already in use");
    }

    #[tokio::test]
    async fn put_port_rejects_stale_default_port_after_concurrent_settings_change() {
        let ports = distinct_free_tcp_udp_ports(2);
        let default_port = ports[0];
        let new_default = ports[1];
        let (_dir, state) =
            test_state_with_port_range(default_port, range_for_ports(&ports), 1).await;
        create_ss_user(&state, "u1", "alice", 1).await;
        SettingsRepo::new(&state.db)
            .patch(SettingsPatch {
                ss_listen_port: Some(i64::from(new_default)),
                ..Default::default()
            })
            .await
            .expect("simulate committed settings race");
        let tok = token(&state);

        let response = send(
            state.clone(),
            Method::PUT,
            "/api/users/u1/ss/port",
            Some(&tok),
            Some(&format!(r#"{{"port":{new_default}}}"#)),
        )
        .await;

        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = body_json(response).await;
        assert_eq!(body["error"], "use null to share the default port");
        assert_eq!(
            SsRepo::new(&state.db)
                .get_port("u1")
                .await
                .expect("get port"),
            None
        );
    }

    #[tokio::test]
    async fn put_port_rolls_back_db_and_client_material_when_runtime_apply_fails() {
        let ports = distinct_free_tcp_udp_ports(3);
        let default_port = ports[0];
        let old_port = ports[1];
        let new_port = ports[2];
        let (_dir, state) =
            test_state_with_port_range(default_port, range_for_ports(&ports), 300).await;
        create_ss_user_with_port(&state, "u1", "alice", 1, Some(old_port)).await;
        let ss = state.ss_driver.as_ref().expect("ss driver");
        ss.start().await.expect("start ss");
        let tok = token(&state);
        let db = state.db.clone();

        let failure_injector = tokio::spawn(async move {
            let repo = SsRepo::new(&db);
            let original_psk = repo
                .get_user("u1")
                .await
                .expect("load ss user")
                .expect("ss user")
                .psk_enc;
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                if repo.get_port("u1").await.expect("poll port") == Some(new_port) {
                    assert!(repo.update_psk("u1", &[0u8; 8]).await.expect("corrupt psk"));
                    tokio::time::sleep(Duration::from_millis(700)).await;
                    assert!(repo
                        .update_psk("u1", &original_psk)
                        .await
                        .expect("restore psk"));
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for candidate port persistence"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });

        let response = send(
            state.clone(),
            Method::PUT,
            "/api/users/u1/ss/port",
            Some(&tok),
            Some(&format!(r#"{{"port":{new_port}}}"#)),
        )
        .await;

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        failure_injector.await.expect("failure injector task");
        assert_eq!(
            SsRepo::new(&state.db)
                .get_port("u1")
                .await
                .expect("get port"),
            Some(old_port)
        );
        let material = ss.user_client_material("u1").await.expect("material");
        assert!(
            material.url.contains(&format!("127.0.0.1:{old_port}")),
            "got: {}",
            material.url
        );
        assert!(
            !material.url.contains(&format!("127.0.0.1:{new_port}")),
            "got: {}",
            material.url
        );
        ss.stop().await.expect("stop ss");
    }

    #[tokio::test]
    async fn concurrent_put_port_failure_does_not_rollback_newer_same_user_commit() {
        let _hook_guard = port_sync_hook_lock().lock().await;
        let ports = distinct_free_tcp_udp_ports(4);
        let default_port = ports[0];
        let old_port = ports[1];
        let failed_port = ports[2];
        let survivor_port = ports[3];
        let (_dir, state) =
            test_state_with_port_range(default_port, range_for_ports(&ports), 1).await;
        let user_id = "race-user";
        create_ss_user_with_port(&state, user_id, "race", 1, Some(old_port)).await;
        let tok = token(&state);
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        install_port_sync_failure(user_id, failed_port, entered.clone(), release.clone());

        let first_state = state.clone();
        let first_tok = tok.clone();
        let first = tokio::spawn(async move {
            let body = format!(r#"{{"port":{failed_port}}}"#);
            send(
                first_state,
                Method::PUT,
                "/api/users/race-user/ss/port",
                Some(&first_tok),
                Some(&body),
            )
            .await
        });

        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .expect("failed request reached sync hook");

        let second_state = state.clone();
        let second_tok = tok.clone();
        let second = tokio::spawn(async move {
            let body = format!(r#"{{"port":{survivor_port}}}"#);
            send(
                second_state,
                Method::PUT,
                "/api/users/race-user/ss/port",
                Some(&second_tok),
                Some(&body),
            )
            .await
        });

        release.notify_waiters();
        let first_response = first.await.expect("first task");
        let second_response = second.await.expect("second task");
        clear_port_sync_failure();

        assert_eq!(first_response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(second_response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            SsRepo::new(&state.db)
                .get_port(user_id)
                .await
                .expect("get port"),
            Some(survivor_port)
        );
    }

    #[tokio::test]
    async fn put_user_rate_returns_409_for_shared_port_user_with_nonzero_kbps() {
        let (_dir, state) = test_state().await;
        create_ss_user(&state, "u1", "alice", 1).await;
        let tok = token(&state);

        let response = send(
            state.clone(),
            Method::PUT,
            "/api/users/u1/ss/rate",
            Some(&tok),
            Some(r#"{"kbps":768}"#),
        )
        .await;

        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = body_json(response).await;
        assert_eq!(body["error"], RATE_REQUIRES_OWN_PORT);
        assert_eq!(
            SsRepo::new(&state.db)
                .get_rate("u1")
                .await
                .expect("get rate"),
            Some(0)
        );
    }

    #[tokio::test]
    async fn put_user_rate_accepts_zero_kbps_for_shared_port_user() {
        let (_dir, state) = test_state().await;
        create_ss_user(&state, "u1", "alice", 1).await;
        let tok = token(&state);

        let response = send(
            state.clone(),
            Method::PUT,
            "/api/users/u1/ss/rate",
            Some(&tok),
            Some(r#"{"kbps":0}"#),
        )
        .await;

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            SsRepo::new(&state.db)
                .get_rate("u1")
                .await
                .expect("get rate"),
            Some(0)
        );
    }

    #[tokio::test]
    async fn put_user_rate_accepts_nonzero_kbps_for_user_with_explicit_port() {
        let ports = distinct_free_tcp_udp_ports(2);
        let default_port = ports[0];
        let user_port = ports[1];
        let (_dir, state) =
            test_state_with_port_range(default_port, range_for_ports(&ports), 1).await;
        create_ss_user_with_port(&state, "u1", "alice", 1, Some(user_port)).await;
        let ss = state.ss_driver.as_ref().expect("ss driver");
        ss.start().await.expect("start ss");
        let tok = token(&state);

        let response = send(
            state.clone(),
            Method::PUT,
            "/api/users/u1/ss/rate",
            Some(&tok),
            Some(r#"{"kbps":768}"#),
        )
        .await;

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            SsRepo::new(&state.db)
                .get_rate("u1")
                .await
                .expect("get rate"),
            Some(768)
        );
        let slots = ss.slots_snapshot().await;
        let slot = slots
            .iter()
            .find(|slot| slot.port == user_port)
            .expect("user slot");
        assert_eq!(slot.rate_kbps, 768);
        assert_eq!(slot.shaper_backend, "in-process");
        ss.stop().await.expect("stop ss");
    }

    #[tokio::test]
    async fn put_user_rate_rolls_back_db_when_runtime_apply_aborts() {
        let _hook_guard = rate_sync_hook_lock().lock().await;
        let ports = distinct_free_tcp_udp_ports(2);
        let default_port = ports[0];
        let user_port = ports[1];
        let (_dir, state) =
            test_state_with_port_range(default_port, range_for_ports(&ports), 1).await;
        let user_id = "rate-rollback-user";
        create_ss_user_with_port(&state, user_id, "alice", 1, Some(user_port)).await;
        let repo = SsRepo::new(&state.db);
        assert!(repo.set_rate(user_id, 256).await.expect("set old rate"));
        let ss = state.ss_driver.as_ref().expect("ss driver");
        ss.start().await.expect("start ss");
        let tok = token(&state);
        install_rate_sync_abort(user_id, 913);

        let response = send(
            state.clone(),
            Method::PUT,
            "/api/users/rate-rollback-user/ss/rate",
            Some(&tok),
            Some(r#"{"kbps":913}"#),
        )
        .await;
        clear_rate_sync_abort();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .expect("Retry-After")
                .to_str()
                .unwrap(),
            "5"
        );
        assert_eq!(
            SsRepo::new(&state.db)
                .get_rate(user_id)
                .await
                .expect("get rate"),
            Some(256)
        );
        let slots = ss.slots_snapshot().await;
        let slot = slots
            .iter()
            .find(|slot| slot.port == user_port)
            .expect("user slot");
        assert_eq!(slot.rate_kbps, 256);
        ss.stop().await.expect("stop ss");
    }

    #[tokio::test]
    async fn put_user_rate_updates_status_response() {
        let ports = distinct_free_tcp_udp_ports(2);
        let default_port = ports[0];
        let user_port = ports[1];
        let (_dir, state) =
            test_state_with_port_range(default_port, range_for_ports(&ports), 1).await;
        create_ss_user_with_port(&state, "u1", "alice", 1, Some(user_port)).await;
        let ss = state.ss_driver.as_ref().expect("ss driver");
        ss.start().await.expect("start ss");
        let tok = token(&state);

        let before = send(
            state.clone(),
            Method::GET,
            "/api/ss/status",
            Some(&tok),
            None,
        )
        .await;
        assert_eq!(before.status(), StatusCode::OK);
        assert_eq!(body_json(before).await["slots"][0]["rate_kbps"], 0);

        let put_response = send(
            state.clone(),
            Method::PUT,
            "/api/users/u1/ss/rate",
            Some(&tok),
            Some(r#"{"kbps":768}"#),
        )
        .await;
        assert_eq!(put_response.status(), StatusCode::NO_CONTENT);

        let after = send(
            state.clone(),
            Method::GET,
            "/api/ss/status",
            Some(&tok),
            None,
        )
        .await;
        assert_eq!(after.status(), StatusCode::OK);
        let body = body_json(after).await;
        assert_eq!(body["slots"][0]["port"], user_port);
        assert_eq!(body["slots"][0]["rate_kbps"], 768);
        assert_eq!(body["slots"][0]["shaper_backend"], "in-process");
        ss.stop().await.expect("stop ss");
    }

    #[tokio::test]
    async fn put_user_rate_rejects_over_1_000_000() {
        let (_dir, state) = test_state().await;
        create_ss_user(&state, "u1", "alice", 1).await;
        let tok = token(&state);

        let response = send(
            state,
            Method::PUT,
            "/api/users/u1/ss/rate",
            Some(&tok),
            Some(r#"{"kbps":1000001}"#),
        )
        .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = body_json(response).await;
        assert_eq!(body["error"], RATE_OUT_OF_RANGE);
    }

    #[tokio::test]
    async fn put_user_rate_rejects_negative_via_deserialize() {
        let (_dir, state) = test_state().await;
        create_ss_user(&state, "u1", "alice", 1).await;
        let tok = token(&state);

        let response = send(
            state,
            Method::PUT,
            "/api/users/u1/ss/rate",
            Some(&tok),
            Some(r#"{"kbps":-1}"#),
        )
        .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = body_json(response).await;
        assert!(body["error"]
            .as_str()
            .expect("error string")
            .contains("kbps"));
    }

    #[tokio::test]
    async fn put_user_rate_returns_404_when_user_missing() {
        let (_dir, state) = test_state().await;
        let tok = token(&state);

        let response = send(
            state,
            Method::PUT,
            "/api/users/missing/ss/rate",
            Some(&tok),
            Some(r#"{"kbps":768}"#),
        )
        .await;

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = body_json(response).await;
        assert_eq!(body["error"], "user not found");
    }

    #[tokio::test]
    async fn get_user_rate_returns_zero_when_no_row() {
        let (_dir, state) = test_state().await;
        UsersRepo::new(&state.db)
            .create("u1", "alice", None, None)
            .await
            .expect("create user");
        let tok = token(&state);

        let response = send(
            state,
            Method::GET,
            "/api/users/u1/ss/rate",
            Some(&tok),
            None,
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body, json!({"kbps": 0}));
    }

    #[tokio::test]
    async fn get_user_rate_round_trip() {
        let (_dir, state) = test_state().await;
        create_ss_user_with_port(&state, "u1", "alice", 1, Some(4500)).await;
        let tok = token(&state);

        let put_response = send(
            state.clone(),
            Method::PUT,
            "/api/users/u1/ss/rate",
            Some(&tok),
            Some(r#"{"kbps":2048}"#),
        )
        .await;
        assert_eq!(put_response.status(), StatusCode::NO_CONTENT);

        let get_response = send(
            state,
            Method::GET,
            "/api/users/u1/ss/rate",
            Some(&tok),
            None,
        )
        .await;

        assert_eq!(get_response.status(), StatusCode::OK);
        let body = body_json(get_response).await;
        assert_eq!(body, json!({"kbps": 2048}));
    }

    #[test]
    fn status_includes_rate_kbps_and_shaper_backend_per_slot() {
        let snap = SsSnapshot {
            running: true,
            listen_port: 4433,
            public_host: "ss.example.test".to_owned(),
            method: "2022-blake3-aes-128-gcm".to_owned(),
            users: 3,
            reload_count: 7,
            last_swap_ms: 11,
            udp_enabled: true,
            udp_disabled_reason: None,
            slots: vec![
                SsSlotSnapshot {
                    port: 4501,
                    users: vec!["zeta".to_owned(), "alpha".to_owned()],
                    rate_kbps: 512,
                    shaper_backend: "tc",
                },
                SsSlotSnapshot {
                    port: 4500,
                    users: vec!["beta".to_owned()],
                    rate_kbps: 0,
                    shaper_backend: "in-process",
                },
            ],
        };

        let body = serde_json::to_value(StatusResponse::from(snap)).expect("json body");

        assert_eq!(
            body["slots"],
            json!([
                {
                    "port": 4500,
                    "users": ["beta"],
                    "rate_kbps": 0,
                    "shaper_backend": "in-process"
                },
                {
                    "port": 4501,
                    "users": ["alpha", "zeta"],
                    "rate_kbps": 512,
                    "shaper_backend": "tc"
                }
            ])
        );
    }

    #[tokio::test]
    async fn status_includes_in_process_backend_for_slot_with_no_tc_dev_available() {
        let ports = distinct_free_tcp_udp_ports(2);
        let default_port = ports[0];
        let user_port = ports[1];
        let (_dir, state) = test_state_with_config(
            SsDriverConfig::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                default_port,
                "127.0.0.1".to_owned(),
                0,
            )
            .with_tc_manager(Arc::new(UnavailableTcManager))
            .with_ingress_devs(vec!["eth0".to_owned()]),
        )
        .await;
        create_ss_user_with_port(&state, "u1", "alice", 1, Some(user_port)).await;
        assert!(SsRepo::new(&state.db)
            .set_rate("u1", 512)
            .await
            .expect("set rate"));
        let ss = state.ss_driver.as_ref().expect("ss driver");
        ss.start().await.expect("start ss");
        let tok = token(&state);

        let response = send(
            state.clone(),
            Method::GET,
            "/api/ss/status",
            Some(&tok),
            None,
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        ss.stop().await.expect("stop ss");
        assert_eq!(body["slots"][0]["port"], user_port);
        assert_eq!(body["slots"][0]["rate_kbps"], 512);
        assert_eq!(body["slots"][0]["shaper_backend"], "in-process");
    }

    #[tokio::test]
    async fn port_preflight_rejects_collision_without_persisting() {
        let (_dir, state) = test_state().await;
        create_ss_user_with_port(&state, "u1", "alice", 1, Some(4500)).await;
        create_ss_user_with_port(&state, "u2", "bob", 2, Some(4502)).await;
        let tok = token(&state);

        let response = send(
            state.clone(),
            Method::POST,
            "/api/ss/users/u2/port-preflight",
            Some(&tok),
            Some(r#"{"port":4500}"#),
        )
        .await;

        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = body_json(response).await;
        assert_eq!(body["error"], "port already in use");
        assert_eq!(
            SsRepo::new(&state.db)
                .get_port("u2")
                .await
                .expect("get port"),
            Some(4502)
        );
    }

    #[tokio::test]
    async fn port_preflight_rejects_udp_only_collision() {
        let ports = distinct_free_tcp_udp_ports(2);
        let default_port = ports[0];
        let candidate_port = ports[1];
        let (_dir, state) =
            test_state_with_port_range(default_port, range_for_ports(&ports), 1).await;
        create_ss_user(&state, "u1", "alice", 1).await;
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, candidate_port))
            .await
            .expect("bind udp-only collision");
        let tok = token(&state);

        let response = send(
            state,
            Method::POST,
            "/api/ss/users/u1/port-preflight",
            Some(&tok),
            Some(&format!(r#"{{"port":{candidate_port}}}"#)),
        )
        .await;

        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = body_json(response).await;
        assert_eq!(body["error"], "port already in use");
        drop(udp);
    }

    #[tokio::test]
    async fn port_preflight_returns_ok_for_free_port() {
        let (_dir, state) = test_state().await;
        create_ss_user(&state, "u1", "alice", 1).await;
        let tok = token(&state);

        let response = send(
            state,
            Method::POST,
            "/api/ss/users/u1/port-preflight",
            Some(&tok),
            Some(r#"{"port":4501}"#),
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body, json!({"ok": true}));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 4501))
            .await
            .expect("preflight dropped listener");
        drop(listener);
    }

    #[tokio::test]
    async fn port_preflight_returns_ok_for_same_users_running_port() {
        let ports = distinct_free_tcp_udp_ports(2);
        let default_port = ports[0];
        let own_port = ports[1];
        let (_dir, state) =
            test_state_with_port_range(default_port, range_for_ports(&ports), 1).await;
        create_ss_user_with_port(&state, "u1", "alice", 1, Some(own_port)).await;
        let ss = state.ss_driver.as_ref().expect("ss driver");
        ss.start().await.expect("start ss");
        let tok = token(&state);

        let response = send(
            state.clone(),
            Method::POST,
            "/api/ss/users/u1/port-preflight",
            Some(&tok),
            Some(&format!(r#"{{"port":{own_port}}}"#)),
        )
        .await;

        let status = response.status();
        let body = body_json(response).await;
        ss.stop().await.expect("stop ss");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({"ok": true}));
    }

    #[tokio::test]
    async fn get_status_includes_sorted_slots() {
        let default_port = free_local_port().await;
        let mut override_port = free_local_port().await;
        while override_port == default_port {
            override_port = free_local_port().await;
        }
        let (_dir, state) = test_state_with_port(default_port).await;
        create_ss_user(&state, "u1", "zeta", 1).await;
        create_ss_user(&state, "u2", "alpha", 2).await;
        create_ss_user_with_port(&state, "u3", "beta", 3, Some(override_port)).await;
        let ss = state.ss_driver.as_ref().expect("ss driver");
        ss.start().await.expect("start ss");
        let tok = token(&state);

        let response = send(
            state.clone(),
            Method::GET,
            "/api/ss/status",
            Some(&tok),
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        ss.stop().await.expect("stop ss");

        let mut expected = vec![
            json!({
                "port": default_port,
                "users": ["alpha", "zeta"],
                "rate_kbps": 0,
                "shaper_backend": "in-process"
            }),
            json!({
                "port": override_port,
                "users": ["beta"],
                "rate_kbps": 0,
                "shaper_backend": "in-process"
            }),
        ];
        expected.sort_by_key(|slot| slot["port"].as_u64().expect("port"));
        assert_eq!(body["slots"], Value::Array(expected));
    }
}
