//! Split-tunnel admin endpoints.

use std::sync::Arc;

use axum::{
    extract::State,
    middleware,
    routing::{get, post, put},
    Json, Router,
};
use nsp_core::config::{SplitTunnelConfig, SplitTunnelSource};
use nsp_split_driver::{
    ipset::PRIMARY_SET_NAME, load_settings_from_db, SourceSnapshot, SplitDriverHandle, SplitError,
};
use serde::Serialize;

use crate::{error::ApiError, routes::require_auth, state::AppState};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/split-tunnel/status", get(get_status))
        .route("/api/split-tunnel", put(put_settings))
        .route("/api/split-tunnel/refresh", post(post_refresh))
}

pub fn protected_router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    router().route_layer(middleware::from_fn_with_state(state, require_auth))
}

// This DTO mirrors the public JSON status shape.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Serialize)]
struct SplitTunnelStatusResponse {
    enabled: bool,
    interface_cn: String,
    interface_default: String,
    source: String,
    refresh_interval_secs: u64,
    mark_cn: u32,
    mark_default: u32,
    mark_udp_relay: u32,
    ipset: Option<IpSetStatus>,
    mark_outbound_proxies: bool,
    userspace_wg_mangle_skipped: bool,
    degraded: bool,
    degraded_reason: Option<String>,
}

#[derive(Debug, Serialize)]
struct IpSetStatus {
    name: &'static str,
    entries: u64,
    content_hash: Option<String>,
    age_secs: Option<i64>,
    last_refresh_at: Option<i64>,
}

#[derive(Debug)]
struct SplitTunnelStateRow {
    last_refresh_at: Option<i64>,
    content_hash: Option<String>,
    degraded: bool,
    degraded_reason: Option<String>,
}

#[derive(Debug, Serialize)]
struct RefreshResponse {
    content_hash: String,
    fetched_at: i64,
    entries_count: usize,
}

impl From<SourceSnapshot> for RefreshResponse {
    fn from(snapshot: SourceSnapshot) -> Self {
        Self {
            entries_count: snapshot.cidrs.len(),
            content_hash: snapshot.content_hash,
            fetched_at: snapshot.fetched_at,
        }
    }
}

async fn get_status(
    State(state): State<Arc<AppState>>,
) -> Result<Json<SplitTunnelStatusResponse>, ApiError> {
    let state_row = load_state(&state.db).await.map_err(|err| {
        tracing::error!(error = %err, "load split_tunnel_state failed");
        ApiError::Internal
    })?;
    let runtime = split_driver(&state)?.status_snapshot();
    let settings = runtime.config;

    let now = epoch_seconds();
    let ipset = state_row.as_ref().map(|row| IpSetStatus {
        name: PRIMARY_SET_NAME,
        entries: runtime.entries_count,
        content_hash: row.content_hash.clone(),
        age_secs: row.last_refresh_at.map(|last| now.saturating_sub(last)),
        last_refresh_at: row.last_refresh_at,
    });

    Ok(Json(SplitTunnelStatusResponse {
        enabled: settings.enabled,
        interface_cn: settings.interface_cn,
        interface_default: settings.interface_default,
        source: source_string(&settings.source),
        refresh_interval_secs: settings.refresh_interval_secs,
        mark_cn: settings.mark_cn,
        mark_default: settings.mark_default,
        mark_udp_relay: settings.mark_udp_relay,
        ipset,
        mark_outbound_proxies: settings.mark_outbound_proxies,
        userspace_wg_mangle_skipped: runtime.userspace_wg_mangle_skipped,
        degraded: state_row.as_ref().map(|row| row.degraded).unwrap_or(false),
        degraded_reason: state_row.and_then(|row| row.degraded_reason),
    }))
}

async fn put_settings(
    State(state): State<Arc<AppState>>,
    Json(new): Json<SplitTunnelConfig>,
) -> Result<Json<SplitTunnelConfig>, ApiError> {
    new.validate().map_err(ApiError::BadRequest)?;
    let driver = split_driver(&state)?;
    driver
        .apply_settings(new)
        .await
        .map_err(settings_apply_error)?;

    let stored = load_settings_from_db(&state.db)
        .await
        .map_err(settings_load_error)?;
    Ok(Json(stored))
}

async fn post_refresh(
    State(state): State<Arc<AppState>>,
) -> Result<Json<RefreshResponse>, ApiError> {
    let snapshot = split_driver(&state)?
        .refresh_now()
        .await
        .map_err(runtime_error)?;
    Ok(Json(snapshot.into()))
}

fn split_driver(state: &AppState) -> Result<Arc<dyn SplitDriverHandle>, ApiError> {
    state
        .split_driver
        .clone()
        .ok_or_else(|| ApiError::Unavailable("split tunnel driver not initialised".to_owned()))
}

async fn load_state(db: &nsp_db::Pool) -> Result<Option<SplitTunnelStateRow>, sqlx::Error> {
    let row = sqlx::query_as::<_, (Option<i64>, Option<String>, i64, Option<String>)>(
        r"
        SELECT last_refresh_at, content_hash, degraded, degraded_reason
        FROM split_tunnel_state
        WHERE id = 1
        ",
    )
    .fetch_optional(db)
    .await?;

    Ok(row.map(
        |(last_refresh_at, content_hash, degraded, degraded_reason)| SplitTunnelStateRow {
            last_refresh_at,
            content_hash,
            degraded: degraded != 0,
            degraded_reason,
        },
    ))
}

fn settings_load_error(err: SplitError) -> ApiError {
    match err {
        SplitError::InvalidConfig(msg) => ApiError::BadRequest(msg),
        SplitError::Db(err) => {
            tracing::error!(error = %err, "load split_tunnel_settings failed");
            ApiError::Internal
        }
        other => {
            tracing::error!(error = %other, "load split_tunnel_settings failed");
            ApiError::Internal
        }
    }
}

fn runtime_error(err: SplitError) -> ApiError {
    ApiError::Unavailable(err.to_string())
}

fn settings_apply_error(err: SplitError) -> ApiError {
    match err {
        SplitError::Db(err) => {
            tracing::error!(error = %err, "apply split_tunnel_settings failed");
            ApiError::Internal
        }
        other => runtime_error(other),
    }
}

fn source_string(source: &SplitTunnelSource) -> String {
    match source {
        SplitTunnelSource::Auto => "auto".to_owned(),
        SplitTunnelSource::File(path) => path.to_string_lossy().into_owned(),
    }
}

fn epoch_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::PathBuf;
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Mutex as StdMutex,
    };

    use async_trait::async_trait;
    use axum::body::{to_bytes, Body};
    use axum::http::{header, Method, Request, StatusCode};
    use ipnetwork::Ipv4Network;
    use nsp_core::config::SplitTunnelSource;
    use nsp_core::crypto::MasterKey;
    use nsp_split_driver::{
        load_settings_record_from_db, save_settings_to_db, SourceError, SplitStatus,
    };
    use secrecy::SecretString;
    use serde_json::{json, Value};
    use tokio::sync::Mutex;
    use tower::ServiceExt as _;

    struct MockSplitDriver {
        status: SplitStatus,
        reloads: AtomicUsize,
        refreshes: AtomicUsize,
        reload_fails: AtomicBool,
        refresh_fails: AtomicBool,
        refresh_snapshot: Mutex<SourceSnapshot>,
        db: StdMutex<Option<nsp_db::Pool>>,
    }

    impl MockSplitDriver {
        fn new(status: SplitStatus, refresh_snapshot: SourceSnapshot) -> Arc<Self> {
            Arc::new(Self {
                status,
                reloads: AtomicUsize::new(0),
                refreshes: AtomicUsize::new(0),
                reload_fails: AtomicBool::new(false),
                refresh_fails: AtomicBool::new(false),
                refresh_snapshot: Mutex::new(refresh_snapshot),
                db: StdMutex::new(None),
            })
        }

        fn attach_db(&self, db: nsp_db::Pool) {
            *self.db.lock().unwrap() = Some(db);
        }

        fn reload_count(&self) -> usize {
            self.reloads.load(Ordering::SeqCst)
        }

        fn refresh_count(&self) -> usize {
            self.refreshes.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl SplitDriverHandle for MockSplitDriver {
        fn status_snapshot(&self) -> SplitStatus {
            self.status.clone()
        }

        async fn apply_settings(
            self: Arc<Self>,
            cfg: SplitTunnelConfig,
        ) -> nsp_split_driver::Result<()> {
            self.reloads.fetch_add(1, Ordering::SeqCst);
            if self.reload_fails.load(Ordering::SeqCst) {
                Err(SplitError::InvalidConfig("reload failed".to_owned()))
            } else {
                let db = self.db.lock().unwrap().clone().expect("mock db attached");
                save_settings_to_db(&db, &cfg).await
            }
        }

        async fn reload_from_db(self: Arc<Self>) -> nsp_split_driver::Result<()> {
            self.reloads.fetch_add(1, Ordering::SeqCst);
            if self.reload_fails.load(Ordering::SeqCst) {
                Err(SplitError::InvalidConfig("reload failed".to_owned()))
            } else {
                Ok(())
            }
        }

        async fn refresh_now(&self) -> nsp_split_driver::Result<SourceSnapshot> {
            self.refreshes.fetch_add(1, Ordering::SeqCst);
            if self.refresh_fails.load(Ordering::SeqCst) {
                Err(SplitError::Source(SourceError::EmptyResult))
            } else {
                Ok(self.refresh_snapshot.lock().await.clone())
            }
        }
    }

    async fn pool() -> (tempfile::TempDir, nsp_db::Pool) {
        let dir = tempfile::Builder::new()
            .prefix("nsp-api-split-")
            .tempdir()
            .expect("temp dir");
        let pool = nsp_db::open(&dir.path().join("test.db"))
            .await
            .expect("open db");
        (dir, pool)
    }

    fn master_key() -> Arc<MasterKey> {
        let generated = MasterKey::generate();
        let b64 = SecretString::from(generated.to_base64());
        Arc::new(MasterKey::from_base64(&b64).expect("decode master key"))
    }

    fn snapshot(entries: &[&str]) -> SourceSnapshot {
        SourceSnapshot {
            cidrs: entries
                .iter()
                .map(|entry| entry.parse::<Ipv4Network>().expect("cidr"))
                .collect(),
            content_hash: "blake3:test".to_owned(),
            fetched_at: 1_716_120_000,
        }
    }

    async fn test_state(db: nsp_db::Pool, driver: Arc<MockSplitDriver>) -> Arc<AppState> {
        driver.attach_db(db.clone());
        Arc::new(AppState::new(db, master_key(), 60, "test").with_split_driver(driver))
    }

    async fn send(
        state: Arc<AppState>,
        method: Method,
        uri: &str,
        body: Option<String>,
    ) -> axum::response::Response {
        let mut builder = Request::builder().method(method).uri(uri);
        if body.is_some() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        let req = builder
            .body(body.map_or_else(Body::empty, Body::from))
            .expect("request");
        router()
            .with_state(state)
            .oneshot(req)
            .await
            .expect("response")
    }

    async fn body_json(response: axum::response::Response) -> Value {
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body bytes");
        serde_json::from_slice(&bytes).expect("json body")
    }

    fn enabled_config() -> SplitTunnelConfig {
        SplitTunnelConfig {
            enabled: true,
            interface_cn: "eth1".to_owned(),
            interface_default: "eth0".to_owned(),
            source: SplitTunnelSource::File(PathBuf::from("/tmp/cn.txt")),
            refresh_interval_secs: 3600,
            mark_outbound_proxies: true,
            mark_cn: 256,
            mark_default: 257,
            mark_udp_relay: 0x102,
        }
    }

    async fn seed_state(
        db: &nsp_db::Pool,
        last_refresh_at: Option<i64>,
        content_hash: Option<&str>,
        degraded: bool,
        degraded_reason: Option<&str>,
    ) {
        sqlx::query(
            r"
            INSERT INTO split_tunnel_state (
                id, last_refresh_at, content_hash, degraded, degraded_reason, updated_at
            )
            VALUES (1, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                last_refresh_at = excluded.last_refresh_at,
                content_hash = excluded.content_hash,
                degraded = excluded.degraded,
                degraded_reason = excluded.degraded_reason,
                updated_at = excluded.updated_at
            ",
        )
        .bind(last_refresh_at)
        .bind(content_hash)
        .bind(i64::from(degraded))
        .bind(degraded_reason)
        .bind(epoch_seconds())
        .execute(db)
        .await
        .expect("seed split state");
    }

    #[tokio::test]
    async fn get_status_renders_when_enabled() {
        let (_dir, db) = pool().await;
        let cfg = enabled_config();
        save_settings_to_db(&db, &cfg).await.expect("save settings");
        let last_refresh_at = epoch_seconds() - 3600;
        seed_state(&db, Some(last_refresh_at), Some("blake3:abc"), false, None).await;
        let driver = MockSplitDriver::new(
            SplitStatus {
                config: cfg.clone(),
                entries_count: 9123,
                userspace_wg_mangle_skipped: false,
            },
            snapshot(&["1.2.3.0/24"]),
        );
        let state = test_state(db, driver).await;

        let response = send(state, Method::GET, "/api/split-tunnel/status", None).await;

        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["enabled"], true);
        assert_eq!(body["interface_cn"], "eth1");
        assert_eq!(body["interface_default"], "eth0");
        assert_eq!(body["source"], "/tmp/cn.txt");
        assert_eq!(body["refresh_interval_secs"], 3600);
        assert_eq!(body["mark_cn"], 256);
        assert_eq!(body["mark_default"], 257);
        assert_eq!(body["mark_udp_relay"], 258);
        assert_eq!(body["ipset"]["name"], PRIMARY_SET_NAME);
        assert_eq!(body["ipset"]["entries"], 9123);
        assert_eq!(body["ipset"]["content_hash"], "blake3:abc");
        assert_eq!(body["ipset"]["last_refresh_at"], last_refresh_at);
        assert!(body["ipset"]["age_secs"].as_i64().unwrap() >= 3600);
        assert_eq!(body["mark_outbound_proxies"], true);
        assert_eq!(body["userspace_wg_mangle_skipped"], false);
        assert_eq!(body["degraded"], false);
        assert!(body["degraded_reason"].is_null());
    }

    #[tokio::test]
    async fn get_status_uses_runtime_config_when_db_row_is_missing() {
        let (_dir, db) = pool().await;
        let runtime_cfg = SplitTunnelConfig {
            enabled: false,
            interface_cn: "toml-cn0".to_owned(),
            interface_default: "toml-default0".to_owned(),
            source: SplitTunnelSource::File(PathBuf::from("/tmp/toml-cn.txt")),
            refresh_interval_secs: 7200,
            mark_outbound_proxies: false,
            mark_cn: 0x400,
            mark_default: 0x401,
            mark_udp_relay: 0x402,
        };
        let driver = MockSplitDriver::new(
            SplitStatus {
                config: runtime_cfg.clone(),
                ..SplitStatus::default()
            },
            snapshot(&[]),
        );
        let state = test_state(db.clone(), driver).await;

        let response = send(state, Method::GET, "/api/split-tunnel/status", None).await;

        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["enabled"], false);
        assert_eq!(body["interface_cn"], "toml-cn0");
        assert_eq!(body["interface_default"], "toml-default0");
        assert_eq!(body["source"], "/tmp/toml-cn.txt");
        assert_eq!(body["refresh_interval_secs"], 7200);
        assert_eq!(body["mark_outbound_proxies"], false);
        assert_eq!(body["mark_cn"], 0x400);
        assert_eq!(body["mark_default"], 0x401);
        assert_eq!(body["mark_udp_relay"], 0x402);
        assert!(body["ipset"].is_null());
        assert!(load_settings_record_from_db(&db)
            .await
            .expect("load settings record")
            .is_none());
    }

    #[tokio::test]
    async fn get_status_renders_when_disabled_with_null_ipset_state() {
        let (_dir, db) = pool().await;
        save_settings_to_db(&db, &SplitTunnelConfig::default())
            .await
            .expect("save settings");
        let driver = MockSplitDriver::new(SplitStatus::default(), snapshot(&[]));
        let state = test_state(db, driver).await;

        let response = send(state, Method::GET, "/api/split-tunnel/status", None).await;

        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["enabled"], false);
        assert_eq!(body["source"], "auto");
        assert_eq!(body["refresh_interval_secs"], 86_400);
        assert!(body["ipset"].is_null());
        assert_eq!(body["degraded"], false);
        assert!(body["degraded_reason"].is_null());
    }

    #[tokio::test]
    async fn put_validates_marks_distinct() {
        let (_dir, db) = pool().await;
        let driver = MockSplitDriver::new(SplitStatus::default(), snapshot(&[]));
        let state = test_state(db.clone(), driver.clone()).await;
        let body = json!({
            "enabled": false,
            "interface_cn": "",
            "interface_default": "",
            "source": "auto",
            "refresh_interval_secs": 86400,
            "mark_outbound_proxies": true,
            "mark_cn": 256,
            "mark_default": 256
        })
        .to_string();

        let response = send(state, Method::PUT, "/api/split-tunnel", Some(body)).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(driver.reload_count(), 0);
        let stored = load_settings_from_db(&db).await.expect("load settings");
        assert_eq!(stored.mark_default, 257);
    }

    #[tokio::test]
    async fn put_rejects_refresh_interval_below_db_check() {
        let (_dir, db) = pool().await;
        let driver = MockSplitDriver::new(SplitStatus::default(), snapshot(&[]));
        let state = test_state(db.clone(), driver.clone()).await;
        let body = json!({
            "enabled": false,
            "interface_cn": "",
            "interface_default": "",
            "source": "/tmp/cn.txt",
            "refresh_interval_secs": 5,
            "mark_outbound_proxies": true,
            "mark_cn": 256,
            "mark_default": 257
        })
        .to_string();

        let response = send(state, Method::PUT, "/api/split-tunnel", Some(body)).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(driver.reload_count(), 0);
        let body = body_json(response).await;
        assert!(body["detail"]
            .as_str()
            .expect("detail")
            .contains("split_tunnel.refresh_interval_secs"));
        assert!(load_settings_record_from_db(&db)
            .await
            .expect("load settings record")
            .is_none());
    }

    #[tokio::test]
    async fn put_rejects_refresh_interval_over_i64_max() {
        let (_dir, db) = pool().await;
        let driver = MockSplitDriver::new(SplitStatus::default(), snapshot(&[]));
        let state = test_state(db.clone(), driver.clone()).await;
        let body = json!({
            "enabled": false,
            "interface_cn": "",
            "interface_default": "",
            "source": "/tmp/cn.txt",
            "refresh_interval_secs": 9_223_372_036_854_775_808_u64,
            "mark_outbound_proxies": true,
            "mark_cn": 256,
            "mark_default": 257
        })
        .to_string();

        let response = send(state, Method::PUT, "/api/split-tunnel", Some(body)).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(driver.reload_count(), 0);
        let body = body_json(response).await;
        assert!(body["detail"]
            .as_str()
            .expect("detail")
            .contains("split_tunnel.refresh_interval_secs"));
        assert!(load_settings_record_from_db(&db)
            .await
            .expect("load settings record")
            .is_none());
    }

    #[tokio::test]
    async fn put_persists_and_triggers_reload() {
        let (_dir, db) = pool().await;
        let driver = MockSplitDriver::new(SplitStatus::default(), snapshot(&[]));
        let state = test_state(db.clone(), driver.clone()).await;
        let cfg = enabled_config();
        let body = serde_json::to_string(&cfg).expect("serialize config");

        let response = send(state, Method::PUT, "/api/split-tunnel", Some(body)).await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(driver.reload_count(), 1);
        let stored = load_settings_from_db(&db).await.expect("load settings");
        assert!(stored.enabled);
        assert_eq!(stored.interface_cn, "eth1");
        assert_eq!(stored.interface_default, "eth0");
        assert_eq!(stored.refresh_interval_secs, 3600);
        assert_eq!(stored.mark_cn, 256);
        assert_eq!(stored.mark_default, 257);
        assert_eq!(
            stored.source,
            SplitTunnelSource::File(PathBuf::from("/tmp/cn.txt"))
        );
    }

    #[tokio::test]
    async fn put_restores_previous_db_settings_when_reload_fails() {
        let (_dir, db) = pool().await;
        let old = SplitTunnelConfig {
            enabled: true,
            interface_cn: "old-cn0".to_owned(),
            interface_default: "old-eth0".to_owned(),
            source: SplitTunnelSource::File(PathBuf::from("/tmp/old-cn.txt")),
            refresh_interval_secs: 1800,
            mark_outbound_proxies: true,
            mark_cn: 0x100,
            mark_default: 0x101,
            mark_udp_relay: 0x102,
        };
        save_settings_to_db(&db, &old)
            .await
            .expect("seed old settings");
        let driver = MockSplitDriver::new(SplitStatus::default(), snapshot(&[]));
        driver.reload_fails.store(true, Ordering::SeqCst);
        let state = test_state(db.clone(), driver.clone()).await;
        let new = SplitTunnelConfig {
            enabled: true,
            interface_cn: "bad-cn0".to_owned(),
            interface_default: "bad-eth0".to_owned(),
            source: SplitTunnelSource::File(PathBuf::from("/tmp/bad-cn.txt")),
            refresh_interval_secs: 3600,
            mark_outbound_proxies: true,
            mark_cn: 0x200,
            mark_default: 0x201,
            mark_udp_relay: 0x102,
        };
        let body = serde_json::to_string(&new).expect("serialize config");

        let response = send(state, Method::PUT, "/api/split-tunnel", Some(body)).await;

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(driver.reload_count(), 1);
        let stored = load_settings_from_db(&db).await.expect("load settings");
        assert_eq!(stored.enabled, old.enabled);
        assert_eq!(stored.interface_cn, old.interface_cn);
        assert_eq!(stored.interface_default, old.interface_default);
        assert_eq!(stored.source, old.source);
        assert_eq!(stored.refresh_interval_secs, old.refresh_interval_secs);
        assert_eq!(stored.mark_outbound_proxies, old.mark_outbound_proxies);
        assert_eq!(stored.mark_cn, old.mark_cn);
        assert_eq!(stored.mark_default, old.mark_default);

        let startup_record = load_settings_record_from_db(&db)
            .await
            .expect("load startup record")
            .expect("startup record");
        assert!(startup_record.initialized);
        assert_eq!(startup_record.config.interface_cn, "old-cn0");
        assert_eq!(startup_record.config.mark_cn, 0x100);
    }

    #[tokio::test]
    async fn post_refresh_calls_refresh_now() {
        let (_dir, db) = pool().await;
        let driver = MockSplitDriver::new(
            SplitStatus::default(),
            SourceSnapshot {
                cidrs: vec![
                    "1.2.3.0/24".parse().expect("cidr"),
                    "8.8.8.0/24".parse().expect("cidr"),
                ],
                content_hash: "blake3:refresh".to_owned(),
                fetched_at: 1_716_120_000,
            },
        );
        let state = test_state(db, driver.clone()).await;

        let response = send(state, Method::POST, "/api/split-tunnel/refresh", None).await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(driver.refresh_count(), 1);
        let body = body_json(response).await;
        assert_eq!(body["content_hash"], "blake3:refresh");
        assert_eq!(body["fetched_at"], 1_716_120_000);
        assert_eq!(body["entries_count"], 2);
    }

    #[tokio::test]
    async fn post_refresh_503_on_fetcher_error() {
        let (_dir, db) = pool().await;
        let driver = MockSplitDriver::new(SplitStatus::default(), snapshot(&[]));
        driver.refresh_fails.store(true, Ordering::SeqCst);
        let state = test_state(db, driver.clone()).await;

        let response = send(state, Method::POST, "/api/split-tunnel/refresh", None).await;

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(driver.refresh_count(), 1);
    }
}
