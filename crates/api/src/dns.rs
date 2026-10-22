//! DNS settings endpoint (`/api/dns`).
//!
//! Reads the singleton `dns_settings` row and (on PUT) replaces it
//! atomically. The PUT is transactional from the operator's point of
//! view: the prior row is snapshotted, the new row is persisted, the
//! live [`DnsDriver`] is hot-reloaded via [`DnsDriver::apply`], and a
//! failure inside `apply` rolls the DB back to the snapshot so a
//! future process restart never sees a configuration the driver
//! itself refused.
//!
//! Validation (empty upstreams, wildcard binds, unparseable upstream
//! URLs) is delegated to [`dns_driver::validate`] so the API rejects
//! bad input with HTTP 400 *before* touching the database. The driver
//! is constructed unconditionally at startup (P6), so a missing
//! driver in `AppState` is purely defensive — it surfaces as 503 with
//! an actionable message rather than persisting a config that has no
//! live counterpart.

use std::sync::Arc;

use axum::{extract::State, middleware, routing::get, Json, Router};
use nsp_core::config::DnsConfig;

use crate::{error::ApiError, routes::require_auth, state::AppState};

pub fn router() -> Router<Arc<AppState>> {
    Router::new().route("/api/dns", get(get_dns).put(put_dns))
}

pub fn protected_router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    router().route_layer(middleware::from_fn_with_state(state, require_auth))
}

async fn get_dns(State(state): State<Arc<AppState>>) -> Result<Json<DnsConfig>, ApiError> {
    let cfg = nsp_db::dns::load_dns_settings(&state.db).await?;
    Ok(Json(cfg))
}

async fn put_dns(
    State(state): State<Arc<AppState>>,
    Json(new): Json<DnsConfig>,
) -> Result<Json<DnsConfig>, ApiError> {
    // P1.8: serialize the entire PUT flow (validate → load prior → save
    // → apply → rollback). Without this lock two concurrent writers can
    // observe the same `prior` snapshot, both save, then one's rollback
    // (after its apply fails) overwrites the other's successful new row.
    // Acquired BEFORE any DB read/write and BEFORE `driver.apply()`, and
    // released at the end of this request — never held across a request
    // boundary. Reads and every other handler are unaffected.
    let _put_guard = state.dns_put_lock.lock().await;

    // Validate before touching the database so a rejection doesn't
    // leave a half-applied row behind. `validate` is the same function
    // `DnsDriver::apply` invokes; matching the two avoids a class of
    // bypass where the DB accepts a config the driver would refuse.
    dns_driver::validate(&new)?;

    // P6 wires the driver unconditionally at startup; P2.8 falls back
    // to `DnsDriver::disabled` (an Arc with zero listeners) when boot
    // spawn fails, so PUT can recover the configuration without a
    // process restart. A `None` here therefore means the deployment is
    // missing the wiring entirely (not just a transient spawn failure);
    // returning 503 is the defensive last-resort path.
    let Some(driver) = state.dns_driver.as_ref() else {
        return Err(ApiError::Unavailable(
            "dns driver not wired in this build; PUT /api/dns rejected".into(),
        ));
    };

    // Snapshot the prior config plus initialization marker so we can
    // roll the DB back if the live apply fails. Capturing here (rather
    // than inside the Err branch) makes the rollback target
    // deterministic.
    let prior = nsp_db::dns::load_dns_settings_with_state(&state.db).await?;
    nsp_db::dns::save_dns_settings_with_state(&state.db, &new, true).await?;

    if let Err(apply_err) = driver.apply(&new).await {
        // Best-effort rollback. If the rollback save itself fails the
        // operator at least gets the original apply error back; the
        // rollback failure is logged for the post-mortem rather than
        // swallowed inside a 200 OK.
        if let Err(rollback_err) =
            nsp_db::dns::save_dns_settings_with_state(&state.db, &prior.config, prior.initialized)
                .await
        {
            tracing::error!(
                target: "nsp_api::dns",
                apply_err = %apply_err,
                rollback_err = %rollback_err,
                "dns apply failed AND rollback to prior persisted config also failed; \
                 DB row now reflects the rejected configuration",
            );
        } else {
            tracing::warn!(
                target: "nsp_api::dns",
                apply_err = %apply_err,
                "dns apply failed; rolled back persisted config to prior snapshot",
            );
        }
        return Err(ApiError::from(apply_err));
    }

    // Re-load from the DB so the response echoes the persisted shape
    // (e.g. binds normalised by the storage layer) rather than the
    // request body verbatim. Operators rely on this to confirm what
    // a future process restart will see.
    let stored = nsp_db::dns::load_dns_settings(&state.db).await?;
    Ok(Json(stored))
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    use async_trait::async_trait;
    use axum::body::Body;
    use axum::http::{header, Method, Request, StatusCode};
    use dns_driver::DnsDriver;
    use nsp_core::auth;
    use nsp_core::config::{DnsConfig, DnsUpstream};
    use nsp_core::crypto::MasterKey;
    use nsp_wg_driver::{
        backend::BackendAvailability, BackendBringUp, BackendKind, BackendPeer, BackendPeerStats,
        ResolvedBackend, Result as WgResult, WgBackend, WgConfig, WgDriver, WgError,
    };
    use secrecy::SecretString;
    use tokio::net::{TcpListener, UdpSocket};
    use tower::ServiceExt as _;

    static DNS_LISTENER_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    async fn pool() -> (tempfile::TempDir, nsp_db::Pool) {
        let dir = tempfile::Builder::new()
            .prefix("nsp-api-dns-")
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

    fn token(state: &AppState) -> String {
        auth::issue_jwt("admin", 1, 60, &state.jwt_key)
            .expect("issue jwt")
            .0
    }

    fn upstream(url: &str) -> DnsUpstream {
        DnsUpstream {
            url: url.into(),
            tls_insecure: false,
            tls_server_name: None,
            ..DnsUpstream::default()
        }
    }

    async fn pick_port() -> u16 {
        for _ in 0..32 {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind ephemeral UDP port");
            let port = socket.local_addr().expect("UDP address").port();
            drop(socket);
            if let Some(port) = pick_port_candidate(port).await {
                return port;
            }
        }
        panic!("could not find a free UDP and TCP port");
    }

    async fn pick_port_candidate(port: u16) -> Option<u16> {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await.ok()?;
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await.ok()?;
        drop((udp, tcp));
        Some(port)
    }

    async fn put_dns_with_port_retry(
        state: Arc<AppState>,
        token: &str,
        cfg: &mut DnsConfig,
    ) -> axum::response::Response {
        for attempt in 0..10 {
            cfg.port = Some(pick_port().await);
            let body = serde_json::to_string(cfg).expect("serialize dns config");
            let req = Request::builder()
                .method(Method::PUT)
                .uri("/api/dns")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .expect("request");
            let resp = crate::router(state.clone())
                .oneshot(req)
                .await
                .expect("response");
            if resp.status() == StatusCode::OK {
                return resp;
            }
            let status = resp.status();
            let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .expect("error body");
            let detail = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|value| value["detail"].as_str().map(str::to_owned))
                .unwrap_or_default();
            if status == StatusCode::INTERNAL_SERVER_ERROR
                && detail.starts_with("io: Address already in use")
                && attempt < 9
            {
                continue;
            }
            panic!("DNS PUT failed with {status}: {detail}");
        }
        unreachable!("bounded retry returns or panics");
    }

    #[tokio::test]
    async fn pick_port_rejects_tcp_only_occupied_port() {
        let blocker = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind TCP blocker");
        let port = blocker.local_addr().expect("blocker address").port();
        assert_eq!(pick_port_candidate(port).await, None);
    }

    #[derive(Debug)]
    struct SecondaryRecordingBackend {
        secondary_addresses: tokio::sync::Mutex<Vec<(Ipv4Addr, u8)>>,
        fail_secondary_add: AtomicBool,
        supports_secondary_add: AtomicBool,
    }

    impl Default for SecondaryRecordingBackend {
        fn default() -> Self {
            Self {
                secondary_addresses: tokio::sync::Mutex::new(Vec::new()),
                fail_secondary_add: AtomicBool::new(false),
                supports_secondary_add: AtomicBool::new(true),
            }
        }
    }

    impl SecondaryRecordingBackend {
        async fn secondary_addresses(&self) -> Vec<(Ipv4Addr, u8)> {
            self.secondary_addresses.lock().await.clone()
        }

        fn set_fail_secondary_add(&self, fail: bool) {
            self.fail_secondary_add.store(fail, Ordering::SeqCst);
        }

        fn set_supports_secondary_add(&self, supports: bool) {
            self.supports_secondary_add
                .store(supports, Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl WgBackend for SecondaryRecordingBackend {
        fn kind(&self) -> BackendKind {
            BackendKind::Userspace
        }

        async fn up(&self, _params: BackendBringUp) -> WgResult<()> {
            Ok(())
        }

        async fn down(&self) -> WgResult<()> {
            Ok(())
        }

        async fn is_running(&self) -> bool {
            true
        }

        async fn add_or_update_peer(&self, _peer: BackendPeer) -> WgResult<()> {
            Ok(())
        }

        async fn remove_peer(&self, _public_key: &[u8; 32]) -> WgResult<()> {
            Ok(())
        }

        fn supports_secondary_address(&self) -> bool {
            self.supports_secondary_add.load(Ordering::SeqCst)
        }

        async fn add_secondary_address(&self, addr: Ipv4Addr, prefix: u8) -> WgResult<()> {
            if self.fail_secondary_add.load(Ordering::SeqCst) {
                return Err(WgError::Invalid("secondary address add failed".into()));
            }
            self.secondary_addresses.lock().await.push((addr, prefix));
            Ok(())
        }

        async fn list_peer_stats(&self) -> WgResult<Vec<BackendPeerStats>> {
            Ok(Vec::new())
        }

        fn availability(&self) -> BackendAvailability {
            BackendAvailability::ok()
        }
    }

    async fn wg_with_secondary_recording_backend(
        db: nsp_db::Pool,
        key: Arc<MasterKey>,
    ) -> (WgDriver, Arc<SecondaryRecordingBackend>) {
        let backend = Arc::new(SecondaryRecordingBackend::default());
        let driver = WgDriver::with_backend(
            WgConfig {
                interface: "wg-api-dns-test".into(),
                listen_port: 0,
                subnet: Some("127.0.0.0/8".parse().expect("test subnet")),
                endpoint_host: Some("127.0.0.1".into()),
                wan_interface: None,
                backend: BackendKind::Userspace,
            },
            db,
            key,
            backend.clone() as Arc<dyn WgBackend>,
            ResolvedBackend {
                requested: BackendKind::Userspace,
                effective: BackendKind::Userspace,
            },
        );
        driver.prepare().await.expect("prepare wg");
        (driver, backend)
    }

    /// PUT /api/dns without a wired DnsDriver returns 503 *and* leaves
    /// the persisted row untouched. Previous behaviour was a silent 200
    /// that persisted a config the driver would never see — masked the
    /// missing wiring.
    #[tokio::test]
    async fn put_dns_503_when_driver_unwired() {
        let (_dir, db) = pool().await;
        let state = Arc::new(AppState::new(db.clone(), master_key(), 60, "test"));
        let token = token(&state);

        let prior = nsp_db::dns::load_dns_settings(&db).await.expect("load");

        let body = serde_json::to_string(&DnsConfig {
            enabled: true,
            primary_bind: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            secondary_bind: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            ..DnsConfig::default()
        })
        .expect("serialize dns config");

        let req = Request::builder()
            .method(Method::PUT)
            .uri("/api/dns")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .expect("request");

        let resp = crate::router(state).oneshot(req).await.expect("response");
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        let after = nsp_db::dns::load_dns_settings(&db).await.expect("load");
        let before_json = serde_json::to_value(&prior).unwrap();
        let after_json = serde_json::to_value(&after).unwrap();
        assert_eq!(
            before_json, after_json,
            "DB row must not be modified when driver is unwired",
        );
    }

    /// PUT /api/dns whose apply() fails (e.g. bind conflict) must roll
    /// the persisted row back to the prior snapshot so a restart never
    /// sees the rejected configuration.
    #[tokio::test]
    async fn put_dns_rollback_when_apply_fails() {
        let _listener_guard = DNS_LISTENER_LOCK.lock().await;
        let (_dir, db) = pool().await;
        let driver = DnsDriver::spawn(&DnsConfig::default(), None)
            .await
            .expect("spawn empty driver");
        let state =
            Arc::new(AppState::new(db.clone(), master_key(), 60, "test").with_dns_driver(driver));
        let token = token(&state);

        // Seed a non-default prior config so the rollback assertion has
        // something other than DnsConfig::default() to discriminate.
        let prior_port = pick_port().await;
        let prior_cfg = DnsConfig {
            enabled: false,
            port: Some(prior_port),
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            ..DnsConfig::default()
        };
        nsp_db::dns::save_dns_settings(&db, &prior_cfg)
            .await
            .expect("seed prior");
        let prior_state = nsp_db::dns::load_dns_settings_with_state(&db)
            .await
            .expect("load prior state");
        assert!(
            !prior_state.initialized,
            "plain save must leave initialized false for rollback coverage"
        );

        // Hold a TCP listener on a port and ask the driver to bind it.
        // ServerListener::spawn binds TCP synchronously, so this surfaces
        // as a DnsError::Io out of apply() — the path P1.6 must roll back.
        let port_blocked = pick_port().await;
        let blocker = TcpListener::bind(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port_blocked,
        ))
        .await
        .expect("blocker bind");

        let bad_cfg = DnsConfig {
            enabled: true,
            port: Some(port_blocked),
            primary_bind: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            secondary_bind: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            ..DnsConfig::default()
        };
        let body = serde_json::to_string(&bad_cfg).expect("serialize bad cfg");

        let req = Request::builder()
            .method(Method::PUT)
            .uri("/api/dns")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .expect("request");

        let resp = crate::router(state).oneshot(req).await.expect("response");
        assert!(
            resp.status().is_server_error() || resp.status() == StatusCode::BAD_REQUEST,
            "expected 5xx (or 400 for IO-as-bad-request), got {}",
            resp.status(),
        );

        let after = nsp_db::dns::load_dns_settings_with_state(&db)
            .await
            .expect("load");
        let prior_json = serde_json::to_value(&prior_cfg).unwrap();
        let after_json = serde_json::to_value(&after.config).unwrap();
        assert_eq!(
            prior_json, after_json,
            "PUT rollback must restore the prior persisted config after apply failure",
        );
        assert_eq!(
            after.initialized, prior_state.initialized,
            "PUT rollback must restore the prior initialized marker after apply failure",
        );

        drop(blocker);
    }

    #[tokio::test]
    async fn failed_wg_secondary_add_rolls_back_and_does_not_restore_on_restart() {
        let _listener_guard = DNS_LISTENER_LOCK.lock().await;
        let (_dir, db) = pool().await;
        let key = master_key();
        let (wg, backend) = wg_with_secondary_recording_backend(db.clone(), key.clone()).await;
        wg.spawn_real().await.expect("start wg");

        let dns_driver = DnsDriver::spawn(&DnsConfig::default(), Some(&wg))
            .await
            .expect("spawn empty driver");
        let state = Arc::new(
            AppState::new(db.clone(), key, 60, "test").with_dns_driver(dns_driver.clone()),
        );
        let token = token(&state);

        let port = pick_port().await;
        let cfg = DnsConfig {
            enabled: true,
            port: Some(port),
            primary_bind: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            secondary_bind: Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))),
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            secondary_upstreams: vec![upstream("udp://9.9.9.9:53")],
            ..DnsConfig::default()
        };
        let body = serde_json::to_string(&cfg).expect("serialize cfg");

        backend.set_fail_secondary_add(true);
        let req = Request::builder()
            .method(Method::PUT)
            .uri("/api/dns")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .expect("request");

        let resp = crate::router(state).oneshot(req).await.expect("response");
        assert!(
            resp.status().is_server_error() || resp.status() == StatusCode::BAD_REQUEST,
            "expected failed PUT, got {}",
            resp.status(),
        );

        let after = nsp_db::dns::load_dns_settings_with_state(&db)
            .await
            .expect("load dns state");
        assert_eq!(
            serde_json::to_value(&after.config).unwrap(),
            serde_json::to_value(DnsConfig::default()).unwrap()
        );
        assert!(
            !after.initialized,
            "rollback must restore initialized=false for the default prior row"
        );
        assert!(backend.secondary_addresses().await.is_empty());

        wg.stop().await.expect("stop wg");
        wg.spawn_real()
            .await
            .expect("restart must not replay failed secondary add");

        assert_eq!(wg.current_dns_secondary().await, None);
        assert!(backend.secondary_addresses().await.is_empty());

        dns_driver.abort().await;
    }

    #[tokio::test]
    async fn put_dns_success_marks_initialized() {
        let _listener_guard = DNS_LISTENER_LOCK.lock().await;
        let (_dir, db) = pool().await;
        let driver = DnsDriver::spawn(&DnsConfig::default(), None)
            .await
            .expect("spawn empty driver");
        let state =
            Arc::new(AppState::new(db.clone(), master_key(), 60, "test").with_dns_driver(driver));
        let token = token(&state);

        let mut cfg = DnsConfig {
            enabled: true,
            port: None,
            primary_bind: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            secondary_bind: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            hosts: [("k.cloud.com".to_owned(), Ipv4Addr::new(22, 0, 0, 1))].into(),
            ..DnsConfig::default()
        };
        let resp = put_dns_with_port_retry(state, &token, &mut cfg).await;
        assert_eq!(resp.status(), StatusCode::OK);

        let after = nsp_db::dns::load_dns_settings_with_state(&db)
            .await
            .expect("load state");
        assert!(after.initialized);
        assert_eq!(
            serde_json::to_value(&after.config).unwrap(),
            serde_json::to_value(&cfg).unwrap()
        );
    }

    #[tokio::test]
    async fn same_secondary_bind_reserves_when_secondary_group_becomes_active() {
        let _listener_guard = DNS_LISTENER_LOCK.lock().await;
        let (_dir, db) = pool().await;
        let (wg, backend) = wg_with_secondary_recording_backend(db, master_key()).await;
        wg.spawn_real().await.expect("start wg");
        let primary_bind = Ipv4Addr::LOCALHOST;
        let secondary_bind = Ipv4Addr::new(127, 0, 0, 2);

        let mut primary_only = DnsConfig {
            enabled: true,
            port: None,
            primary_bind: Some(IpAddr::V4(primary_bind)),
            secondary_bind: Some(IpAddr::V4(secondary_bind)),
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            secondary_upstreams: Vec::new(),
            ..DnsConfig::default()
        };
        let mut initial_state_checked = false;
        let mut bound = None;
        for attempt in 0..10 {
            primary_only.port = Some(pick_port().await);
            let driver = match DnsDriver::spawn(&primary_only, Some(&wg)).await {
                Ok(driver) => driver,
                Err(dns_driver::DnsError::Io(err))
                    if err.kind() == std::io::ErrorKind::AddrInUse && attempt < 9 =>
                {
                    continue;
                }
                Err(err) => panic!("spawn primary-only dns: {err}"),
            };
            if !initial_state_checked {
                assert_eq!(wg.current_dns_secondary().await, None);
                assert!(backend.secondary_addresses().await.is_empty());
                initial_state_checked = true;
            }

            let mut with_secondary = primary_only.clone();
            with_secondary.secondary_upstreams = vec![upstream("udp://9.9.9.9:53")];
            match driver.apply(&with_secondary).await {
                Ok(()) => {
                    bound = Some(driver);
                    break;
                }
                Err(dns_driver::DnsError::Io(err))
                    if err.kind() == std::io::ErrorKind::AddrInUse && attempt < 9 =>
                {
                    driver.abort().await;
                }
                Err(err) => panic!("enable secondary group: {err}"),
            }
        }
        let driver = bound.expect("bind DNS listeners within ten port choices");

        assert_eq!(wg.current_dns_secondary().await, Some(secondary_bind));
        let addresses = backend.secondary_addresses().await;
        assert!(!addresses.is_empty());
        assert!(addresses
            .iter()
            .all(|address| *address == (secondary_bind, 8)));

        driver.abort().await;
    }

    #[tokio::test]
    async fn put_dns_with_omitted_secondary_bind_reserves_wg_derived_address() {
        let _listener_guard = DNS_LISTENER_LOCK.lock().await;
        let (_dir, db) = pool().await;
        let key = master_key();
        let (wg, backend) = wg_with_secondary_recording_backend(db.clone(), key.clone()).await;
        wg.spawn_real().await.expect("start wg");

        let dns_driver = DnsDriver::spawn(&DnsConfig::default(), Some(&wg))
            .await
            .expect("spawn empty driver");
        let state =
            Arc::new(AppState::new(db.clone(), key, 60, "test").with_dns_driver(dns_driver));
        let token = token(&state);
        let mut cfg = DnsConfig {
            enabled: true,
            port: None,
            primary_bind: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            secondary_bind: None,
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            secondary_upstreams: vec![upstream("udp://9.9.9.9:53")],
            ..DnsConfig::default()
        };
        let resp = put_dns_with_port_retry(state, &token, &mut cfg).await;
        assert_eq!(resp.status(), StatusCode::OK);

        let derived_secondary = Ipv4Addr::new(127, 0, 0, 2);
        assert_eq!(wg.current_dns_secondary().await, Some(derived_secondary));
        let addresses = backend.secondary_addresses().await;
        assert!(!addresses.is_empty());
        assert!(addresses
            .iter()
            .all(|address| *address == (derived_secondary, 8)));

        let after = nsp_db::dns::load_dns_settings_with_state(&db)
            .await
            .expect("load dns state");
        assert!(after.initialized);
        assert_eq!(
            serde_json::to_value(&after.config).unwrap(),
            serde_json::to_value(&cfg).unwrap()
        );
    }

    #[tokio::test]
    async fn stopped_wg_dns_reapply_retains_secondary_for_restart() {
        let _listener_guard = DNS_LISTENER_LOCK.lock().await;
        let (_dir, db) = pool().await;
        let key = master_key();
        let (wg, backend) = wg_with_secondary_recording_backend(db.clone(), key.clone()).await;
        wg.spawn_real().await.expect("start wg");

        let dns_driver = DnsDriver::spawn(&DnsConfig::default(), Some(&wg))
            .await
            .expect("spawn empty driver");
        let state = Arc::new(
            AppState::new(db.clone(), key, 60, "test").with_dns_driver(dns_driver.clone()),
        );
        let token = token(&state);
        let secondary_bind = Ipv4Addr::new(127, 0, 0, 2);
        let mut cfg = DnsConfig {
            enabled: true,
            port: None,
            primary_bind: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            secondary_bind: Some(IpAddr::V4(secondary_bind)),
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            secondary_upstreams: vec![upstream("udp://9.9.9.9:53")],
            ..DnsConfig::default()
        };
        let resp = put_dns_with_port_retry(state.clone(), &token, &mut cfg).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let initial_addresses = backend.secondary_addresses().await;
        assert!(!initial_addresses.is_empty());
        assert!(initial_addresses
            .iter()
            .all(|address| *address == (secondary_bind, 8)));

        wg.stop().await.expect("stop wg");
        backend.set_fail_secondary_add(true);
        let body = serde_json::to_string(&cfg).expect("serialize cfg");
        let req = Request::builder()
            .method(Method::PUT)
            .uri("/api/dns")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .expect("request");
        let resp = crate::router(state).oneshot(req).await.expect("response");
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "unchanged DNS reapply must not fail solely because WG is stopped"
        );
        assert_eq!(backend.secondary_addresses().await, initial_addresses);

        let after = nsp_db::dns::load_dns_settings_with_state(&db)
            .await
            .expect("load dns state");
        assert!(after.initialized);
        assert_eq!(
            serde_json::to_value(&after.config).unwrap(),
            serde_json::to_value(&cfg).unwrap()
        );

        backend.set_fail_secondary_add(false);
        wg.spawn_real()
            .await
            .expect("restart must restore deferred secondary");
        let mut expected_addresses = initial_addresses;
        expected_addresses.push((secondary_bind, 8));
        assert_eq!(backend.secondary_addresses().await, expected_addresses);

        dns_driver.abort().await;
    }

    #[tokio::test]
    async fn stopped_unsupported_wg_secondary_add_rolls_back_without_poisoning_restart() {
        let _listener_guard = DNS_LISTENER_LOCK.lock().await;
        let (_dir, db) = pool().await;
        let key = master_key();
        let (wg, backend) = wg_with_secondary_recording_backend(db.clone(), key.clone()).await;
        backend.set_supports_secondary_add(false);

        let dns_driver = DnsDriver::spawn(&DnsConfig::default(), Some(&wg))
            .await
            .expect("spawn empty driver");
        let state =
            Arc::new(AppState::new(db.clone(), key, 60, "test").with_dns_driver(dns_driver));
        let token = token(&state);

        let secondary_bind = Ipv4Addr::new(127, 0, 0, 2);
        let cfg = DnsConfig {
            enabled: true,
            port: Some(pick_port().await),
            primary_bind: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            secondary_bind: Some(IpAddr::V4(secondary_bind)),
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            secondary_upstreams: vec![upstream("udp://9.9.9.9:53")],
            ..DnsConfig::default()
        };
        let body = serde_json::to_string(&cfg).expect("serialize cfg");
        let req = Request::builder()
            .method(Method::PUT)
            .uri("/api/dns")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .expect("request");

        let resp = crate::router(state).oneshot(req).await.expect("response");
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "unsupported stopped secondary add must reject the DNS config"
        );

        let after = nsp_db::dns::load_dns_settings_with_state(&db)
            .await
            .expect("load dns state");
        assert_eq!(
            serde_json::to_value(&after.config).unwrap(),
            serde_json::to_value(DnsConfig::default()).unwrap()
        );
        assert!(
            !after.initialized,
            "rollback must restore initialized=false for the default prior row"
        );
        assert_eq!(wg.current_dns_secondary().await, None);

        wg.spawn_real()
            .await
            .expect("start must not replay rejected secondary");
        assert!(backend.secondary_addresses().await.is_empty());
    }
}
