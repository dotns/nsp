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

    // Snapshot the prior config so we can roll the DB back if the live
    // apply fails. Capturing here (rather than inside the Err branch)
    // makes the rollback target deterministic — a concurrent writer
    // between save and apply still gets its row, but ours unwinds to
    // what we observed at the start of this handler.
    let prior = nsp_db::dns::load_dns_settings(&state.db).await?;
    nsp_db::dns::save_dns_settings(&state.db, &new).await?;

    if let Err(apply_err) = driver.apply(&new).await {
        // Best-effort rollback. If the rollback save itself fails the
        // operator at least gets the original apply error back; the
        // rollback failure is logged for the post-mortem rather than
        // swallowed inside a 200 OK.
        if let Err(rollback_err) = nsp_db::dns::save_dns_settings(&state.db, &prior).await {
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
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{header, Method, Request, StatusCode};
    use dns_driver::DnsDriver;
    use nsp_core::auth;
    use nsp_core::config::{DnsConfig, DnsUpstream};
    use nsp_core::crypto::MasterKey;
    use secrecy::SecretString;
    use tokio::net::{TcpListener, UdpSocket};
    use tower::ServiceExt as _;

    async fn pool() -> nsp_db::Pool {
        let dir = std::env::temp_dir().join(format!(
            "nsp-api-dns-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        nsp_db::open(&dir.join("test.db")).await.expect("open db")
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
        }
    }

    async fn pick_port() -> u16 {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = s.local_addr().unwrap().port();
        drop(s);
        port
    }

    /// PUT /api/dns without a wired DnsDriver returns 503 *and* leaves
    /// the persisted row untouched. Previous behaviour was a silent 200
    /// that persisted a config the driver would never see — masked the
    /// missing wiring.
    #[tokio::test]
    async fn put_dns_503_when_driver_unwired() {
        let db = pool().await;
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
        let db = pool().await;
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

        let after = nsp_db::dns::load_dns_settings(&db).await.expect("load");
        let prior_json = serde_json::to_value(&prior_cfg).unwrap();
        let after_json = serde_json::to_value(&after).unwrap();
        assert_eq!(
            prior_json, after_json,
            "PUT rollback must restore the prior persisted config after apply failure",
        );

        drop(blocker);
    }
}
