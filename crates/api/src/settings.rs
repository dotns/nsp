//! Settings endpoints (`/api/settings`, `/api/reload`).
//!
//! Exposes the singleton settings row and drives hot reload of the SS /
//! WG drivers whenever a reload-critical field changes. Password rotations
//! bump `settings.token_generation`, forcing re-login on every active session
//! via the auth middleware.

use std::sync::Arc;

use axum::{
    extract::State,
    http::StatusCode,
    middleware,
    routing::{get, post},
    Json, Router,
};
use ipnetwork::Ipv4Network;
use nsp_core::{auth::hash_password, config::ShadowsocksConfig};
use nsp_db::{
    DbError, SettingsPatch, SettingsPatchOptions, SettingsRepo, SettingsRow, SS_LISTEN_PORT_IN_USE,
};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use crate::{error::ApiError, routes::require_auth, state::AppState};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/settings", get(get_settings).patch(patch_settings))
        .route("/api/reload", post(reload))
}

pub fn protected_router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    router().route_layer(middleware::from_fn_with_state(state, require_auth))
}

#[derive(Debug, Serialize)]
struct SettingsView {
    domain: Option<String>,
    wg_subnet: Option<String>,
    ss_listen_port: i64,
    wg_listen_port: i64,
    token_generation: i64,
    updated_at: i64,
}

impl From<&SettingsRow> for SettingsView {
    fn from(row: &SettingsRow) -> Self {
        Self {
            domain: row.domain.clone(),
            wg_subnet: row.wg_subnet.clone(),
            ss_listen_port: row.ss_listen_port,
            wg_listen_port: row.wg_listen_port,
            token_generation: row.token_generation,
            updated_at: row.updated_at,
        }
    }
}

async fn get_settings(State(state): State<Arc<AppState>>) -> Result<Json<SettingsView>, ApiError> {
    let row = SettingsRepo::new(&state.db).get().await?;
    Ok(Json(SettingsView::from(&row)))
}

/// Tri-state patch body. Fields absent from the request body leave the
/// corresponding column untouched; `null` clears it (where nullable);
/// any concrete value replaces it.
///
/// The body uses `serde::deserialize_with` quirks to implement the
/// Option<Option<_>> tri-state, so structure this like
/// `{ domain: "..." | null, wg_subnet: ... }`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsPatchBody {
    #[serde(default, deserialize_with = "de_opt_opt")]
    domain: Option<Option<String>>,
    #[serde(default, deserialize_with = "de_opt_opt")]
    wg_subnet: Option<Option<String>>,
    #[serde(default)]
    ss_listen_port: Option<u16>,
    #[serde(default)]
    wg_listen_port: Option<u16>,
    #[serde(default)]
    new_password: Option<SecretString>,
}

fn de_opt_opt<'de, D, T>(de: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    Ok(Some(Option::<T>::deserialize(de)?))
}

async fn patch_settings(
    State(state): State<Arc<AppState>>,
    Json(body): Json<SettingsPatchBody>,
) -> Result<Json<SettingsView>, ApiError> {
    let repo = SettingsRepo::new(&state.db);
    let current = repo.get().await?;

    // Validate and detect subnet change before committing. Parse once —
    // the conflict-detection path must use the same validated value as
    // the eventual runtime apply, never a silently-coerced `None`.
    if let Some(opt) = &body.wg_subnet {
        let target: Option<Ipv4Network> = match opt {
            Some(s) => Some(
                s.parse()
                    .map_err(|e| ApiError::BadRequest(format!("wg_subnet: {e}")))?,
            ),
            None => None,
        };
        if let Some(wg) = state.wg.as_ref() {
            let conflicts = wg
                .peers_outside_subnet(target)
                .await
                .map_err(ApiError::from)?;
            if !conflicts.is_empty() {
                return Err(ApiError::SubnetConflict(conflicts));
            }
        }
    }
    if let Some(port) = body.ss_listen_port {
        if port == 0 {
            return Err(ApiError::BadRequest(
                "ss_listen_port must be non-zero".into(),
            ));
        }
    }
    if let Some(port) = body.wg_listen_port {
        if port == 0 {
            return Err(ApiError::BadRequest(
                "wg_listen_port must be non-zero".into(),
            ));
        }
        if i64::from(port) != current.wg_listen_port {
            return Err(ApiError::BadRequest(
                "wg_listen_port changes require a process restart".into(),
            ));
        }
    }

    let mut patch = SettingsPatch {
        domain: body.domain,
        wg_subnet: body.wg_subnet.clone(),
        ss_listen_port: body.ss_listen_port.map(i64::from),
        wg_listen_port: None,
        ..Default::default()
    };
    if let Some(pw) = body.new_password {
        let phc = hash_password(&pw).map_err(ApiError::Core)?;
        patch.admin_password_hash = Some(phc);
    }

    let updated = repo
        .patch_checked(
            patch,
            SettingsPatchOptions {
                ss_port_range: state.ss_driver.as_ref().map(|ss| ss.port_range()),
            },
        )
        .await
        .map_err(map_settings_patch_error)?;

    apply_runtime(&state, Some(&current), &updated).await?;

    Ok(Json(SettingsView::from(&updated)))
}

fn map_settings_patch_error(err: DbError) -> ApiError {
    match err {
        DbError::Invalid(msg) if msg.contains(SS_LISTEN_PORT_IN_USE) => ApiError::Conflict(
            format!("{msg}; clear that override before changing the default"),
        ),
        other => ApiError::from(other),
    }
}

async fn reload(State(state): State<Arc<AppState>>) -> Result<StatusCode, ApiError> {
    let row = SettingsRepo::new(&state.db).get().await?;
    apply_runtime(&state, None, &row).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Apply any runtime-visible changes. When `before` is `None` the caller
/// is `/api/reload` and the function re-asserts the full DB state into
/// the drivers.
async fn apply_runtime(
    state: &Arc<AppState>,
    before: Option<&SettingsRow>,
    after: &SettingsRow,
) -> Result<(), ApiError> {
    let force = before.is_none();
    let mut should_reapply_dns = false;
    let domain_changed = before.map(|b| b.domain != after.domain).unwrap_or(true);
    if let Some(ss) = state.ss_driver.as_ref() {
        let port_changed = before
            .map(|b| b.ss_listen_port != after.ss_listen_port)
            .unwrap_or(true);
        if port_changed || domain_changed || force {
            let port = u16::try_from(after.ss_listen_port)
                .map_err(|_| ApiError::BadRequest("ss_listen_port overflow".into()))?;
            validate_ss_listen_port(state.as_ref(), port)?;
            ss.set_listen(None, Some(port), after.domain.clone())
                .await
                .map_err(ApiError::Ss)?;
        }
    }

    if let Some(wg) = state.wg.as_ref() {
        let subnet_changed = before
            .map(|b| b.wg_subnet != after.wg_subnet)
            .unwrap_or(true);
        if subnet_changed || force {
            let target: Option<Ipv4Network> = after
                .wg_subnet
                .as_deref()
                .and_then(|s| s.parse::<Ipv4Network>().ok());
            wg.set_subnet(target).await.map_err(ApiError::from)?;
            should_reapply_dns = true;
        }
        if domain_changed || force {
            wg.set_endpoint_host(after.domain.clone()).await;
        }
    }

    state.notify_reconciler();
    if should_reapply_dns {
        // DNS reapply runs LAST; if it fails, log + continue. Operator can
        // re-PUT /api/dns to recover.
        reapply_dns_settings(state).await;
    }
    Ok(())
}

async fn reapply_dns_settings(state: &Arc<AppState>) {
    let Some(dns_driver) = state.dns_driver.as_ref() else {
        return;
    };
    // Serialize with PUT /api/dns so this best-effort reapply cannot overtake
    // a concurrent save/apply/rollback and leave runtime older than the DB.
    let _dns_guard = state.dns_put_lock.lock().await;
    let cfg = match nsp_db::dns::load_dns_settings(&state.db).await {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::warn!(
                target: "nsp_api::settings",
                %err,
                "failed to load dns_settings after wg subnet change; DNS reapply skipped"
            );
            return;
        }
    };
    if let Err(err) = dns_driver.apply(&cfg).await {
        tracing::warn!(
            target: "nsp_api::settings",
            %err,
            "DNS reapply after wg subnet change failed"
        );
    }
}

fn validate_ss_listen_port(state: &AppState, port: u16) -> Result<(), ApiError> {
    let Some(ss) = state.ss_driver.as_ref() else {
        return Ok(());
    };
    ShadowsocksConfig {
        port,
        port_range: ss.port_range(),
        ..Default::default()
    }
    .validate_port_in_range()
    .map_err(ApiError::BadRequest)
}

#[cfg(test)]
mod tests {
    use super::*;

    use axum::{
        body::{to_bytes, Body},
        http::{header, Method, Request},
    };
    use nsp_core::{
        auth,
        config::PortRange,
        crypto::{JwtKey, MasterKey},
    };
    use nsp_db::SsRepo;
    use nsp_ss_driver::{SsDriver, SsDriverConfig};
    use serde_json::Value;
    use std::{
        net::{IpAddr, Ipv4Addr},
        sync::Arc,
    };
    use tower::ServiceExt as _;

    fn master_key() -> Arc<MasterKey> {
        let generated = MasterKey::generate();
        let b64 = secrecy::SecretString::from(generated.to_base64());
        Arc::new(MasterKey::from_base64(&b64).expect("decode master key"))
    }

    async fn pool() -> (tempfile::TempDir, nsp_db::Pool) {
        let dir = tempfile::Builder::new()
            .prefix("nsp-settings-api-test-")
            .tempdir()
            .expect("temp dir");
        let pool = nsp_db::open(&dir.path().join("test.db"))
            .await
            .expect("open db");
        (dir, pool)
    }

    async fn test_state_with_ss_range(
        port: u16,
        port_range: PortRange,
    ) -> (tempfile::TempDir, Arc<AppState>) {
        let (dir, db) = pool().await;
        let master_key = master_key();
        let cfg = SsDriverConfig::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
            "127.0.0.1".to_owned(),
            1,
        )
        .with_port_range(port_range);
        let ss = SsDriver::new(cfg, db.clone(), master_key.clone());
        (
            dir,
            Arc::new(AppState::new(db, master_key, 60, "test").with_ss_driver(ss)),
        )
    }

    fn token(jwt_key: &JwtKey) -> String {
        auth::issue_jwt("admin", 1, 60, jwt_key)
            .expect("issue jwt")
            .0
    }

    async fn send(
        state: Arc<AppState>,
        method: Method,
        uri: &str,
        bearer: &str,
        body: Option<&str>,
    ) -> axum::response::Response {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {bearer}"));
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

    #[tokio::test]
    async fn patch_settings_rejects_shadowsocks_port_outside_range() {
        let (_dir, state) = test_state_with_ss_range(
            5000,
            PortRange {
                low: 5000,
                high: 5099,
            },
        )
        .await;
        SettingsRepo::new(&state.db)
            .patch(SettingsPatch {
                ss_listen_port: Some(5000),
                ..Default::default()
            })
            .await
            .expect("store valid settings");
        let tok = token(&state.jwt_key);

        let response = send(
            state.clone(),
            Method::PATCH,
            "/api/settings",
            &tok,
            Some(r#"{"ss_listen_port":4433}"#),
        )
        .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = body_json(response).await;
        assert!(
            body["detail"]
                .as_str()
                .expect("detail")
                .contains("shadowsocks port 4433 is outside port_range 5000-5099"),
            "{body}"
        );
        let row = SettingsRepo::new(&state.db).get().await.expect("settings");
        assert_eq!(row.ss_listen_port, 5000);
    }

    #[tokio::test]
    async fn reload_rejects_stored_shadowsocks_port_outside_range_before_set_listen() {
        let (_dir, state) = test_state_with_ss_range(
            5000,
            PortRange {
                low: 5000,
                high: 5099,
            },
        )
        .await;
        SettingsRepo::new(&state.db)
            .patch(SettingsPatch {
                ss_listen_port: Some(4433),
                ..Default::default()
            })
            .await
            .expect("store invalid settings");
        let tok = token(&state.jwt_key);

        let response = send(state.clone(), Method::POST, "/api/reload", &tok, None).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = body_json(response).await;
        assert!(
            body["detail"]
                .as_str()
                .expect("detail")
                .contains("shadowsocks port 4433 is outside port_range 5000-5099"),
            "{body}"
        );
        let ss = state.ss_driver.as_ref().expect("ss driver");
        assert_eq!(ss.listen_port().await, 5000);
    }

    #[tokio::test]
    async fn patch_settings_rejects_default_port_claimed_by_explicit_override() {
        let (_dir, state) = test_state_with_ss_range(
            5000,
            PortRange {
                low: 4500,
                high: 5099,
            },
        )
        .await;
        SettingsRepo::new(&state.db)
            .patch(SettingsPatch {
                ss_listen_port: Some(5000),
                ..Default::default()
            })
            .await
            .expect("store current settings");
        nsp_db::UsersRepo::new(&state.db)
            .create("u1", "alice", None, None)
            .await
            .expect("create user");
        let ss_repo = SsRepo::new(&state.db);
        ss_repo
            .enable_user("u1", b"sealed-psk")
            .await
            .expect("enable ss");
        assert!(ss_repo
            .set_port("u1", Some(4500))
            .await
            .expect("set explicit port"));
        let tok = token(&state.jwt_key);

        let response = send(
            state.clone(),
            Method::PATCH,
            "/api/settings",
            &tok,
            Some(r#"{"ss_listen_port":4500}"#),
        )
        .await;

        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = body_json(response).await;
        assert!(
            body["detail"]
                .as_str()
                .expect("detail")
                .contains("ss_listen_port 4500 conflicts with an explicit per-user port override"),
            "{body}"
        );
        let row = SettingsRepo::new(&state.db).get().await.expect("settings");
        assert_eq!(row.ss_listen_port, 5000);
        assert_eq!(
            SsRepo::new(&state.db)
                .get_port("u1")
                .await
                .expect("get explicit port"),
            Some(4500)
        );
    }
}
