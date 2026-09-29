//! Bootstrap enrollment and durable control identity.

use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use nsp_api::AppState;
use nsp_core::{config::ControlConfig, crypto::MasterKey, managed::RegistrationResponse};
use nsp_db::{ManagedEnrollmentRepo, ManagedEnrollmentState, Pool};
use reqwest::{header::HeaderValue, redirect::Policy, Url};
use secrecy::ExposeSecret;
use serde_json::Value;
use sha2::{Digest, Sha256};

pub struct Identity {
    pub node_id: String,
    pub center_url: String,
    pub bearer: String,
}

pub fn control_url(cfg: &ControlConfig) -> Result<String> {
    let input = cfg
        .url
        .as_deref()
        .ok_or_else(|| anyhow!("control.url is required"))?;
    let url = Url::parse(input).context("parse control.url")?;
    match url.scheme() {
        "https" => {}
        "http" if cfg.allow_insecure_http => {}
        "http" => {
            return Err(anyhow!(
                "plain HTTP control URL requires NSP_CONTROL_ALLOW_INSECURE_HTTP=true"
            ))
        }
        _ => return Err(anyhow!("control.url must use HTTPS")),
    }
    if url.username() != ""
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(anyhow!(
            "control.url must not contain credentials, query, or fragment"
        ));
    }
    Ok(input.trim_end_matches('/').to_owned())
}

pub async fn resolve(
    state: &Arc<AppState>,
    cfg: &ControlConfig,
    master_key: &MasterKey,
    service: &Value,
) -> Result<Option<Identity>> {
    let record = ManagedEnrollmentRepo::new(&state.db).get().await?;
    if !cfg.enabled {
        if record.state.is_managed() {
            return Err(anyhow!("control is disabled on a managed database; enable control or provision a separate empty database"));
        }
        return Ok(None);
    }
    if !master_key.encryption_enabled() {
        return Err(anyhow!(
            "managed enrollment requires an active NSP_MASTER_KEY"
        ));
    }
    let center_url = control_url(cfg)?;
    let key = master_key.data_key();
    if record.state == ManagedEnrollmentState::Enrolled {
        let open_text = |text: Option<String>| -> Result<String> {
            let blob = STANDARD.decode(text.ok_or_else(|| anyhow!("missing sealed identity"))?)?;
            Ok(String::from_utf8(key.open(&blob)?)?)
        };
        let node_id = open_text(record.node_id)?;
        let binding = open_text(record.center_url)?;
        if binding != center_url {
            return Err(anyhow!(
                "control.url differs from enrolled center; restore the enrolled URL"
            ));
        }
        let bearer = String::from_utf8(
            key.open(
                &record
                    .sealed_bearer
                    .ok_or_else(|| anyhow!("missing sealed bearer"))?,
            )?,
        )?;
        return Ok(Some(Identity {
            node_id,
            center_url,
            bearer,
        }));
    }

    let token = cfg
        .bootstrap_token
        .as_ref()
        .ok_or_else(|| anyhow!("set NSP_CONTROL_BOOTSTRAP_TOKEN to enroll this empty node"))?;
    let token = token.expose_secret();
    if token.is_empty() {
        return Err(anyhow!("NSP_CONTROL_BOOTSTRAP_TOKEN must not be empty"));
    }
    let fingerprint = Sha256::digest(token.as_bytes());
    let mut submitted = if record.state == ManagedEnrollmentState::Pending {
        record.sealed_bearer.unwrap_or_default()
    } else {
        Vec::new()
    };
    if submitted.len() % 32 != 0 {
        return Err(anyhow!(
            "pending bootstrap history is invalid; restore a verified database backup"
        ));
    }
    if submitted
        .chunks_exact(32)
        .any(|prior| prior == fingerprint.as_slice())
    {
        return Err(anyhow!(
            "bootstrap token was already submitted; issue a replacement token"
        ));
    }
    submitted.extend_from_slice(&fingerprint);

    let guard = state.enrollment_exclusive().await;
    ensure_empty(&state.db).await?;
    let mut header = HeaderValue::from_str(token)
        .map_err(|_| anyhow!("bootstrap token is not a valid HTTP header value"))?;
    header.set_sensitive(true);
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(cfg.timeout_secs.max(1)))
        .redirect(Policy::none())
        .build()?;
    let request = http
        .post(format!("{center_url}/api/v1/nodes/register"))
        .header("X-NSP-Bootstrap-Token", header)
        .json(&serde_json::json!({"service": service}))
        .build()?;

    guard
        .transition(
            record.state,
            ManagedEnrollmentState::Pending,
            None,
            None,
            Some(&submitted),
        )
        .await?;
    let response = http.execute(request).await.context("send registration request; node remains pending and needs a replacement token if the response was lost")?;
    if !response.status().is_success() {
        return Err(anyhow!(
            "registration returned {}; node remains pending",
            response.status()
        ));
    }
    let enrolled: RegistrationResponse = response
        .json()
        .await
        .context("decode registration response; node remains pending")?;
    let node_id = enrolled.node_id().clone();
    let bearer = enrolled.bearer().expose().to_owned();
    let sealed_id = STANDARD.encode(key.seal(node_id.as_bytes())?);
    let sealed_center = STANDARD.encode(key.seal(center_url.as_bytes())?);
    let sealed_bearer = key.seal(bearer.as_bytes())?;
    guard
        .transition(
            ManagedEnrollmentState::Pending,
            ManagedEnrollmentState::Enrolled,
            Some(&sealed_id),
            Some(&sealed_center),
            Some(&sealed_bearer),
        )
        .await
        .context("store enrolled identity; node remains pending")?;
    Ok(Some(Identity {
        node_id,
        center_url,
        bearer,
    }))
}

async fn ensure_empty(pool: &Pool) -> Result<()> {
    const CHECKS: &[(&str, &str)] = &[
        ("users", "SELECT COUNT(*) FROM users"),
        ("SS credentials", "SELECT COUNT(*) FROM ss_credentials"),
        ("WG peers", "SELECT COUNT(*) FROM wg_peers"),
        (
            "proxy credentials",
            "SELECT COUNT(*) FROM proxy_credentials",
        ),
        (
            "user firewall rules",
            "SELECT COUNT(*) FROM iptables_rules WHERE source = 'user'",
        ),
        (
            "business settings override",
            "SELECT business_override_written FROM settings WHERE id = 1",
        ),
        (
            "DNS settings override",
            "SELECT initialized FROM dns_settings WHERE id = 1",
        ),
        (
            "split tunnel settings override",
            "SELECT COALESCE((SELECT initialized FROM split_tunnel_settings WHERE id = 1), 0)",
        ),
    ];
    for &(name, query) in CHECKS {
        let count: i64 = sqlx::query_scalar(query)
            .fetch_one(pool)
            .await
            .with_context(|| format!("check {name} before enrollment"))?;
        if count != 0 {
            return Err(anyhow!(
                "node has {name}; enroll with a separately provisioned empty database"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{to_bytes, Body},
        http::{Request, StatusCode},
    };
    use axum::{routing::post, Json, Router};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::ServiceExt as _;

    async fn test_pool() -> (tempfile::TempDir, Pool) {
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("node.sqlite")).await.unwrap();
        (dir, pool)
    }

    async fn test_center() -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../docs/control-center/fixtures/register-response.json"
        ))
        .unwrap();
        let response = fixture["body"].clone();
        let requests = Arc::new(AtomicUsize::new(0));
        let count = requests.clone();
        let app = Router::new().route(
            "/api/v1/nodes/register",
            post(move || {
                let count = count.clone();
                let response = response.clone();
                async move {
                    count.fetch_add(1, Ordering::SeqCst);
                    Json(response)
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (base, requests, task)
    }

    fn config(base: String, token: Option<&str>) -> ControlConfig {
        ControlConfig {
            enabled: true,
            url: Some(base),
            allow_insecure_http: true,
            bootstrap_token: token.map(|value| value.to_owned().into()),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn managed_enrollment_rejects_invalid_assigned_node_id_before_identity_write() {
        crate::tls::install_default_crypto_provider();
        let (_dir, pool) = test_pool().await;
        let master = Arc::new(MasterKey::generate());
        let state = Arc::new(
            AppState::from_db(pool.clone(), master.clone(), 60, "test")
                .await
                .unwrap(),
        );
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../docs/control-center/fixtures/invalid-register-node-slash.json"
        ))
        .unwrap();
        let body = fixture["body"].clone();
        let app = Router::new().route(
            "/api/v1/nodes/register",
            post(move || {
                let body = body.clone();
                async move { Json(body) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let result = resolve(
            &state,
            &config(base, Some("FAKE-BOOTSTRAP-DO-NOT-USE")),
            &master,
            &serde_json::json!({"public_host":"node.test","capabilities":[]}),
        )
        .await;
        assert!(result.is_err(), "invalid node ID must not become durable");
        let record = ManagedEnrollmentRepo::new(&pool).get().await.unwrap();
        assert_eq!(record.state, ManagedEnrollmentState::Pending);
        assert!(record.node_id.is_none());
        server.abort();
    }

    #[tokio::test]
    async fn managed_enrollment_seals_identity_and_resumes_without_token() {
        let (dir, pool) = test_pool().await;
        let master = Arc::new(MasterKey::generate());
        let state = Arc::new(
            AppState::from_db(pool.clone(), master.clone(), 60, "test")
                .await
                .unwrap(),
        );
        let (base, requests, server) = test_center().await;
        let cfg = config(base, Some("FAKE-BOOTSTRAP-DO-NOT-USE"));
        let service = serde_json::from_str::<Value>(include_str!(
            "../../../docs/control-center/fixtures/register-request.json"
        ))
        .unwrap()["body"]["service"]
            .clone();
        let enrolled = resolve(&state, &cfg, &master, &service)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(enrolled.node_id, "node-1");
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        let record = ManagedEnrollmentRepo::new(&pool).get().await.unwrap();
        assert_eq!(record.state, ManagedEnrollmentState::Enrolled);
        assert_ne!(record.node_id.as_deref(), Some("node-1"));
        let resumed = Arc::new(
            AppState::from_db(pool.clone(), master.clone(), 60, "test")
                .await
                .unwrap(),
        );
        let mut no_token = cfg;
        no_token.bootstrap_token = None;
        let identity = resolve(&resumed, &no_token, &master, &service)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(identity.node_id, enrolled.node_id);
        assert_eq!(identity.bearer, enrolled.bearer);
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap();
            for secret in ["FAKE-BOOTSTRAP-DO-NOT-USE", "FAKE-BEARER-DO-NOT-USE"] {
                assert!(!bytes
                    .windows(secret.len())
                    .any(|window| window == secret.as_bytes()));
            }
        }
        server.abort();
    }

    #[tokio::test]
    async fn managed_enrollment_rejects_local_business_state_before_request() {
        let (_dir, pool) = test_pool().await;
        sqlx::query("INSERT INTO users (id, name, created_at) VALUES ('local', 'local', 1)")
            .execute(&pool)
            .await
            .unwrap();
        let master = Arc::new(MasterKey::generate());
        let state = Arc::new(
            AppState::from_db(pool.clone(), master.clone(), 60, "test")
                .await
                .unwrap(),
        );
        let (base, requests, server) = test_center().await;
        let result = resolve(
            &state,
            &config(base, Some("token")),
            &master,
            &serde_json::json!({"public_host":"node.test","capabilities":[]}),
        )
        .await;
        assert!(result
            .err()
            .expect("nonempty node must fail")
            .to_string()
            .contains("users"));
        assert_eq!(requests.load(Ordering::SeqCst), 0);
        server.abort();
    }

    #[tokio::test]
    async fn managed_enrollment_rejects_orphan_peer_rule_and_business_override() {
        for kind in ["peer", "rule", "settings", "dns", "split"] {
            let (_dir, pool) = test_pool().await;
            match kind {
                "peer" => {
                    sqlx::query("INSERT INTO wg_peers (id, public_key, allowed_ip, created_at, updated_at) VALUES ('orphan', zeroblob(32), '10.1.1.2', 1, 1)")
                        .execute(&pool).await.unwrap();
                }
                "rule" => {
                    sqlx::query("INSERT INTO iptables_rules (id, source, priority, \"table\", chain, spec, created_at, updated_at) VALUES ('local', 'user', 1, 'filter', 'INPUT', '-j ACCEPT', 1, 1)")
                        .execute(&pool).await.unwrap();
                }
                "settings" => {
                    nsp_db::SettingsRepo::new(&pool)
                        .patch(nsp_db::SettingsPatch {
                            domain: Some(None),
                            ..Default::default()
                        })
                        .await
                        .unwrap();
                }
                "dns" => {
                    sqlx::query("UPDATE dns_settings SET initialized = 1 WHERE id = 1")
                        .execute(&pool)
                        .await
                        .unwrap();
                }
                "split" => {
                    sqlx::query("INSERT INTO split_tunnel_settings (id, updated_at, initialized) VALUES (1, 1, 1)")
                        .execute(&pool).await.unwrap();
                }
                _ => unreachable!(),
            }
            let master = Arc::new(MasterKey::generate());
            let state = Arc::new(
                AppState::from_db(pool.clone(), master.clone(), 60, "test")
                    .await
                    .unwrap(),
            );
            let (base, requests, server) = test_center().await;
            let result = resolve(
                &state,
                &config(base, Some("token")),
                &master,
                &serde_json::json!({"public_host":"node.test","capabilities":[]}),
            )
            .await;
            assert!(result.is_err(), "{kind} must prevent enrollment");
            assert_eq!(
                requests.load(Ordering::SeqCst),
                0,
                "{kind} sent a registration request"
            );
            server.abort();
        }
    }

    #[tokio::test]
    async fn managed_enrollment_allows_host_and_auth_changes() {
        let (_dir, pool) = test_pool().await;
        nsp_db::SettingsRepo::new(&pool)
            .patch(nsp_db::SettingsPatch {
                ss_listen_port: Some(4500),
                admin_password_hash: Some("hash".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        let master = Arc::new(MasterKey::generate());
        let state = Arc::new(
            AppState::from_db(pool, master.clone(), 60, "test")
                .await
                .unwrap(),
        );
        let (base, requests, server) = test_center().await;
        let result = resolve(
            &state,
            &config(base, Some("token")),
            &master,
            &serde_json::json!({"public_host":"node.test","capabilities":[]}),
        )
        .await;
        assert!(result.is_ok());
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        server.abort();
    }

    #[tokio::test]
    async fn managed_enrollment_requires_active_master_key() {
        let (_dir, pool) = test_pool().await;
        let master = Arc::new(MasterKey::disabled());
        let state = Arc::new(
            AppState::from_db(pool, master.clone(), 60, "test")
                .await
                .unwrap(),
        );
        let result = resolve(
            &state,
            &config("http://127.0.0.1:1".into(), Some("token")),
            &master,
            &serde_json::json!({}),
        )
        .await;
        assert!(result
            .err()
            .expect("master key is required")
            .to_string()
            .contains("NSP_MASTER_KEY"));
    }

    #[tokio::test]
    async fn managed_enrollment_refuses_disabled_control_on_managed_database() {
        let (_dir, pool) = test_pool().await;
        let master = Arc::new(MasterKey::generate());
        let state = Arc::new(
            AppState::from_db(pool.clone(), master.clone(), 60, "test")
                .await
                .unwrap(),
        );
        let (base, _, server) = test_center().await;
        let mut cfg = config(base, Some("token"));
        let service = serde_json::json!({"public_host":"node.test","capabilities":[]});
        resolve(&state, &cfg, &master, &service).await.unwrap();
        cfg.enabled = false;
        let result = resolve(&state, &cfg, &master, &service).await;
        assert!(result
            .err()
            .expect("managed database must refuse standalone")
            .to_string()
            .contains("separate empty database"));
        server.abort();
    }

    #[tokio::test]
    async fn managed_enrollment_failed_identity_write_stays_pending_until_replacement() {
        let (_dir, pool) = test_pool().await;
        sqlx::query("CREATE TRIGGER fail_enrolled BEFORE UPDATE ON managed_enrollment WHEN NEW.state = 'enrolled' BEGIN SELECT RAISE(ABORT, 'write refused'); END")
            .execute(&pool).await.unwrap();
        let master = Arc::new(MasterKey::generate());
        let state = Arc::new(
            AppState::from_db(pool.clone(), master.clone(), 60, "test")
                .await
                .unwrap(),
        );
        let (base, requests, server) = test_center().await;
        let service = serde_json::json!({"public_host":"node.test","capabilities":[]});
        let original = config(base.clone(), Some("first-token"));
        assert!(resolve(&state, &original, &master, &service).await.is_err());
        assert_eq!(state.deployment_mode(), "managed");
        assert!(state.business_write().await.is_err());
        assert_eq!(
            ManagedEnrollmentRepo::new(&pool).get().await.unwrap().state,
            ManagedEnrollmentState::Pending
        );
        assert!(resolve(&state, &original, &master, &service).await.is_err());
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        sqlx::query("DROP TRIGGER fail_enrolled")
            .execute(&pool)
            .await
            .unwrap();
        let replacement = config(base, Some("replacement-token"));
        assert!(resolve(&state, &replacement, &master, &service)
            .await
            .is_ok());
        assert_eq!(requests.load(Ordering::SeqCst), 2);
        server.abort();
    }

    #[tokio::test]
    async fn managed_enrollment_lost_response_stays_pending_and_locked() {
        let (_dir, pool) = test_pool().await;
        let master = Arc::new(MasterKey::generate());
        let state = Arc::new(
            AppState::from_db(pool.clone(), master.clone(), 60, "test")
                .await
                .unwrap(),
        );
        let requests = Arc::new(AtomicUsize::new(0));
        let count = requests.clone();
        let app = Router::new().route(
            "/api/v1/nodes/register",
            post(move || {
                let count = count.clone();
                async move {
                    count.fetch_add(1, Ordering::SeqCst);
                    axum::http::StatusCode::NO_CONTENT
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let cfg = config(base, Some("token"));
        let service = serde_json::json!({"public_host":"node.test","capabilities":[]});
        assert!(resolve(&state, &cfg, &master, &service).await.is_err());
        assert_eq!(
            ManagedEnrollmentRepo::new(&pool).get().await.unwrap().state,
            ManagedEnrollmentState::Pending
        );
        assert!(state.business_write().await.is_err());
        assert!(resolve(&state, &cfg, &master, &service).await.is_err());
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        server.abort();
    }

    #[tokio::test]
    async fn managed_enrollment_error_response_remains_pending() {
        let (_dir, pool) = test_pool().await;
        let master = Arc::new(MasterKey::generate());
        let state = Arc::new(
            AppState::from_db(pool.clone(), master.clone(), 60, "test")
                .await
                .unwrap(),
        );
        let app = Router::new().route(
            "/api/v1/nodes/register",
            post(|| async { StatusCode::CONFLICT }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let result = resolve(
            &state,
            &config(base, Some("token")),
            &master,
            &serde_json::json!({"public_host":"node.test","capabilities":[]}),
        )
        .await;
        assert!(result.is_err());
        assert_eq!(
            ManagedEnrollmentRepo::new(&pool).get().await.unwrap().state,
            ManagedEnrollmentState::Pending
        );
        assert!(state.business_write().await.is_err());
        server.abort();
    }

    #[tokio::test]
    async fn managed_enrollment_timeout_remains_pending() {
        let (_dir, pool) = test_pool().await;
        let master = Arc::new(MasterKey::generate());
        let state = Arc::new(
            AppState::from_db(pool.clone(), master.clone(), 60, "test")
                .await
                .unwrap(),
        );
        let app = Router::new().route(
            "/api/v1/nodes/register",
            post(|| async {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                StatusCode::OK
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let cfg = ControlConfig {
            timeout_secs: 1,
            ..config(base, Some("token"))
        };
        let result = resolve(
            &state,
            &cfg,
            &master,
            &serde_json::json!({"public_host":"node.test","capabilities":[]}),
        )
        .await;
        assert!(result.is_err());
        assert_eq!(
            ManagedEnrollmentRepo::new(&pool).get().await.unwrap().state,
            ManagedEnrollmentState::Pending
        );
        assert!(state.business_write().await.is_err());
        server.abort();
    }

    #[tokio::test]
    async fn managed_enrollment_race_uses_local_router_gate() {
        for run in 0..20 {
            let (_dir, pool) = test_pool().await;
            crate::bootstrap_admin(&pool, Some(&"password".to_owned().into()))
                .await
                .unwrap();
            let master = Arc::new(MasterKey::generate());
            let state = Arc::new(
                AppState::from_db(pool.clone(), master.clone(), 60, "test")
                    .await
                    .unwrap(),
            );
            let router = nsp_api::router(state.clone());
            let login = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/auth/login")
                        .header("content-type", "application/json")
                        .body(Body::from(r#"{"password":"password"}"#))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(login.status(), StatusCode::OK);
            let login_bytes = to_bytes(login.into_body(), usize::MAX).await.unwrap();
            let login: Value = serde_json::from_slice(&login_bytes).unwrap();
            let token = login["token"].as_str().unwrap();
            let (base, _requests, server) = test_center().await;
            let cfg = config(base, Some("token"));
            let service = serde_json::json!({"public_host":"node.test","capabilities":[]});
            let write = router.oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/users")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(format!(r#"{{"name":"race-{run}"}}"#)))
                    .unwrap(),
            );
            let enroll = resolve(&state, &cfg, &master, &service);
            let (write, enrolled) = tokio::join!(write, enroll);
            let status = write.unwrap().status();
            match enrolled {
                Ok(Some(_)) => {
                    assert_eq!(status, StatusCode::CONFLICT);
                    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
                        .fetch_one(&pool)
                        .await
                        .unwrap();
                    assert_eq!(count, 0);
                }
                Err(_) => assert_eq!(status, StatusCode::CREATED),
                Ok(None) => panic!("enabled control must not resolve to standalone"),
            }
            server.abort();
        }
    }
}
