use std::sync::Arc;

use axum::{
    body::{to_bytes, Body},
    http::{Method, Request, StatusCode},
};
use nsp_api::{router, AppState};
use nsp_core::{auth, crypto::MasterKey};
use nsp_db::{ManagedEnrollmentRepo, ManagedEnrollmentState};
use tower::ServiceExt;

const BUSINESS_ROUTES: &str = "\
PATCH /api/settings
POST /api/reload
PUT /api/dns
PUT /api/split-tunnel
POST /api/split-tunnel/refresh
POST /api/protocol/ss/start
POST /api/protocol/ss/stop
POST /api/protocol/wg/start
POST /api/protocol/wg/stop
POST /api/protocol/proxy/start
POST /api/protocol/proxy/stop
PUT /api/users/:id/ss/port
PUT /api/users/:id/ss/rate
POST /api/users/
PATCH /api/users/:id
DELETE /api/users/:id
POST /api/users/:id/ss
DELETE /api/users/:id/ss
POST /api/users/:id/ss/rotate
POST /api/users/:id/wg
DELETE /api/users/:id/wg
POST /api/users/:id/wg/peers
DELETE /api/users/:id/wg/peers/:peer_id
PATCH /api/users/:id/wg/peers/:peer_id
POST /api/users/:id/wg/peers/:peer_id/tunnel
DELETE /api/users/:id/wg/peers/:peer_id/tunnel
POST /api/users/:id/wg/peers/:peer_id/tunnel/rotate
PUT /api/users/:id/wg/peers/:peer_id/rate
POST /api/users/:id/wg/peers/:peer_id/rotate
PUT /api/users/:id/wg/rate
POST /api/users/:id/wg/rotate
POST /api/users/:id/proxy
DELETE /api/users/:id/proxy
POST /api/users/:id/proxy/rotate
POST /api/iptables/
DELETE /api/iptables/:id
POST /api/iptables/reconcile";

fn business_routes() -> Vec<(Method, String)> {
    let contract = include_str!("../../../docs/control-center.md");
    let documented: std::collections::BTreeSet<String> = contract
        .lines()
        .filter_map(|line| {
            let cells: Vec<_> = line.split('|').map(str::trim).collect();
            (cells.len() >= 5 && cells[3] == "business")
                .then(|| format!("{} {}", cells[1], cells[2]))
        })
        .collect();
    let expected: std::collections::BTreeSet<String> =
        BUSINESS_ROUTES.lines().map(str::to_owned).collect();
    assert_eq!(
        documented, expected,
        "business route missing from the classification table"
    );
    expected
        .into_iter()
        .map(|entry| {
            let (method, path) = entry.split_once(' ').expect("method and path");
            (
                method.parse().expect("method"),
                path.trim_end_matches('/')
                    .replace(":peer_id", "peer-1")
                    .replace(":id", "user-1"),
            )
        })
        .collect()
}

async fn snapshot(state: &AppState) -> (i64, i64, i64, i64, i64) {
    let users: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
        .fetch_one(&state.db)
        .await
        .unwrap();
    let peers: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM wg_peers")
        .fetch_one(&state.db)
        .await
        .unwrap();
    let rules: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM iptables_rules")
        .fetch_one(&state.db)
        .await
        .unwrap();
    let settings: (i64, i64) =
        sqlx::query_as("SELECT token_generation, updated_at FROM settings LIMIT 1")
            .fetch_one(&state.db)
            .await
            .unwrap();
    (users.0, peers.0, rules.0, settings.0, settings.1)
}

async fn state(mode: ManagedEnrollmentState) -> Arc<AppState> {
    let dir = std::env::temp_dir().join(format!("nsp-managed-api-{}", uuid::Uuid::now_v7()));
    let db = nsp_db::open(&dir.join("test.db"))
        .await
        .expect("open database");
    let repo = ManagedEnrollmentRepo::new(&db);
    if mode != ManagedEnrollmentState::None {
        repo.transition(
            ManagedEnrollmentState::None,
            ManagedEnrollmentState::Pending,
            None,
            None,
            None,
        )
        .await
        .expect("set pending enrollment");
    }
    if mode == ManagedEnrollmentState::Enrolled {
        repo.transition(
            ManagedEnrollmentState::Pending,
            mode,
            Some("node-1"),
            Some("https://center.example"),
            Some(b"sealed"),
        )
        .await
        .expect("set enrolled state");
    }
    let key = Arc::new(MasterKey::generate());
    Arc::new(
        AppState::from_db(db, key, 60, "test")
            .await
            .expect("load state"),
    )
}

async fn send(
    state: Arc<AppState>,
    method: Method,
    path: &str,
    body: &str,
) -> (StatusCode, serde_json::Value) {
    let generation = nsp_db::SettingsRepo::new(&state.db)
        .token_generation()
        .await
        .expect("token generation");
    let token = auth::issue_jwt("admin", generation, 60, &state.jwt_key)
        .expect("jwt")
        .0;
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_owned()))
        .expect("request");
    let response = router(state).oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, body)
}

#[tokio::test]
async fn managed_business_write_is_rejected() {
    for mode in [
        ManagedEnrollmentState::Pending,
        ManagedEnrollmentState::Enrolled,
    ] {
        let state = state(mode).await;
        let before = snapshot(&state).await;
        let (_, runtime_before) = send(state.clone(), Method::GET, "/api/status", "").await;
        for (method, path) in business_routes() {
            let body = if path == "/api/settings" {
                r#"{"domain":"example.com","new_password":"new-password"}"#
            } else {
                "{}"
            };
            let (status, response) = send(state.clone(), method.clone(), &path, body).await;
            assert_eq!(status, StatusCode::CONFLICT, "{method} {path}: {response}");
            assert_eq!(response["code"], "managed_by_center", "{method} {path}");
        }
        assert_eq!(snapshot(&state).await, before);
        let (_, runtime_after) = send(state, Method::GET, "/api/status", "").await;
        assert_eq!(runtime_after, runtime_before);
    }
}

#[tokio::test]
async fn standalone_business_write_and_managed_auth_maintenance() {
    let standalone = state(ManagedEnrollmentState::None).await;
    let (status, created) = send(
        standalone.clone(),
        Method::POST,
        "/api/users",
        r#"{"name":"alice"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    for (method, path) in business_routes() {
        let (_, body) = send(standalone.clone(), method, &path, "{}").await;
        assert_ne!(body["code"], "managed_by_center", "{path}");
    }

    let managed = state(ManagedEnrollmentState::Enrolled).await;
    let (status, _) = send(
        managed.clone(),
        Method::PATCH,
        "/api/settings",
        r#"{"new_password":"new-password"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/auth/login")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"password":"new-password"}"#))
        .unwrap();
    let response = router(managed.clone()).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    for path in [
        "/api/status",
        "/api/settings",
        "/api/dns",
        "/api/split-tunnel/status",
        "/api/users",
    ] {
        let (status, body) = send(managed.clone(), Method::GET, path, "").await;
        assert_ne!(status, StatusCode::CONFLICT, "{path}: {body}");
        assert_ne!(status, StatusCode::UNAUTHORIZED, "{path}: {body}");
    }
    let contract = include_str!("../../../docs/control-center.md");
    for line in contract.lines() {
        let cells: Vec<_> = line.split('|').map(str::trim).collect();
        if cells.len() < 5
            || cells[3] != "read" && cells[3] != "auth"
            || cells[1] == "POST" && cells[2] == "/api/auth/login"
        {
            continue;
        }
        let path = cells[2]
            .trim_end_matches('/')
            .replace(":peer_id", "peer-1")
            .replace(":id", "user-1");
        let method: Method = cells[1].parse().unwrap();
        let (status, body) = send(managed.clone(), method.clone(), &path, "{}").await;
        assert_ne!(status, StatusCode::CONFLICT, "{method} {path}: {body}");
        assert_ne!(status, StatusCode::UNAUTHORIZED, "{method} {path}: {body}");
    }
}

#[tokio::test]
async fn lockdown_precedes_managed_ownership() {
    for (mode, expected) in [
        (nsp_core::config::ApiMode::Readonly, StatusCode::FORBIDDEN),
        (nsp_core::config::ApiMode::Disabled, StatusCode::NOT_FOUND),
    ] {
        let mut state = Arc::try_unwrap(state(ManagedEnrollmentState::Enrolled).await)
            .ok()
            .unwrap();
        state.api_mode = mode;
        let (status, _) = send(Arc::new(state), Method::POST, "/api/users", "{}").await;
        assert_eq!(status, expected);
    }
}

#[tokio::test]
async fn enrollment_waits_for_business_write_and_blocks_new_writes() {
    let state = state(ManagedEnrollmentState::None).await;
    let first = state.business_write().await.unwrap();
    let (acquired_tx, mut acquired_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let enrolling = state.clone();
    let exclusive = tokio::spawn(async move {
        let guard = enrolling.enrollment_exclusive().await;
        acquired_tx.send(()).unwrap();
        release_rx.await.unwrap();
        drop(guard);
    });
    tokio::task::yield_now().await;
    assert!(matches!(
        acquired_rx.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    drop(first);
    acquired_rx.await.unwrap();
    let (second_tx, mut second_rx) = tokio::sync::oneshot::channel();
    let writing = state.clone();
    let second = tokio::spawn(async move {
        let _guard = writing.business_write().await.unwrap();
        second_tx.send(()).unwrap();
    });
    tokio::task::yield_now().await;
    assert!(matches!(
        second_rx.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    release_tx.send(()).unwrap();
    second_rx.await.unwrap();
    exclusive.await.unwrap();
    second.await.unwrap();
}

#[tokio::test]
async fn enrollment_transition_changes_live_and_restart_ownership() {
    let state = state(ManagedEnrollmentState::None).await;
    let exclusive = state.enrollment_exclusive().await;
    exclusive
        .transition(
            ManagedEnrollmentState::None,
            ManagedEnrollmentState::Pending,
            None,
            None,
            None,
        )
        .await
        .unwrap();
    drop(exclusive);
    let error = match state.business_write().await {
        Ok(_) => panic!("pending allowed a local write"),
        Err(error) => error,
    };
    assert!(matches!(
        error,
        nsp_api::ApiError::Code {
            code: "managed_by_center",
            ..
        }
    ));
    let reloaded = AppState::from_db(state.db.clone(), state.master_key.clone(), 60, "test")
        .await
        .unwrap();
    assert_eq!(reloaded.deployment_mode(), "managed");
}
