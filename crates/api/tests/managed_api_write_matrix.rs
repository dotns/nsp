use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use axum::{
    body::{to_bytes, Body},
    http::{Method, Request, StatusCode},
};
use nsp_api::{router, AppState};
use nsp_core::{auth, crypto::MasterKey};
use nsp_db::{ManagedEnrollmentRepo, ManagedEnrollmentState};
use tower::ServiceExt;

// Inventory comes from the top-level mounts and route builders, independently
// of the contract. Unsupported router syntax fails this test rather than
// silently dropping a route from the inventory.
fn function_body<'a>(source: &'a str, name: &str) -> &'a str {
    let signature = format!("pub fn {name}(");
    let start = source.find(&signature).expect("router function missing");
    let open = source[start..].find('{').expect("router body missing") + start;
    let mut depth = 0;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &source[open + 1..open + offset];
                }
            }
            _ => {}
        }
    }
    panic!("unterminated router function {name}");
}

fn calls<'a>(source: &'a str, name: &str) -> Vec<&'a str> {
    let needle = format!(".{name}(");
    let mut result = Vec::new();
    let mut offset = 0;
    while let Some(found) = source[offset..].find(&needle) {
        let open = offset + found + needle.len();
        let mut depth = 1;
        let mut quoted = false;
        for (index, byte) in source.as_bytes()[open..].iter().enumerate() {
            match byte {
                b'"' => quoted = !quoted,
                b'(' if !quoted => depth += 1,
                b')' if !quoted => {
                    depth -= 1;
                    if depth == 0 {
                        result.push(&source[open..open + index]);
                        offset = open + index + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        assert!(depth == 0, "unterminated .{name} call");
    }
    result
}

fn route_source(module: &str) -> &'static str {
    match module {
        "routes" => include_str!("../src/routes.rs"),
        "audit" => include_str!("../src/audit.rs"),
        "asset" => include_str!("../src/asset.rs"),
        "dns" => include_str!("../src/dns.rs"),
        "settings" => include_str!("../src/settings.rs"),
        "obfuscation" => include_str!("../src/obfuscation.rs"),
        "ss" => include_str!("../src/ss.rs"),
        "wg" => include_str!("../src/wg.rs"),
        "split_tunnel" => include_str!("../src/split_tunnel.rs"),
        "proxy" => include_str!("../src/proxy.rs"),
        "users" => include_str!("../src/users.rs"),
        "iptables" => include_str!("../src/iptables.rs"),
        _ => panic!("unrecognized mounted API module: {module}"),
    }
}

fn mounted_routes() -> BTreeSet<String> {
    let main = function_body(include_str!("../src/lib.rs"), "router");
    let api = main.split(".layer(").next().expect("API router layer");
    let mut mounts = Vec::new();
    for call in calls(api, "merge") {
        mounts.push(("", call.trim()));
    }
    for call in calls(api, "nest") {
        let start = call.find('"').expect("nest prefix");
        let end = call[start + 1..].find('"').expect("nest prefix end") + start + 1;
        mounts.push((
            &call[start + 1..end],
            call[end + 1..].trim_start_matches(',').trim(),
        ));
    }
    let mut inventory = BTreeSet::new();
    for (prefix, mount) in mounts {
        let (module, function) = mount.split_once("::").expect("mounted module function");
        let function = function.split('(').next().expect("mounted function");
        let builder = function.strip_prefix("protected_").unwrap_or(function);
        let body = function_body(route_source(module), builder);
        let routes = calls(body, "route");
        assert!(
            !routes.is_empty(),
            "mounted router has no routes: {module}::{builder}"
        );
        for route in routes {
            let start = route.find('"').expect("route path");
            let end = route[start + 1..].find('"').expect("route path end") + start + 1;
            let path = &route[start + 1..end];
            let handler = &route[end + 1..];
            let mut methods = 0;
            for (builder, method) in [
                ("get", "GET"),
                ("post", "POST"),
                ("put", "PUT"),
                ("patch", "PATCH"),
                ("delete", "DELETE"),
            ] {
                if handler.contains(&format!("{builder}(")) {
                    inventory.insert(format!("{method} {prefix}{path}"));
                    methods += 1;
                }
            }
            assert!(
                methods > 0,
                "route has no recognized method: {module}::{builder} {path}"
            );
        }
    }
    inventory
}

fn classified_routes(contract: &str) -> BTreeMap<String, String> {
    let section = contract
        .split("## Local API mutation classification")
        .nth(1)
        .expect("classification section missing")
        .split("\n## ")
        .next()
        .expect("classification section end");
    section
        .lines()
        .filter_map(|line| {
            let cells: Vec<_> = line.split('|').map(str::trim).collect();
            (cells.len() >= 5 && matches!(cells[3], "business" | "host" | "auth" | "read"))
                .then(|| (format!("{} {}", cells[1], cells[2]), cells[3].to_owned()))
        })
        .collect()
}

fn missing_mounted_routes(contract: &str) -> BTreeSet<String> {
    let classified = classified_routes(contract);
    mounted_routes()
        .into_iter()
        .filter(|route| !classified.contains_key(route))
        .collect()
}

#[test]
fn mounted_business_route_omission_is_detected() {
    let route = "POST /api/users/";
    let contract = include_str!("../../../docs/control-center.md")
        .lines()
        .filter(|line| !line.contains("| POST | /api/users/ |"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(missing_mounted_routes(&contract).contains(route));
}

fn business_routes() -> Vec<(Method, String)> {
    let contract = include_str!("../../../docs/control-center.md");
    let classified = classified_routes(contract);
    let mounted = mounted_routes();
    let documented: BTreeSet<_> = classified.keys().cloned().collect();
    assert_eq!(
        mounted, documented,
        "mounted routes differ from the classification table"
    );
    mounted
        .into_iter()
        .filter(|route| classified[route] == "business")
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

async fn settings_snapshot(state: &AppState) -> (String, String, i64, i64, i64, i64) {
    sqlx::query_as(
        "SELECT quote(domain), quote(admin_password_hash), token_generation, updated_at, ss_listen_port, wg_listen_port FROM settings LIMIT 1",
    )
    .fetch_one(&state.db)
    .await
    .expect("settings snapshot")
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
async fn settings_body_over_limit_is_rejected_without_effects() {
    for prefix in [
        r#"{"new_password":"new-password"}"#,
        r#"{"domain":"example.com","new_password":"new-password"}"#,
    ] {
        let body = format!("{prefix}{}", " ".repeat(2_097_153 - prefix.len()));
        assert_eq!(body.len(), 2_097_153);
        let state = state(ManagedEnrollmentState::Enrolled).await;
        let before = settings_snapshot(&state).await;
        let (_, runtime_before) = send(state.clone(), Method::GET, "/api/status", "").await;
        let (status, response) = send(state.clone(), Method::PATCH, "/api/settings", &body).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{response}");
        assert_eq!(response["code"], "payload_too_large");
        assert_eq!(settings_snapshot(&state).await, before);
        let (_, runtime_after) = send(state, Method::GET, "/api/status", "").await;
        assert_eq!(runtime_after, runtime_before);
    }
}

#[tokio::test]
async fn managed_host_only_and_boundary_password_updates_succeed() {
    let state = state(ManagedEnrollmentState::Enrolled).await;
    let (_, _, _, _, ss_port, wg_port) = settings_snapshot(&state).await;
    for body in [
        format!(r#"{{"ss_listen_port":{}}}"#, ss_port + 1),
        format!(r#"{{"wg_listen_port":{wg_port}}}"#),
    ] {
        let (status, response) = send(state.clone(), Method::PATCH, "/api/settings", &body).await;
        assert_eq!(status, StatusCode::OK, "{body}: {response}");
    }
    assert_eq!(settings_snapshot(&state).await.4, ss_port + 1);
    let prefix = r#"{"new_password":"new-password"}"#;
    let body = format!("{prefix}{}", " ".repeat(2_097_152 - prefix.len()));
    assert_eq!(body.len(), 2_097_152);
    let (status, response) = send(state.clone(), Method::PATCH, "/api/settings", &body).await;
    assert_eq!(status, StatusCode::OK, "{response}");
    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/auth/login")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"password":"new-password"}"#))
        .unwrap();
    assert_eq!(
        router(state).oneshot(request).await.unwrap().status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn standalone_settings_above_login_limit_reach_the_handler_unchanged() {
    let state = state(ManagedEnrollmentState::None).await;
    let prefix = r#"{"domain":"standalone.example"}"#;
    let body = format!("{prefix}{}", " ".repeat(65_537 - prefix.len()));
    assert_eq!(body.len(), 65_537);
    let (status, response) = send(state.clone(), Method::PATCH, "/api/settings", &body).await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(settings_snapshot(&state).await.0, "'standalone.example'");
}

#[tokio::test]
async fn standalone_settings_accepts_large_valid_host_patch() {
    let state = state(ManagedEnrollmentState::None).await;
    let small = String::from(r#"{"ss_listen_port":8388}"#);
    let mut large = String::from(r#"{"ss_listen_port":8389}"#);
    large.push_str(&" ".repeat(65_537 - large.len()));
    assert_eq!(large.len(), 65_537);
    for body in [small, large] {
        let (status, response) = send(state.clone(), Method::PATCH, "/api/settings", &body).await;
        assert_eq!(status, StatusCode::OK, "{response}");
    }
    assert_eq!(settings_snapshot(&state).await.4, 8389);
}

#[tokio::test]
async fn managed_mixed_settings_body_is_rejected_atomically() {
    let state = state(ManagedEnrollmentState::Enrolled).await;
    let before = settings_snapshot(&state).await;
    let (_, _, _, _, ss_port, _) = before;
    let body = format!(
        r#"{{"domain":"example.com","ss_listen_port":{ss_port},"new_password":"new-password"}}"#
    );
    let (status, response) = send(state.clone(), Method::PATCH, "/api/settings", &body).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response["code"], "managed_by_center");
    assert_eq!(settings_snapshot(&state).await, before);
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

#[tokio::test]
#[ignore = "run in an isolated concurrency check"]
async fn ownership_lock_concurrency_profile() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    const WRITERS: usize = 64;
    // Calibrate the completion counter against an independently known number
    // of standalone writes before using it to judge blocked writes.
    let control = state(ManagedEnrollmentState::None).await;
    let accepted = Arc::new(AtomicUsize::new(0));
    let mut control_tasks = tokio::task::JoinSet::new();
    for _ in 0..WRITERS {
        let state = control.clone();
        let accepted = accepted.clone();
        control_tasks.spawn(async move {
            let _guard = state.business_write().await.expect("standalone write");
            accepted.fetch_add(1, Ordering::SeqCst);
        });
    }
    while let Some(result) = control_tasks.join_next().await {
        result.expect("control writer");
    }
    assert_eq!(accepted.load(Ordering::SeqCst), WRITERS);
    assert_eq!(accepted.load(Ordering::SeqCst), WRITERS);

    let state = state(ManagedEnrollmentState::None).await;
    let in_flight = state.business_write().await.expect("first write");
    let (acquired_tx, mut acquired_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let enrolling = state.clone();
    let exclusive = tokio::spawn(async move {
        let guard = enrolling.enrollment_exclusive().await;
        guard
            .transition(
                ManagedEnrollmentState::None,
                ManagedEnrollmentState::Pending,
                None,
                None,
                None,
            )
            .await
            .expect("pending transition");
        acquired_tx
            .send(())
            .expect("announce exclusive acquisition");
        release_rx.await.expect("release exclusive lock");
        drop(guard);
    });
    tokio::task::yield_now().await;
    assert!(matches!(
        acquired_rx.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    drop(in_flight);
    acquired_rx
        .await
        .expect("exclusive acquisition after write");

    let started = Arc::new(tokio::sync::Barrier::new(WRITERS + 1));
    let rejected = Arc::new(AtomicUsize::new(0));
    let slipped = Arc::new(AtomicUsize::new(0));
    let mut queued = tokio::task::JoinSet::new();
    for _ in 0..WRITERS {
        let state = state.clone();
        let started = started.clone();
        let rejected = rejected.clone();
        let slipped = slipped.clone();
        queued.spawn(async move {
            started.wait().await;
            match state.business_write().await {
                Err(nsp_api::ApiError::Code {
                    code: "managed_by_center",
                    ..
                }) => {
                    rejected.fetch_add(1, Ordering::SeqCst);
                }
                Ok(_) => {
                    slipped.fetch_add(1, Ordering::SeqCst);
                }
                Err(error) => panic!("unexpected ownership response: {error}"),
            }
        });
    }
    started.wait().await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    assert_eq!(
        rejected.load(Ordering::SeqCst) + slipped.load(Ordering::SeqCst),
        0
    );
    assert_eq!(
        rejected.load(Ordering::SeqCst) + slipped.load(Ordering::SeqCst),
        0
    );
    release_tx.send(()).expect("release exclusive lock");
    while let Some(result) = queued.join_next().await {
        result.expect("queued writer");
    }
    exclusive.await.expect("enrollment task");
    assert_eq!(slipped.load(Ordering::SeqCst), 0);
    assert_eq!(rejected.load(Ordering::SeqCst), WRITERS);
    assert_eq!(slipped.load(Ordering::SeqCst), 0);
    assert_eq!(rejected.load(Ordering::SeqCst), WRITERS);
}
