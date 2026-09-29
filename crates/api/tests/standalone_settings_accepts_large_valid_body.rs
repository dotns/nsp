use std::sync::Arc;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use nsp_api::{router, AppState};
use nsp_core::{auth, crypto::MasterKey};
use tower::ServiceExt;

#[tokio::test]
async fn standalone_settings_accepts_large_valid_host_patch() {
    let dir =
        std::env::temp_dir().join(format!("nsp-settings-large-body-{}", uuid::Uuid::now_v7()));
    let db = nsp_db::open(&dir.join("test.db"))
        .await
        .expect("open database");
    let state = Arc::new(
        AppState::from_db(db, Arc::new(MasterKey::generate()), 60, "test")
            .await
            .expect("load standalone state"),
    );
    assert_eq!(state.deployment_mode(), "standalone");
    let generation = nsp_db::SettingsRepo::new(&state.db)
        .token_generation()
        .await
        .expect("token generation");
    let token = auth::issue_jwt("admin", generation, 60, &state.jwt_key)
        .expect("issue token")
        .0;
    let small = String::from(r#"{"ss_listen_port":8388}"#);
    let mut large = String::from(r#"{"ss_listen_port":8389}"#);
    large.push_str(&" ".repeat(65_537 - large.len()));
    assert_eq!(large.len(), 65_537);
    for body in [small, large] {
        let request = Request::builder()
            .method(Method::PATCH)
            .uri("/api/settings")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(body))
            .expect("request");
        let response = router(state.clone())
            .oneshot(request)
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK);
    }
    assert_eq!(
        nsp_db::SettingsRepo::new(&state.db)
            .get()
            .await
            .expect("settings")
            .ss_listen_port,
        8389
    );
}
