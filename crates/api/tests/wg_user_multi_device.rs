use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
};
use ipnetwork::IpNetwork;
use nsp_api::{state::ObfuscationApiState, AppState};
use nsp_core::{
    auth,
    crypto::{JwtKey, MasterKey},
};
use nsp_wg_driver::{BackendKind, WgConfig, WgDriver};
use secrecy::SecretString;
use serde_json::{json, Value};
use tower::ServiceExt as _;

const WG_SUBNET: &str = "10.66.66.0/24";

fn master_key() -> Arc<MasterKey> {
    let generated = MasterKey::generate();
    let b64 = SecretString::from(generated.to_base64());
    Arc::new(MasterKey::from_base64(&b64).expect("decode master key"))
}

fn token(jwt_key: &JwtKey) -> String {
    auth::issue_jwt("admin", 1, 60, jwt_key)
        .expect("issue jwt")
        .0
}

fn wg_config() -> WgConfig {
    WgConfig {
        interface: "wg-cli-test".to_owned(),
        listen_port: 51820,
        subnet: Some(WG_SUBNET.parse().expect("subnet")),
        endpoint_host: Some("proxy.example.com".to_owned()),
        wan_interface: None,
        backend: BackendKind::Userspace,
    }
}

async fn test_state() -> (tempfile::TempDir, Arc<AppState>) {
    let dir = tempfile::Builder::new()
        .prefix("nsp-cli-wg-user-multi-device-")
        .tempdir()
        .expect("create temp dir");
    let db = nsp_db::open(&dir.path().join("test.db"))
        .await
        .expect("open db");
    let master_key = master_key();
    let wg =
        WgDriver::new_with_max_peers_per_user(wg_config(), db.clone(), master_key.clone(), 5, None);
    wg.prepare().await.expect("prepare wg");
    wg.set_tunnel_cert_metadata(
        "self-signed",
        Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".to_owned()),
    )
    .await;
    (
        dir,
        Arc::new(
            AppState::new(db, master_key, 60, "test")
                .with_wg(wg)
                .with_obfuscation(ObfuscationApiState {
                    policy: Arc::new(std::sync::RwLock::new(
                        nsp_core::config::ObfuscationConfig {
                            enabled: true,
                            ..Default::default()
                        },
                    )),
                    cert_source: "self-signed",
                }),
        ),
    )
}

async fn send(
    state: Arc<AppState>,
    method: Method,
    uri: &str,
    bearer: &str,
    body: Option<Value>,
) -> axum::response::Response {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"));
    let body = if let Some(body) = body {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        Body::from(body.to_string())
    } else {
        Body::empty()
    };
    let req = builder.body(body).expect("request");
    nsp_api::router(state).oneshot(req).await.expect("response")
}

async fn send_json(
    state: Arc<AppState>,
    method: Method,
    uri: &str,
    bearer: &str,
    body: Option<Value>,
    expected: StatusCode,
) -> Value {
    let response = send(state, method, uri, bearer, body).await;
    assert_eq!(response.status(), expected, "{uri}");
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body bytes");
    if expected == StatusCode::NO_CONTENT {
        assert!(bytes.is_empty());
        return Value::Null;
    }
    serde_json::from_slice(&bytes).expect("json body")
}

async fn send_empty(
    state: Arc<AppState>,
    method: Method,
    uri: &str,
    bearer: &str,
    expected: StatusCode,
) {
    let response = send(state, method, uri, bearer, None).await;
    assert_eq!(response.status(), expected, "{uri}");
}

async fn create_peer(state: Arc<AppState>, token: &str, user_id: &str, label: &str) -> Value {
    send_json(
        state,
        Method::POST,
        &format!("/api/users/{user_id}/wg/peers"),
        token,
        Some(json!({ "label": label })),
        StatusCode::CREATED,
    )
    .await
}

async fn list_peers(state: Arc<AppState>, token: &str, user_id: &str) -> Vec<Value> {
    send_json(
        state,
        Method::GET,
        &format!("/api/users/{user_id}/wg/peers"),
        token,
        None,
        StatusCode::OK,
    )
    .await
    .as_array()
    .expect("peer list")
    .clone()
}

fn peer_id(peer: &Value) -> &str {
    peer["id"].as_str().expect("peer id")
}

fn public_key(peer: &Value) -> &str {
    peer["public_key"].as_str().expect("public key")
}

fn allowed_ip(peer: &Value) -> &str {
    peer["allowed_ip"].as_str().expect("allowed_ip")
}

#[tokio::test]
async fn wg_user_multi_device() {
    let (_dir, state) = test_state().await;
    let token = token(&state.jwt_key);
    let created = send_json(
        state.clone(),
        Method::POST,
        "/api/users",
        &token,
        Some(json!({ "name": "multi-device-wg" })),
        StatusCode::CREATED,
    )
    .await;
    let user_id = created["id"].as_str().expect("user id").to_owned();

    for label in ["phone", "laptop", "tablet"] {
        create_peer(state.clone(), &token, &user_id, label).await;
    }

    let peers = list_peers(state.clone(), &token, &user_id).await;
    assert_eq!(peers.len(), 3);
    assert_eq!(
        peers
            .iter()
            .map(|peer| peer["label"].as_str().expect("label"))
            .collect::<Vec<_>>(),
        ["phone", "laptop", "tablet"]
    );
    assert!(peers
        .windows(2)
        .all(|pair| pair[0]["created_at"].as_i64() <= pair[1]["created_at"].as_i64()));

    let subnet: IpNetwork = WG_SUBNET.parse().expect("subnet");
    let mut ips = std::collections::BTreeSet::new();
    for peer in &peers {
        let (ip, prefix) = allowed_ip(peer).split_once('/').expect("cidr allowed_ip");
        assert_eq!(prefix, "32");
        let ip = ip.parse::<Ipv4Addr>().expect("ipv4 allowed_ip");
        assert!(subnet.contains(IpAddr::V4(ip)), "{ip} outside {subnet}");
        assert!(ips.insert(ip), "duplicate allowed_ip {ip}");
    }

    let tunnel = send_json(
        state.clone(),
        Method::POST,
        &format!(
            "/api/users/{}/wg/peers/{}/tunnel",
            user_id,
            peer_id(&peers[0])
        ),
        &token,
        None,
        StatusCode::CREATED,
    )
    .await;
    assert_eq!(tunnel["psk"], tunnel["profile"]["psk"]);
    assert!(tunnel["profile"]["wg_quick"]
        .as_str()
        .expect("wg_quick")
        .contains("MTU = 1280"));

    let profile = send_json(
        state.clone(),
        Method::GET,
        &format!(
            "/api/users/{}/wg/peers/{}/profile?mode=quic",
            user_id,
            peer_id(&peers[0])
        ),
        &token,
        None,
        StatusCode::OK,
    )
    .await;
    assert!(profile.get("psk").is_none());
    assert_eq!(profile["endpoint"], "proxy.example.com:443");

    let qr = send(
        state.clone(),
        Method::GET,
        &format!(
            "/api/users/{}/wg/peers/{}/profile.png?mode=quic",
            user_id,
            peer_id(&peers[0])
        ),
        &token,
        None,
    )
    .await;
    assert_eq!(qr.status(), StatusCode::OK);
    let qr_bytes = to_bytes(qr.into_body(), usize::MAX).await.expect("qr body");
    assert!(qr_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

    let rotated_peer = peers[0].clone();
    let rotated = send_json(
        state.clone(),
        Method::POST,
        &format!(
            "/api/users/{}/wg/peers/{}/rotate",
            user_id,
            peer_id(&rotated_peer)
        ),
        &token,
        None,
        StatusCode::OK,
    )
    .await;
    assert_ne!(rotated["peer"]["public_key"], public_key(&rotated_peer));
    assert_eq!(rotated["peer"]["allowed_ip"], allowed_ip(&rotated_peer));

    let middle_peer_id = peer_id(&peers[1]).to_owned();
    send_empty(
        state.clone(),
        Method::DELETE,
        &format!("/api/users/{user_id}/wg/peers/{middle_peer_id}"),
        &token,
        StatusCode::NO_CONTENT,
    )
    .await;
    let peers_after_middle_delete = list_peers(state.clone(), &token, &user_id).await;
    assert_eq!(peers_after_middle_delete.len(), 2);
    let user = send_json(
        state.clone(),
        Method::GET,
        &format!("/api/users/{user_id}"),
        &token,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(user["wg_enabled"], true);

    for peer in peers_after_middle_delete {
        send_empty(
            state.clone(),
            Method::DELETE,
            &format!("/api/users/{}/wg/peers/{}", user_id, peer_id(&peer)),
            &token,
            StatusCode::NO_CONTENT,
        )
        .await;
    }
    let user = send_json(
        state.clone(),
        Method::GET,
        &format!("/api/users/{user_id}"),
        &token,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(user["wg_enabled"], false);

    for idx in 1..=5 {
        create_peer(state.clone(), &token, &user_id, &format!("cap-{idx}")).await;
    }
    let cap_response = send_json(
        state.clone(),
        Method::POST,
        &format!("/api/users/{user_id}/wg/peers"),
        &token,
        Some(json!({ "label": "cap-6" })),
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(cap_response["code"], "wg-max-peers-exceeded");
    assert_eq!(cap_response["cap"], 5);

    send_json(
        state.clone(),
        Method::DELETE,
        &format!("/api/users/{user_id}/wg"),
        &token,
        None,
        StatusCode::OK,
    )
    .await;
    send_empty(
        state,
        Method::DELETE,
        &format!("/api/users/{user_id}"),
        &token,
        StatusCode::NO_CONTENT,
    )
    .await;
}
