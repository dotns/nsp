#[allow(dead_code)]
#[path = "../src/managed_users.rs"]
mod managed_users;

use base64::{engine::general_purpose::STANDARD, Engine};
use managed_users::{expire_due, ManagedUsers, ResultKind};
use nsp_core::{crypto::MasterKey, managed::RichUser};
use nsp_proxy_driver::{ProxyDriver, ProxyDriverConfig};
use nsp_wg_driver::{BackendKind, WgConfig, WgDriver};
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

#[tokio::test]
async fn failed_tunnel_removal_does_not_starve_other_expired_users() {
    let dir = tempfile::tempdir().unwrap();
    let pool = nsp_db::open(&dir.path().join("access.sqlite"))
        .await
        .unwrap();
    let key = Arc::new(MasterKey::generate());
    let proxy = ProxyDriver::new(
        ProxyDriverConfig::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, 0, "127.0.0.1".into(), 1),
        pool.clone(),
        key.clone(),
    );
    proxy.start().await.unwrap();
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    drop(rx);
    let wg = WgDriver::new(
        WgConfig {
            interface: "wg-expiry-test".into(),
            listen_port: 51820,
            subnet: Some("10.66.66.0/24".parse().unwrap()),
            endpoint_host: Some("example.test".into()),
            wan_interface: None,
            backend: BackendKind::Userspace,
        },
        pool.clone(),
        key.clone(),
        Some(tx),
    );
    let projector = ManagedUsers::new(
        pool.clone(),
        key.data_key(),
        None,
        Some(proxy.clone()),
        Some(wg),
        "10.66.66.0/24".into(),
        vec![],
    );
    let now = chrono::Utc::now().timestamp();
    let alice: RichUser = serde_json::from_value(serde_json::json!({
        "id": "alice", "name": "Alice", "note": null, "expires_at": now + 60,
        "wg_peers": [{"id": "alice-peer", "label": "client", "public_key": STANDARD.encode([19; 32]),
            "psk": null, "allowed_ip": "10.66.66.3", "rate_kbps": 0,
            "tunnel": {"psk": STANDARD.encode([29; 32])}}]
    })).unwrap();
    let bob: RichUser = serde_json::from_value(serde_json::json!({
        "id": "bob", "name": "Bob", "note": null, "expires_at": now + 60,
        "proxy": {"username": "bob", "password": "supplied_password"}, "wg_peers": []
    }))
    .unwrap();
    for user in [&alice, &bob] {
        let installed = projector
            .reconcile(user.id(), Some(user), "installed")
            .await;
        assert!(
            installed
                .iter()
                .all(|item| item.result == ResultKind::Completed),
            "{installed:?}"
        );
    }
    assert!(
        nsp_db::UsersRepo::new(&pool)
            .get("bob")
            .await
            .unwrap()
            .unwrap()
            .proxy_enabled
    );
    let first = expire_due(&pool, now + 120).await;
    assert!(
        first.is_err(),
        "control: closed tunnel channel must fail Alice's expiry"
    );
    let second = expire_due(&pool, now + 120).await;
    assert!(
        second.is_err(),
        "control: the same durable tunnel failure remains pending"
    );
    let bob_enabled = nsp_db::UsersRepo::new(&pool)
        .get("bob")
        .await
        .unwrap()
        .unwrap()
        .proxy_enabled;
    let credentials: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM proxy_credentials WHERE user_id='bob'")
            .fetch_one(&pool)
            .await
            .unwrap();
    proxy.stop().await.unwrap();
    assert!(!bob_enabled && credentials == 0,
        "two sweeps past Bob's expiry must remove his grant despite Alice's tunnel failure: enabled={bob_enabled}, credentials={credentials}");
}
