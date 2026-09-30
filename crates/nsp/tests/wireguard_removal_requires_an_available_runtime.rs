#[allow(dead_code)]
#[path = "../src/managed_users.rs"]
mod managed_users;

use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use managed_users::{ManagedUsers, ResultKind, Section};
use nsp_core::{crypto::MasterKey, managed::RichUser};
use nsp_wg_driver::{
    BackendBringUp, BackendKind, BackendPeer, BackendPeerStats, ResolvedBackend, WgBackend,
    WgConfig, WgDriver,
};
use std::sync::Arc;
use tokio::sync::RwLock;

#[derive(Debug, Default)]
struct ObservedBackend(RwLock<Vec<BackendPeer>>);
#[async_trait]
impl WgBackend for ObservedBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Userspace
    }
    async fn up(&self, params: BackendBringUp) -> nsp_wg_driver::Result<()> {
        *self.0.write().await = params.initial_peers;
        Ok(())
    }
    async fn down(&self) -> nsp_wg_driver::Result<()> {
        self.0.write().await.clear();
        Ok(())
    }
    async fn is_running(&self) -> bool {
        true
    }
    async fn add_or_update_peer(&self, peer: BackendPeer) -> nsp_wg_driver::Result<()> {
        let mut peers = self.0.write().await;
        peers.retain(|old| old.public_key != peer.public_key);
        peers.push(peer);
        Ok(())
    }
    async fn remove_peer(&self, public_key: &[u8; 32]) -> nsp_wg_driver::Result<()> {
        self.0
            .write()
            .await
            .retain(|peer| &peer.public_key != public_key);
        Ok(())
    }
    async fn list_peer_stats(&self) -> nsp_wg_driver::Result<Vec<BackendPeerStats>> {
        Ok(self
            .0
            .read()
            .await
            .iter()
            .map(|peer| BackendPeerStats {
                public_key: peer.public_key,
                allowed_ip: Some(peer.allowed_ip),
                preshared_key: peer.preshared_key,
                ..Default::default()
            })
            .collect())
    }
    fn availability(&self) -> nsp_wg_driver::backend::BackendAvailability {
        nsp_wg_driver::backend::BackendAvailability::ok()
    }
}

#[tokio::test]
async fn absent_wireguard_runtime_cannot_confirm_deleting_an_installed_peer() {
    let dir = tempfile::tempdir().unwrap();
    let pool = nsp_db::open(&dir.path().join("access.sqlite"))
        .await
        .unwrap();
    let key = Arc::new(MasterKey::generate());
    let backend = Arc::new(ObservedBackend::default());
    let wg = WgDriver::with_backend(
        WgConfig {
            interface: "wg-removal-test".into(),
            listen_port: 51820,
            subnet: Some("10.66.66.0/24".parse().unwrap()),
            endpoint_host: Some("example.test".into()),
            wan_interface: None,
            backend: BackendKind::Userspace,
        },
        pool.clone(),
        key.clone(),
        backend.clone(),
        ResolvedBackend {
            requested: BackendKind::Userspace,
            effective: BackendKind::Userspace,
        },
    );
    wg.spawn_real().await.unwrap();
    let projector = ManagedUsers::new(
        pool.clone(),
        key.data_key(),
        None,
        None,
        Some(wg.clone()),
        "10.66.66.0/24".into(),
        vec![],
    );
    let user: RichUser = serde_json::from_value(serde_json::json!({
        "id": "alice", "name": "Alice", "note": null, "expires_at": null,
        "wg_peers": [{"id": "alice-peer", "label": "client", "public_key": STANDARD.encode([19; 32]),
            "psk": null, "allowed_ip": "10.66.66.3", "rate_kbps": 0}]
    })).unwrap();
    let installed = projector.reconcile("alice", Some(&user), "installed").await;
    assert!(
        installed
            .iter()
            .all(|item| item.result == ResultKind::Completed),
        "{installed:?}"
    );
    assert_eq!(backend.0.read().await.len(), 1);
    let unavailable = ManagedUsers::new(
        pool.clone(),
        key.data_key(),
        None,
        None,
        None,
        "10.66.66.0/24".into(),
        vec![],
    );
    let removed = unavailable.reconcile("alice", None, "removed").await;
    let remaining = backend.0.read().await.len();
    let pending: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM server_config WHERE key='managed.wg_apply.alice'")
            .fetch_one(&pool)
            .await
            .unwrap();
    wg.stop().await.unwrap();
    assert_eq!(
        remaining, 1,
        "control: the untouched backend still has the live peer"
    );
    assert!(removed.iter().any(|item| item.section == Section::Wg && item.result == ResultKind::RuntimeFailure)
        && pending == 1, "a missing runtime must preserve pending removal and report WG failure: {removed:?}, pending={pending}");
}
