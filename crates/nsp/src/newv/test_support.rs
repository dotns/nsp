//! Test helpers shared by the newv module's tests.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use nsp_core::crypto::MasterKey;
use nsp_wg_driver::backend::BackendAvailability;
use nsp_wg_driver::{
    BackendBringUp, BackendKind, BackendPeer, BackendPeerStats, ResolvedBackend,
    Result as WgResult, WgBackend, WgConfig, WgDriver,
};
use tokio::sync::Mutex;

#[derive(Debug, Default)]
pub(crate) struct RecordingBackend {
    pub(crate) peers: Mutex<HashMap<[u8; 32], BackendPeer>>,
    /// Age of each peer's last handshake, as the data plane reports it.
    pub(crate) handshakes: Mutex<HashMap<[u8; 32], std::time::Duration>>,
}

#[async_trait]
impl WgBackend for RecordingBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Userspace
    }
    async fn up(&self, params: BackendBringUp) -> WgResult<()> {
        let mut peers = self.peers.lock().await;
        peers.clear();
        for peer in params.initial_peers {
            peers.insert(peer.public_key, peer);
        }
        Ok(())
    }
    async fn down(&self) -> WgResult<()> {
        self.peers.lock().await.clear();
        Ok(())
    }
    async fn is_running(&self) -> bool {
        true
    }
    async fn add_or_update_peer(&self, peer: BackendPeer) -> WgResult<()> {
        self.peers.lock().await.insert(peer.public_key, peer);
        Ok(())
    }
    async fn remove_peer(&self, public_key: &[u8; 32]) -> WgResult<()> {
        self.peers.lock().await.remove(public_key);
        Ok(())
    }
    async fn list_peer_stats(&self) -> WgResult<Vec<BackendPeerStats>> {
        let handshakes = self.handshakes.lock().await;
        Ok(self
            .peers
            .lock()
            .await
            .values()
            .map(|peer| BackendPeerStats {
                public_key: peer.public_key,
                allowed_ip: Some(peer.allowed_ip),
                preshared_key: peer.preshared_key,
                rx_bytes: 0,
                tx_bytes: 0,
                last_handshake: handshakes.get(&peer.public_key).copied(),
            })
            .collect())
    }
    fn availability(&self) -> BackendAvailability {
        BackendAvailability::ok()
    }
}

/// A started driver on `subnet` over an in-memory backend.
pub(crate) async fn driver(pool: &nsp_db::Pool, subnet: &str) -> (WgDriver, Arc<RecordingBackend>) {
    let backend = Arc::new(RecordingBackend::default());
    let wg = WgDriver::with_backend(
        WgConfig {
            interface: "wgtest-newv".into(),
            listen_port: 0,
            subnet: Some(subnet.parse().expect("subnet")),
            endpoint_host: Some("127.0.0.1".into()),
            wan_interface: None,
            backend: BackendKind::Userspace,
        },
        pool.clone(),
        Arc::new(MasterKey::generate()),
        backend.clone() as Arc<dyn WgBackend>,
        ResolvedBackend {
            requested: BackendKind::Userspace,
            effective: BackendKind::Userspace,
        },
    );
    wg.spawn_real().await.expect("spawn driver");
    (wg, backend)
}
