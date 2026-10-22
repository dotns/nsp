//! User peers with a caller-supplied address and without a pre-shared
//! key, as an external system that assigns client addresses and issues
//! configs without a pre-shared key needs.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;

use async_trait::async_trait;
use ipnetwork::Ipv4Network;
use nsp_core::crypto::MasterKey;
use nsp_db::{UsersRepo, WgRepo};
use nsp_wg_driver::{
    backend::BackendAvailability, BackendBringUp, BackendKind, BackendPeer, BackendPeerStats,
    ResolvedBackend, Result as WgResult, UserPeerCreate, WgBackend, WgConfig, WgDriver, WgError,
};
use tempfile::TempDir;
use tokio::sync::Mutex;

#[derive(Debug, Default)]
struct RecordingBackend {
    peers: Mutex<HashMap<[u8; 32], BackendPeer>>,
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
                last_handshake: None,
            })
            .collect())
    }

    fn availability(&self) -> BackendAvailability {
        BackendAvailability::ok()
    }
}

struct Fixture {
    driver: WgDriver,
    backend: Arc<RecordingBackend>,
    pool: nsp_db::Pool,
    _dir: TempDir,
}

async fn fixture(subnet: Option<&str>) -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let pool = nsp_db::open(&dir.path().join("t.db"))
        .await
        .expect("open db");
    let cfg = WgConfig {
        interface: "wgtest-explicit-address".into(),
        listen_port: 0,
        subnet: subnet.map(|s| s.parse::<Ipv4Network>().expect("subnet")),
        endpoint_host: Some("127.0.0.1".into()),
        wan_interface: None,
        backend: BackendKind::Userspace,
    };
    let backend = Arc::new(RecordingBackend::default());
    let driver = WgDriver::with_backend(
        cfg,
        pool.clone(),
        Arc::new(MasterKey::generate()),
        backend.clone() as Arc<dyn WgBackend>,
        ResolvedBackend {
            requested: BackendKind::Userspace,
            effective: BackendKind::Userspace,
        },
    );
    driver.spawn_real().await.expect("spawn driver");
    let users = UsersRepo::new(&pool);
    users.create("u-a", "alpha", None, None).await.unwrap();
    users.create("u-b", "bravo", None, None).await.unwrap();
    Fixture {
        driver,
        backend,
        pool,
        _dir: dir,
    }
}

fn ip(s: &str) -> Ipv4Addr {
    s.parse().expect("ip")
}

fn explicit(address: &str, public_key: [u8; 32]) -> UserPeerCreate {
    UserPeerCreate {
        public_key: Some(public_key),
        allowed_ip: Some(ip(address)),
        without_preshared_key: true,
        ..UserPeerCreate::default()
    }
}

async fn peer_rows(pool: &nsp_db::Pool) -> usize {
    WgRepo::new(pool).list().await.unwrap().len()
}

#[tokio::test]
async fn explicit_address_is_used_as_given_without_a_preshared_key() {
    let f = fixture(Some("22.0.0.0/8")).await;

    let (view, secrets) = f
        .driver
        .add_user_peer("u-a", explicit("22.65.229.155", [1; 32]))
        .await
        .unwrap();

    assert_eq!(view.allowed_ip, ip("22.65.229.155"));
    assert!(!view.has_psk);
    assert_eq!(secrets.preshared_key, None);
    assert_eq!(secrets.private_key, None);
    let live = f.backend.peers.lock().await.get(&[1; 32]).cloned().unwrap();
    assert_eq!(live.allowed_ip, ip("22.65.229.155"));
    assert_eq!(live.preshared_key, None);
}

#[tokio::test]
async fn auto_allocation_skips_an_explicit_address() {
    let f = fixture(Some("10.77.0.0/29")).await;
    f.driver
        .add_user_peer("u-a", explicit("10.77.0.2", [1; 32]))
        .await
        .unwrap();

    let (view, secrets) = f
        .driver
        .add_user_peer("u-b", UserPeerCreate::default())
        .await
        .unwrap();

    assert_eq!(view.allowed_ip, ip("10.77.0.3"));
    assert!(view.has_psk);
    assert!(secrets.preshared_key.is_some());
}

#[tokio::test]
async fn rejected_addresses_persist_nothing() {
    let f = fixture(Some("10.77.0.0/29")).await;
    f.driver
        .add_user_peer("u-a", explicit("10.77.0.2", [1; 32]))
        .await
        .unwrap();

    for address in [
        "10.77.0.2",
        "10.77.0.1",
        "10.78.0.2",
        "10.77.0.0",
        "10.77.0.7",
    ] {
        let result = f
            .driver
            .add_user_peer("u-b", explicit(address, [2; 32]))
            .await;
        assert!(
            matches!(result, Err(WgError::Ipam(_))),
            "{address}: {result:?}"
        );
    }

    assert_eq!(peer_rows(&f.pool).await, 1);
    assert!(!f.backend.peers.lock().await.contains_key(&[2; 32]));
}

#[tokio::test]
async fn explicit_address_requires_a_subnet() {
    let f = fixture(None).await;

    let result = f
        .driver
        .add_user_peer("u-a", explicit("10.77.0.2", [1; 32]))
        .await;

    assert!(matches!(result, Err(WgError::Invalid(_))), "{result:?}");
    assert_eq!(peer_rows(&f.pool).await, 0);
}

#[tokio::test]
async fn a_failed_insert_releases_the_explicit_address() {
    let f = fixture(Some("10.77.0.0/29")).await;
    f.driver
        .add_user_peer("u-a", explicit("10.77.0.2", [1; 32]))
        .await
        .unwrap();

    // Same public key again: the database rejects it after the address
    // was reserved, so the reservation must be rolled back.
    let duplicate_key = f
        .driver
        .add_user_peer("u-b", explicit("10.77.0.3", [1; 32]))
        .await;
    assert!(duplicate_key.is_err());

    let (view, _) = f
        .driver
        .add_user_peer("u-b", explicit("10.77.0.3", [2; 32]))
        .await
        .unwrap();
    assert_eq!(view.allowed_ip, ip("10.77.0.3"));
}

#[tokio::test]
async fn rotating_keeps_a_peer_without_a_preshared_key() {
    let f = fixture(Some("22.0.0.0/8")).await;
    let (view, _) = f
        .driver
        .add_user_peer("u-a", explicit("22.1.2.3", [1; 32]))
        .await
        .unwrap();

    let (rotated, secrets) = f.driver.rotate_peer(&view.id, Some([3; 32])).await.unwrap();

    assert!(!rotated.has_psk);
    assert_eq!(secrets.preshared_key, None);
    assert_eq!(rotated.allowed_ip, ip("22.1.2.3"));
    let live = f.backend.peers.lock().await.get(&[3; 32]).cloned().unwrap();
    assert_eq!(live.preshared_key, None);
}
