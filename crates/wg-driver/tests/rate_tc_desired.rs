use std::sync::Arc;

use async_trait::async_trait;
use nsp_core::crypto::MasterKey;
use nsp_db::{UsersRepo, WgRepo};
use nsp_netctl::{
    DesiredClass, Direction, FilterSpec, OwnerRanges, ReconcileReport, Result as NetctlResult,
    TcManager, TcOwner,
};
use nsp_wg_driver::{
    backend::BackendAvailability, BackendBringUp, BackendKind, BackendPeer, BackendPeerStats,
    ResolvedBackend, Result as WgResult, WgBackend, WgConfig, WgDriver,
};
use tempfile::TempDir;
use tokio::sync::Mutex;

const RATE_KBPS: u32 = 1_000;

#[derive(Debug, Default)]
struct RecordingTcManager {
    applies: Mutex<Vec<(TcOwner, Vec<DesiredClass>)>>,
}

#[async_trait]
impl TcManager for RecordingTcManager {
    fn owner_ranges(owner: TcOwner) -> OwnerRanges
    where
        Self: Sized,
    {
        owner.ranges()
    }

    async fn apply(&self, owner: TcOwner, desired: Vec<DesiredClass>) -> NetctlResult<()> {
        self.applies.lock().await.push((owner, desired));
        Ok(())
    }

    async fn ensure_dev_root(&self, _dev: &str) -> NetctlResult<bool> {
        Ok(true)
    }

    async fn reconcile(&self) -> NetctlResult<ReconcileReport> {
        Ok(ReconcileReport::default())
    }

    async fn remove_owner(&self, _owner: TcOwner) -> NetctlResult<()> {
        Ok(())
    }
}

#[derive(Debug, Default)]
struct CannedKernelBackend {
    peers: Mutex<Vec<BackendPeer>>,
}

#[async_trait]
impl WgBackend for CannedKernelBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Kernel
    }

    async fn up(&self, params: BackendBringUp) -> WgResult<()> {
        *self.peers.lock().await = params.initial_peers;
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
        let mut peers = self.peers.lock().await;
        if let Some(existing) = peers
            .iter_mut()
            .find(|existing| existing.public_key == peer.public_key)
        {
            *existing = peer;
        } else {
            peers.push(peer);
        }
        Ok(())
    }

    async fn remove_peer(&self, public_key: &[u8; 32]) -> WgResult<()> {
        self.peers
            .lock()
            .await
            .retain(|peer| peer.public_key != *public_key);
        Ok(())
    }

    async fn list_peer_stats(&self) -> WgResult<Vec<BackendPeerStats>> {
        Ok(self
            .peers
            .lock()
            .await
            .iter()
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
    tc: Arc<RecordingTcManager>,
    pool: nsp_db::Pool,
    _dir: TempDir,
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let pool = nsp_db::open(&dir.path().join("t.db"))
        .await
        .expect("open db");
    let cfg = WgConfig {
        interface: "wg-rate-test".to_owned(),
        listen_port: 51820,
        subnet: Some("10.88.0.0/24".parse().expect("subnet")),
        endpoint_host: Some("vpn.example.test".to_owned()),
        wan_interface: None,
        backend: BackendKind::Kernel,
    };
    let backend = Arc::new(CannedKernelBackend::default());
    let tc = Arc::new(RecordingTcManager::default());
    let driver = WgDriver::with_backend(
        cfg,
        pool.clone(),
        Arc::new(MasterKey::generate()),
        backend as Arc<dyn WgBackend>,
        ResolvedBackend {
            requested: BackendKind::Kernel,
            effective: BackendKind::Kernel,
        },
    )
    .with_tc_manager(tc.clone());
    driver.spawn_real().await.expect("spawn driver");
    assert!(driver.wg_tc_available().await);

    Fixture {
        driver,
        tc,
        pool,
        _dir: dir,
    }
}

#[tokio::test]
async fn user_peer_rate_sync_emits_wg_tc_desired_classes() {
    let fx = fixture().await;
    UsersRepo::new(&fx.pool)
        .create("u-rate", "WG Rate", None, None)
        .await
        .expect("create user");

    let (peer, _) = fx
        .driver
        .enable_user_wg("u-rate", None)
        .await
        .expect("enable wg");
    WgRepo::new(&fx.pool)
        .set_rate(&peer.id, RATE_KBPS)
        .await
        .expect("set rate");

    fx.driver.sync_from_db().await.expect("sync from db");

    let applies = fx.tc.applies.lock().await;
    let (owner, desired) = applies.last().expect("tc apply recorded");
    assert_eq!(*owner, TcOwner::WgDriver);
    assert_eq!(desired.len(), 2);

    let ranges = TcOwner::WgDriver.ranges();
    let egress = desired
        .iter()
        .find(|class| class.direction == Direction::Egress)
        .expect("egress class");
    let ingress = desired
        .iter()
        .find(|class| class.direction == Direction::Ingress)
        .expect("ingress class");

    assert_eq!(egress.class_dev, "wg-rate-test");
    assert_eq!(egress.redirect_from, None);
    assert_eq!(egress.rate_kbps, u64::from(RATE_KBPS));
    assert_eq!(egress.filter, FilterSpec::DstIp(peer.allowed_ip));
    assert!((ranges.class_min..=ranges.class_max).contains(&egress.class_id));

    assert_eq!(ingress.class_dev, "nsp-ifb-wg-rate-test");
    assert_eq!(ingress.redirect_from, Some("wg-rate-test".to_owned()));
    assert_eq!(ingress.rate_kbps, u64::from(RATE_KBPS));
    assert_eq!(ingress.filter, FilterSpec::SrcIp(peer.allowed_ip));
    assert_eq!(ingress.class_id, egress.class_id);
}
