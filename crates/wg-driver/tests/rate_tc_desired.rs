use std::collections::{BTreeSet, HashSet};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex as StdMutex};

use async_trait::async_trait;
use nsp_core::crypto::MasterKey;
use nsp_db::{UsersRepo, WgRepo};
use nsp_netctl::{
    DesiredClass, Direction, FilterSpec, NetctlError, OwnerRanges, ReconcileReport,
    Result as NetctlResult, TcManager, TcOwner,
};
use nsp_wg_driver::{
    backend::BackendAvailability, BackendBringUp, BackendKind, BackendPeer, BackendPeerStats,
    ResolvedBackend, Result as WgResult, UserPeerCreate, WgBackend, WgConfig, WgDriver, WgError,
};
use tempfile::TempDir;
use tokio::sync::Mutex;

const RATE_KBPS: u32 = 1_000;
const REMOVE_FAILURE: &str = "injected remove failure";
const TC_FAILURE: &str = "injected tc failure";

#[derive(Debug, Default)]
struct RecordingTcManager {
    applies: Mutex<Vec<(TcOwner, Vec<DesiredClass>)>>,
    apply_error: StdMutex<Option<String>>,
}

impl RecordingTcManager {
    fn set_apply_error(&self, error: Option<&str>) {
        *self.apply_error.lock().unwrap() = error.map(str::to_owned);
    }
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
        if let Some(error) = self.apply_error.lock().unwrap().clone() {
            return Err(NetctlError::Rejected(error));
        }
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
    fail_remove_for: StdMutex<Option<[u8; 32]>>,
}

impl CannedKernelBackend {
    fn fail_remove_for(&self, public_key: [u8; 32]) {
        *self.fail_remove_for.lock().unwrap() = Some(public_key);
    }

    async fn live_public_keys(&self) -> HashSet<[u8; 32]> {
        self.peers
            .lock()
            .await
            .iter()
            .map(|peer| peer.public_key)
            .collect()
    }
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
        if *self.fail_remove_for.lock().unwrap() == Some(*public_key) {
            return Err(WgError::Invalid(REMOVE_FAILURE.to_owned()));
        }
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
                // Installed peers count as active, so rated ones are shaped.
                last_handshake: Some(std::time::Duration::from_secs(5)),
            })
            .collect())
    }

    fn availability(&self) -> BackendAvailability {
        BackendAvailability::ok()
    }
}

struct Fixture {
    driver: WgDriver,
    backend: Arc<CannedKernelBackend>,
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
        backend.clone() as Arc<dyn WgBackend>,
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
        backend,
        tc,
        pool,
        _dir: dir,
    }
}

async fn create_user_with_three_peers(fx: &Fixture, user_id: &str) -> Vec<nsp_db::WgPeerRow> {
    UsersRepo::new(&fx.pool)
        .create(user_id, user_id, None, None)
        .await
        .expect("create user");
    for _ in 0..3 {
        fx.driver
            .add_user_peer(user_id, UserPeerCreate::default())
            .await
            .expect("add user peer");
    }
    WgRepo::new(&fx.pool)
        .list_by_user(user_id)
        .await
        .expect("list user peers")
}

async fn assert_user_wg_disabled(pool: &nsp_db::Pool, user_id: &str) {
    assert!(WgRepo::new(pool)
        .list_by_user(user_id)
        .await
        .expect("list user peers")
        .is_empty());
    assert!(
        !UsersRepo::new(pool)
            .get(user_id)
            .await
            .expect("get user")
            .expect("user exists")
            .wg_enabled
    );
}

#[tokio::test]
async fn disable_user_wg_drops_all_peers_when_first_peer_remove_fails() {
    let fx = fixture().await;
    let rows = create_user_with_three_peers(&fx, "u-disable-remove-fails").await;
    let failed_key = rows[0].public_key;
    let removed_keys = rows[1..]
        .iter()
        .map(|row| row.public_key)
        .collect::<HashSet<_>>();
    fx.backend.fail_remove_for(failed_key);

    let err = fx
        .driver
        .disable_user_wg("u-disable-remove-fails")
        .await
        .expect_err("disable should return the injected remove error");

    assert!(matches!(err, WgError::Invalid(msg) if msg == REMOVE_FAILURE));
    assert_user_wg_disabled(&fx.pool, "u-disable-remove-fails").await;
    let live_keys = fx.backend.live_public_keys().await;
    assert!(live_keys.contains(&failed_key));
    for removed_key in removed_keys {
        assert!(!live_keys.contains(&removed_key));
    }
}

#[tokio::test]
async fn disable_user_wg_releases_all_ips_when_tc_apply_fails() {
    let fx = fixture().await;
    let rows = create_user_with_three_peers(&fx, "u-disable-tc-fails").await;
    let old_ips = rows
        .iter()
        .map(|row| row.allowed_ip.parse::<Ipv4Addr>().expect("peer allowed_ip"))
        .collect::<BTreeSet<_>>();
    fx.tc.set_apply_error(Some(TC_FAILURE));

    let err = fx
        .driver
        .disable_user_wg("u-disable-tc-fails")
        .await
        .expect_err("disable should return the injected tc apply error");

    assert!(
        matches!(err, WgError::Invalid(msg) if msg.contains("apply wg tc desired set") && msg.contains(TC_FAILURE))
    );
    assert_user_wg_disabled(&fx.pool, "u-disable-tc-fails").await;
    assert!(fx.backend.live_public_keys().await.is_empty());

    fx.tc.set_apply_error(None);
    UsersRepo::new(&fx.pool)
        .create("u-reuse-released", "u-reuse-released", None, None)
        .await
        .expect("create reuse user");
    let mut new_ips = BTreeSet::new();
    for _ in 0..3 {
        let (peer, _) = fx
            .driver
            .add_user_peer("u-reuse-released", UserPeerCreate::default())
            .await
            .expect("add peer after disable");
        new_ips.insert(peer.allowed_ip);
    }
    assert_eq!(new_ips, old_ips);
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
