//! PLAN-007 / NSP-010: IPAM is owned by the WireGuard driver.
//!
//! The meaningful orderings collapse to where the only IPAM-release
//! owner, `WgDriver::sync_from_db`, lands relative to expiry's SQL
//! DELETE and admin disable/enable calls:
//!
//! 1. expiry deletes the `wg_peers` row before reconcile; enable must
//!    not receive the still-live IP;
//! 2. admin disable wins before expiry; the shared helper removes live
//!    state, deletes SQL, and releases IPAM synchronously;
//! 3. expiry wins before admin disable; disable is idempotent and
//!    reconcile still owns live removal + IPAM release;
//! 4. a reconciler tick before expiry sees the DB row and keeps the
//!    peer; the next tick after expiry removes it;
//! 5. a stale live public key for an IP still owned by `wg_peers` is
//!    removed without releasing that IPAM slot.
//!
//! A `/30` subnet gives exactly one peer address, so any premature IPAM
//! release is observable: the next enable either gets the live IP and
//! the conflict-rejecting backend fails, or the allocator correctly
//! reports exhaustion until reconcile removes the old live peer.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use ipnetwork::Ipv4Network;
use nsp_core::crypto::MasterKey;
use nsp_db::{UsersRepo, WgPeerRow, WgRepo};
use nsp_wg_driver::{
    backend::{BackendAvailability, LazyContext},
    BackendBringUp, BackendKind, BackendPeer, BackendPeerStats, PeerResolver, ResolvedBackend,
    Result as WgResult, UserPeerCreate, WgBackend, WgConfig, WgDriver, WgError,
};
use tempfile::TempDir;
use tokio::sync::{oneshot, Mutex, Notify};
use x25519_dalek::StaticSecret;

#[derive(Debug, Default)]
struct RejectDuplicateBackend {
    peers: Mutex<HashMap<[u8; 32], BackendPeer>>,
    reloads: AtomicUsize,
    removes: AtomicUsize,
}

impl RejectDuplicateBackend {
    async fn snapshot(&self) -> HashMap<[u8; 32], Ipv4Addr> {
        self.peers
            .lock()
            .await
            .iter()
            .map(|(public_key, peer)| (*public_key, peer.allowed_ip))
            .collect()
    }

    async fn peer(&self, public_key: &[u8; 32]) -> Option<BackendPeer> {
        self.peers.lock().await.get(public_key).cloned()
    }

    async fn set_peer_preshared_key(&self, public_key: &[u8; 32], preshared_key: Option<[u8; 32]>) {
        let mut peers = self.peers.lock().await;
        let peer = peers.get_mut(public_key).expect("live backend peer");
        peer.preshared_key = preshared_key;
    }

    fn reload_count(&self) -> usize {
        self.reloads.load(Ordering::Acquire)
    }

    fn remove_count(&self) -> usize {
        self.removes.load(Ordering::Acquire)
    }
}

#[async_trait]
impl WgBackend for RejectDuplicateBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Userspace
    }

    async fn up(&self, params: BackendBringUp) -> WgResult<()> {
        let mut peers = self.peers.lock().await;
        peers.clear();
        let mut inserted = 0;
        for peer in params.initial_peers {
            for (pk, existing) in peers.iter() {
                if existing.allowed_ip == peer.allowed_ip && pk != &peer.public_key {
                    return Err(WgError::Invalid(format!(
                        "duplicate allowed_ip {} during up",
                        peer.allowed_ip
                    )));
                }
            }
            peers.insert(peer.public_key, peer);
            inserted += 1;
        }
        self.reloads.fetch_add(inserted, Ordering::AcqRel);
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
        for (pk, existing) in peers.iter() {
            if existing.allowed_ip == peer.allowed_ip && pk != &peer.public_key {
                return Err(WgError::Invalid(format!(
                    "duplicate allowed_ip {}",
                    peer.allowed_ip
                )));
            }
        }
        peers.insert(peer.public_key, peer);
        self.reloads.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    async fn remove_peer(&self, public_key: &[u8; 32]) -> WgResult<()> {
        if self.peers.lock().await.remove(public_key).is_some() {
            self.removes.fetch_add(1, Ordering::AcqRel);
        }
        Ok(())
    }

    async fn list_peer_stats(&self) -> WgResult<Vec<BackendPeerStats>> {
        Ok(self
            .peers
            .lock()
            .await
            .iter()
            .map(|(public_key, peer)| BackendPeerStats {
                public_key: *public_key,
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
    backend: Arc<RejectDuplicateBackend>,
    pool: nsp_db::Pool,
    master_key: Arc<MasterKey>,
    _dir: TempDir,
    a_ip: Ipv4Addr,
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let pool = nsp_db::open(&dir.path().join("t.db"))
        .await
        .expect("open db");
    let subnet: Ipv4Network = "10.77.0.0/30".parse().expect("subnet");
    let cfg = WgConfig {
        interface: "wgtest-driver-owned-ipam".into(),
        listen_port: 0,
        subnet: Some(subnet),
        endpoint_host: Some("127.0.0.1".into()),
        wan_interface: None,
        backend: BackendKind::Userspace,
    };
    let backend = Arc::new(RejectDuplicateBackend::default());
    let master_key = Arc::new(MasterKey::generate());
    let driver = WgDriver::with_backend(
        cfg,
        pool.clone(),
        Arc::clone(&master_key),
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
    let (view_a, _) = driver.enable_user_wg("u-a", None).await.unwrap();
    assert_eq!(view_a.allowed_ip, "10.77.0.2".parse::<Ipv4Addr>().unwrap());

    match driver.enable_user_wg("u-b", None).await {
        Err(WgError::Ipam(_)) => {}
        other => panic!("expected exhausted /30 before release, got {other:?}"),
    }

    Fixture {
        driver,
        backend,
        pool,
        master_key,
        _dir: dir,
        a_ip: view_a.allowed_ip,
    }
}

async fn mark_a_expired(pool: &nsp_db::Pool) {
    sqlx::query("UPDATE users SET expires_at = 0 WHERE id = 'u-a'")
        .execute(pool)
        .await
        .unwrap();
}

async fn expire_due(pool: &nsp_db::Pool) -> usize {
    UsersRepo::new(pool)
        .expire_due(chrono::Utc::now().timestamp(), |_| async {})
        .await
        .unwrap()
}

async fn assert_enable_b_exhausted(driver: &WgDriver) {
    match driver.enable_user_wg("u-b", None).await {
        Err(WgError::Ipam(_)) => {}
        other => panic!("enable before reconcile must not receive the live IP: {other:?}"),
    }
}

async fn enable_b_at_released_ip(driver: &WgDriver, expected: Ipv4Addr) {
    let (view_b, _) = driver.enable_user_wg("u-b", None).await.unwrap();
    assert_eq!(view_b.allowed_ip, expected);
}

#[tokio::test]
async fn expiry_reconcile_releases_all_ipam_slots_for_multi_peer_user() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pool = nsp_db::open(&dir.path().join("t.db"))
        .await
        .expect("open db");
    let cfg = WgConfig {
        interface: "wgtest-driver-owned-ipam-multi".into(),
        listen_port: 0,
        subnet: Some("10.77.1.0/29".parse().expect("subnet")),
        endpoint_host: Some("127.0.0.1".into()),
        wan_interface: None,
        backend: BackendKind::Userspace,
    };
    let backend = Arc::new(RejectDuplicateBackend::default());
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
    users.create("u-multi", "multi", None, None).await.unwrap();
    users.create("u-next", "next", None, None).await.unwrap();

    let mut old_ips = std::collections::BTreeSet::new();
    for _ in 0..3 {
        let (view, _) = driver
            .add_user_peer("u-multi", UserPeerCreate::default())
            .await
            .unwrap();
        old_ips.insert(view.allowed_ip);
    }
    assert_eq!(old_ips.len(), 3);
    assert_eq!(backend.snapshot().await.len(), 3);

    sqlx::query("UPDATE users SET expires_at = 0 WHERE id = 'u-multi'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(expire_due(&pool).await, 1);
    assert!(WgRepo::new(&pool)
        .list_by_user("u-multi")
        .await
        .unwrap()
        .is_empty());

    driver.sync_from_db().await.unwrap();
    assert!(backend.snapshot().await.is_empty());

    let mut new_ips = std::collections::BTreeSet::new();
    for _ in 0..3 {
        let (view, _) = driver
            .add_user_peer("u-next", UserPeerCreate::default())
            .await
            .unwrap();
        new_ips.insert(view.allowed_ip);
    }
    assert_eq!(new_ips, old_ips);
}

async fn assert_backend_matches_db(pool: &nsp_db::Pool, backend: &RejectDuplicateBackend) {
    let rows = WgRepo::new(pool).list().await.unwrap();
    let db: HashMap<[u8; 32], Ipv4Addr> = rows
        .into_iter()
        .map(|row| {
            (
                row.public_key,
                row.allowed_ip.parse::<Ipv4Addr>().expect("db allowed_ip"),
            )
        })
        .collect();
    let live = backend.snapshot().await;
    assert_eq!(live, db, "live backend peers must match wg_peers rows");
}

async fn rewrite_a_public_key(pool: &nsp_db::Pool) {
    sqlx::query("UPDATE wg_peers SET public_key = ? WHERE user_id = 'u-a'")
        .bind([42u8; 32].as_slice())
        .execute(pool)
        .await
        .unwrap();
}

async fn delete_a_wg_peer_row_directly(pool: &nsp_db::Pool) {
    sqlx::query("UPDATE users SET wg_enabled = 0 WHERE id = 'u-a'")
        .execute(pool)
        .await
        .unwrap();
    let result = sqlx::query("DELETE FROM wg_peers WHERE user_id = 'u-a'")
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(result.rows_affected(), 1);
}

async fn clear_a_preshared_key(pool: &nsp_db::Pool) {
    let result = sqlx::query("UPDATE wg_peers SET preshared_key_enc = NULL WHERE user_id = 'u-a'")
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(result.rows_affected(), 1);
}

async fn backend_peer_for_a(pool: &nsp_db::Pool, backend: &RejectDuplicateBackend) -> BackendPeer {
    let row = WgRepo::new(pool)
        .get_by_user("u-a")
        .await
        .unwrap()
        .expect("peer row");
    backend
        .peer(&row.public_key)
        .await
        .expect("live backend peer")
}

fn row_preshared_key(row: &WgPeerRow, master_key: &MasterKey) -> WgResult<Option<[u8; 32]>> {
    let Some(enc) = row.preshared_key_enc.as_ref() else {
        return Ok(None);
    };
    let bytes = master_key.data_key().open(enc)?;
    let arr = <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| WgError::Invalid("PSK length != 32".into()))?;
    Ok(Some(arr))
}

fn row_matches_peer(row: &WgPeerRow, master_key: &MasterKey, peer: &BackendPeer) -> WgResult<bool> {
    let allowed_ip: Ipv4Addr = row
        .allowed_ip
        .parse()
        .map_err(|e| WgError::Invalid(format!("peer allowed_ip: {e}")))?;
    Ok(row.public_key == peer.public_key
        && allowed_ip == peer.allowed_ip
        && row_preshared_key(row, master_key)? == peer.preshared_key)
}

fn row_to_backend_peer(row: &WgPeerRow, master_key: &MasterKey) -> WgResult<BackendPeer> {
    let allowed_ip: Ipv4Addr = row
        .allowed_ip
        .parse()
        .map_err(|e| WgError::Invalid(format!("peer allowed_ip: {e}")))?;
    Ok(BackendPeer {
        public_key: row.public_key,
        allowed_ip,
        endpoint: row.endpoint.as_ref().and_then(|s| s.parse().ok()),
        keepalive: row.keepalive.map(|k| k.clamp(0, u16::MAX as i64) as u16),
        preshared_key: row_preshared_key(row, master_key)?,
    })
}

struct BlockingCurrentResolver {
    pool: nsp_db::Pool,
    master_key: Arc<MasterKey>,
    peer: BackendPeer,
    resolve_started: Arc<Notify>,
    release_resolve: Arc<Notify>,
    block_next_resolve: AtomicBool,
    install_guard: Option<Arc<Mutex<()>>>,
}

impl std::fmt::Debug for BlockingCurrentResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockingCurrentResolver")
            .field("public_key", &self.peer.public_key)
            .field("allowed_ip", &self.peer.allowed_ip)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl PeerResolver for BlockingCurrentResolver {
    async fn resolve(&self, public_key: [u8; 32]) -> WgResult<Option<BackendPeer>> {
        if public_key != self.peer.public_key {
            return Ok(None);
        }
        self.resolve_started.notify_one();
        if self.block_next_resolve.swap(false, Ordering::AcqRel) {
            self.release_resolve.notified().await;
            return Ok(Some(self.peer.clone()));
        }
        WgRepo::new(&self.pool)
            .find_by_public_key(&public_key)
            .await?
            .map(|row| row_to_backend_peer(&row, &self.master_key))
            .transpose()
    }

    async fn is_current(&self, peer: &BackendPeer) -> WgResult<bool> {
        let row = WgRepo::new(&self.pool)
            .find_by_public_key(&peer.public_key)
            .await?;
        match row {
            Some(row) => row_matches_peer(&row, &self.master_key, peer),
            None => Ok(false),
        }
    }

    fn install_guard(&self) -> Option<Arc<Mutex<()>>> {
        self.install_guard.clone()
    }
}

#[tokio::test]
async fn driver_owned_ipam_interleavings_preserve_backend_db_pool_invariant() {
    let fx = fixture().await;
    mark_a_expired(&fx.pool).await;
    assert_eq!(expire_due(&fx.pool).await, 1);
    assert_enable_b_exhausted(&fx.driver).await;
    fx.driver.sync_from_db().await.unwrap();
    enable_b_at_released_ip(&fx.driver, fx.a_ip).await;
    assert_backend_matches_db(&fx.pool, &fx.backend).await;

    let fx = fixture().await;
    mark_a_expired(&fx.pool).await;
    fx.driver.disable_user_wg("u-a").await.unwrap();
    assert_eq!(expire_due(&fx.pool).await, 0);
    enable_b_at_released_ip(&fx.driver, fx.a_ip).await;
    fx.driver.sync_from_db().await.unwrap();
    assert_backend_matches_db(&fx.pool, &fx.backend).await;

    let fx = fixture().await;
    mark_a_expired(&fx.pool).await;
    assert_eq!(expire_due(&fx.pool).await, 1);
    fx.driver.disable_user_wg("u-a").await.unwrap();
    assert_enable_b_exhausted(&fx.driver).await;
    fx.driver.sync_from_db().await.unwrap();
    enable_b_at_released_ip(&fx.driver, fx.a_ip).await;
    assert_backend_matches_db(&fx.pool, &fx.backend).await;

    let fx = fixture().await;
    fx.driver.sync_from_db().await.unwrap();
    mark_a_expired(&fx.pool).await;
    assert_eq!(expire_due(&fx.pool).await, 1);
    assert_enable_b_exhausted(&fx.driver).await;
    fx.driver.sync_from_db().await.unwrap();
    enable_b_at_released_ip(&fx.driver, fx.a_ip).await;
    assert_backend_matches_db(&fx.pool, &fx.backend).await;

    let fx = fixture().await;
    rewrite_a_public_key(&fx.pool).await;
    fx.driver.sync_from_db().await.unwrap();
    assert_enable_b_exhausted(&fx.driver).await;
    assert_backend_matches_db(&fx.pool, &fx.backend).await;

    let fx = fixture().await;
    fx.driver.stop().await.unwrap();
    delete_a_wg_peer_row_directly(&fx.pool).await;
    fx.driver.sync_from_db().await.unwrap();
    enable_b_at_released_ip(&fx.driver, fx.a_ip).await;
    fx.driver.spawn_real().await.unwrap();
    fx.driver.sync_from_db().await.unwrap();
    assert_backend_matches_db(&fx.pool, &fx.backend).await;
}

#[tokio::test]
async fn sync_from_db_repairs_psk_mismatch() {
    let fx = fixture().await;
    let peer = backend_peer_for_a(&fx.pool, &fx.backend).await;
    let expected_psk = peer.preshared_key.expect("enabled user peer has PSK");
    let mut stale_psk = expected_psk;
    stale_psk[0] ^= 0xff;

    fx.backend
        .set_peer_preshared_key(&peer.public_key, Some(stale_psk))
        .await;
    let reloads_before = fx.backend.reload_count();
    let removes_before = fx.backend.remove_count();

    fx.driver.sync_from_db().await.unwrap();

    let repaired = fx
        .backend
        .peer(&peer.public_key)
        .await
        .expect("peer reinstalled");
    let row = WgRepo::new(&fx.pool)
        .get_by_user("u-a")
        .await
        .unwrap()
        .expect("peer row");
    assert!(row_matches_peer(&row, &fx.master_key, &repaired).unwrap());
    assert_eq!(repaired.preshared_key, Some(expected_psk));
    assert_eq!(fx.backend.remove_count(), removes_before + 1);
    assert_eq!(fx.backend.reload_count(), reloads_before + 1);
}

#[tokio::test]
async fn sync_from_db_keeps_normalized_absent_psk_current() {
    let fx = fixture().await;
    let peer = backend_peer_for_a(&fx.pool, &fx.backend).await;
    clear_a_preshared_key(&fx.pool).await;
    fx.backend
        .set_peer_preshared_key(&peer.public_key, None)
        .await;
    assert_eq!(fx.backend.reload_count(), 1);

    let row = WgRepo::new(&fx.pool)
        .get_by_user("u-a")
        .await
        .unwrap()
        .expect("peer row");
    assert!(row.preshared_key_enc.is_none());

    for _ in 0..3 {
        fx.driver.sync_from_db().await.unwrap();
    }

    let live = fx.backend.peer(&peer.public_key).await.expect("live peer");
    assert_eq!(live.preshared_key, None);
    assert_eq!(fx.backend.reload_count(), 1);
    assert_eq!(fx.backend.remove_count(), 0);
    assert_backend_matches_db(&fx.pool, &fx.backend).await;
}

#[tokio::test]
async fn lazy_handshake_rechecks_wg_peer_row_before_install() {
    let fx = fixture().await;
    let peer = backend_peer_for_a(&fx.pool, &fx.backend).await;
    fx.backend.remove_peer(&peer.public_key).await.unwrap();

    let resolve_started = Arc::new(Notify::new());
    let release_resolve = Arc::new(Notify::new());
    let resolver = Arc::new(BlockingCurrentResolver {
        pool: fx.pool.clone(),
        master_key: Arc::clone(&fx.master_key),
        peer: peer.clone(),
        resolve_started: Arc::clone(&resolve_started),
        release_resolve: Arc::clone(&release_resolve),
        block_next_resolve: AtomicBool::new(true),
        install_guard: None,
    });
    let ctx = LazyContext::new(StaticSecret::random(), resolver);
    let install_backend = Arc::clone(&fx.backend);
    let remove_backend = Arc::clone(&fx.backend);
    let public_key = peer.public_key;
    let install = tokio::spawn({
        let ctx = Arc::clone(&ctx);
        async move {
            ctx.resolve_and_install_for_test(
                public_key,
                move |peer| {
                    let install_backend = Arc::clone(&install_backend);
                    async move { install_backend.add_or_update_peer(peer).await }
                },
                move |public_key| async move { remove_backend.remove_peer(&public_key).await },
            )
            .await
        }
    });

    resolve_started.notified().await;
    delete_a_wg_peer_row_directly(&fx.pool).await;
    release_resolve.notify_one();

    let installed = install.await.unwrap().unwrap();
    assert!(!installed, "stale lazy resolve must not install");
    assert!(
        !fx.backend.snapshot().await.contains_key(&public_key),
        "expired peer must stay absent from the live backend"
    );
}

#[tokio::test]
async fn lazy_handshake_rollback_blocks_ipam_release_during_install() {
    let fx = fixture().await;
    let peer = backend_peer_for_a(&fx.pool, &fx.backend).await;
    fx.backend.remove_peer(&peer.public_key).await.unwrap();

    let resolver = Arc::new(BlockingCurrentResolver {
        pool: fx.pool.clone(),
        master_key: Arc::clone(&fx.master_key),
        peer: peer.clone(),
        resolve_started: Arc::new(Notify::new()),
        release_resolve: Arc::new(Notify::new()),
        block_next_resolve: AtomicBool::new(true),
        install_guard: Some(fx.driver.peer_state_lock_for_test()),
    });
    resolver.release_resolve.notify_one();
    let ctx = LazyContext::new(StaticSecret::random(), resolver);

    let install_started = Arc::new(Notify::new());
    let (resume_install, wait_install) = oneshot::channel();
    let wait_install = Arc::new(Mutex::new(Some(wait_install)));
    let install_backend = Arc::clone(&fx.backend);
    let remove_backend = Arc::clone(&fx.backend);
    let public_key = peer.public_key;
    let install = tokio::spawn({
        let ctx = Arc::clone(&ctx);
        let install_started = Arc::clone(&install_started);
        let wait_install = Arc::clone(&wait_install);
        async move {
            ctx.resolve_and_install_for_test(
                public_key,
                move |peer| {
                    let install_backend = Arc::clone(&install_backend);
                    let install_started = Arc::clone(&install_started);
                    let wait_install = Arc::clone(&wait_install);
                    async move {
                        let wait = wait_install.lock().await.take();
                        if let Some(wait) = wait {
                            install_started.notify_one();
                            wait.await
                                .map_err(|_| WgError::Invalid("install gate dropped".into()))?;
                        }
                        install_backend.add_or_update_peer(peer).await
                    }
                },
                move |public_key| async move { remove_backend.remove_peer(&public_key).await },
            )
            .await
        }
    });

    install_started.notified().await;

    let delete_committed = Arc::new(Notify::new());
    let expiry = tokio::spawn({
        let pool = fx.pool.clone();
        let driver = fx.driver.clone();
        let delete_committed = Arc::clone(&delete_committed);
        async move {
            mark_a_expired(&pool).await;
            assert_eq!(expire_due(&pool).await, 1);
            delete_committed.notify_one();
            driver.sync_from_db().await.unwrap();
        }
    });

    delete_committed.notified().await;
    assert!(
        !fx.backend.snapshot().await.contains_key(&public_key),
        "peer must not be live while expiry waits for peer_state"
    );

    resume_install.send(()).unwrap();
    let installed = install.await.unwrap().unwrap();
    assert!(!installed, "stale install must roll back to no-op");
    expiry.await.unwrap();

    assert!(
        !fx.backend.snapshot().await.contains_key(&public_key),
        "expired peer must stay absent after expiry reconcile"
    );
    enable_b_at_released_ip(&fx.driver, fx.a_ip).await;
    assert_backend_matches_db(&fx.pool, &fx.backend).await;
}

#[tokio::test]
async fn lazy_handshake_rolls_back_stale_psk_install_after_rotate() {
    let fx = fixture().await;
    let peer = backend_peer_for_a(&fx.pool, &fx.backend).await;
    let public_key = peer.public_key;

    let resolver = Arc::new(BlockingCurrentResolver {
        pool: fx.pool.clone(),
        master_key: Arc::clone(&fx.master_key),
        peer,
        resolve_started: Arc::new(Notify::new()),
        release_resolve: Arc::new(Notify::new()),
        block_next_resolve: AtomicBool::new(true),
        install_guard: None,
    });
    resolver.release_resolve.notify_one();
    let ctx = LazyContext::new(StaticSecret::random(), resolver);

    let install_started = Arc::new(Notify::new());
    let (resume_install, wait_install) = oneshot::channel();
    let wait_install = Arc::new(Mutex::new(Some(wait_install)));
    let install_backend = Arc::clone(&fx.backend);
    let remove_backend = Arc::clone(&fx.backend);
    let install = tokio::spawn({
        let ctx = Arc::clone(&ctx);
        let install_started = Arc::clone(&install_started);
        let wait_install = Arc::clone(&wait_install);
        async move {
            ctx.resolve_and_install_for_test(
                public_key,
                move |peer| {
                    let install_backend = Arc::clone(&install_backend);
                    let install_started = Arc::clone(&install_started);
                    let wait_install = Arc::clone(&wait_install);
                    async move {
                        let wait = wait_install.lock().await.take();
                        if let Some(wait) = wait {
                            install_started.notify_one();
                            wait.await
                                .map_err(|_| WgError::Invalid("install gate dropped".into()))?;
                        }
                        install_backend.add_or_update_peer(peer).await
                    }
                },
                move |public_key| async move { remove_backend.remove_peer(&public_key).await },
            )
            .await
        }
    });

    install_started.notified().await;
    let (_, rotated_secrets) = fx
        .driver
        .rotate_user_wg("u-a", Some(public_key))
        .await
        .unwrap();
    let rotated_psk = rotated_secrets.preshared_key.expect("rotated PSK");
    assert_eq!(
        fx.backend
            .peer(&public_key)
            .await
            .expect("rotated peer live")
            .preshared_key,
        Some(rotated_psk)
    );

    resume_install.send(()).unwrap();
    let installed = install.await.unwrap().unwrap();
    assert!(
        !installed,
        "stale lazy install must roll back after PSK rotation"
    );
    assert_eq!(
        fx.backend
            .peer(&public_key)
            .await
            .expect("current peer restored")
            .preshared_key,
        Some(rotated_psk),
        "live backend must keep the rotated PSK"
    );
    assert_backend_matches_db(&fx.pool, &fx.backend).await;
}
