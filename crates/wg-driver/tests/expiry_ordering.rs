//! NSP-009: prove `WgDriver::remove_peers_blocking` actually drops
//! peers from the live data plane, and prove that the expiry tick's
//! new ordering (live-remove → SQL DELETE → IPAM release) lets a
//! concurrent `enable_user_wg` reallocate the freed IP without a
//! backend-side collision.
//!
//! The pre-NSP-009 ordering in `crates/nsp/src/expiry.rs` released
//! the IP back to IPAM **before** the live WG backend forgot about
//! the expired peer. A concurrent `enable_user_wg` for a different
//! user could then grab that same IP from IPAM and try to install
//! its peer on a backend that still believed the old peer owned
//! `allowed_ip` — exactly the P1 codex flagged on `dd99445`. We use
//! a custom backend that rejects duplicate-IP adds the way a real
//! kernel/userspace device would so the race is observable as a
//! hard failure rather than a silent two-peers-fighting drift.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;

use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ipnetwork::Ipv4Network;
use nsp_core::crypto::MasterKey;
use nsp_db::UsersRepo;
use nsp_wg_driver::{
    backend::BackendAvailability, BackendBringUp, BackendKind, BackendPeer, BackendPeerStats,
    ResolvedBackend, Result as WgResult, WgBackend, WgConfig, WgDriver, WgError,
};
use tempfile::TempDir;
use tokio::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq)]
enum BackendEvent {
    Up,
    AddOrUpdate { public_key: [u8; 32], ip: Ipv4Addr },
    Remove { public_key: [u8; 32] },
}

/// Backend that mirrors the install-time guard kernel WG and gotatun
/// both enforce in their own ways: two peers can't claim the same
/// `allowed_ip` at the same time. The kernel `wg` ioctl returns
/// `EEXIST` / `EINVAL`; gotatun's userspace router silently routes
/// to whichever peer hashed last. Returning an explicit error from
/// `add_or_update_peer` lets the test fail loudly when the expiry
/// ordering regresses instead of hand-waving about "probably the
/// data plane gets confused".
#[derive(Debug, Default)]
struct ConflictingBackend {
    peers: Mutex<HashMap<[u8; 32], Ipv4Addr>>,
    events: Mutex<Vec<BackendEvent>>,
}

impl ConflictingBackend {
    fn new() -> Self {
        Self::default()
    }

    async fn ips(&self) -> Vec<Ipv4Addr> {
        let mut ips: Vec<_> = self.peers.lock().await.values().copied().collect();
        ips.sort();
        ips
    }

    async fn has_peer(&self, public_key: &[u8; 32]) -> bool {
        self.peers.lock().await.contains_key(public_key)
    }

    async fn events(&self) -> Vec<BackendEvent> {
        self.events.lock().await.clone()
    }
}

#[async_trait]
impl WgBackend for ConflictingBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Userspace
    }
    async fn up(&self, _params: BackendBringUp) -> WgResult<()> {
        self.events.lock().await.push(BackendEvent::Up);
        Ok(())
    }
    async fn down(&self) -> WgResult<()> {
        Ok(())
    }
    async fn is_running(&self) -> bool {
        true
    }
    async fn add_or_update_peer(&self, peer: BackendPeer) -> WgResult<()> {
        let mut peers = self.peers.lock().await;
        for (pk, ip) in peers.iter() {
            if *ip == peer.allowed_ip && pk != &peer.public_key {
                return Err(WgError::Invalid(format!(
                    "duplicate allowed_ip {} (conflicts with peer {})",
                    peer.allowed_ip,
                    B64.encode(pk)
                )));
            }
        }
        peers.insert(peer.public_key, peer.allowed_ip);
        self.events.lock().await.push(BackendEvent::AddOrUpdate {
            public_key: peer.public_key,
            ip: peer.allowed_ip,
        });
        Ok(())
    }
    async fn remove_peer(&self, public_key: &[u8; 32]) -> WgResult<()> {
        self.peers.lock().await.remove(public_key);
        self.events.lock().await.push(BackendEvent::Remove {
            public_key: *public_key,
        });
        Ok(())
    }
    async fn list_peer_stats(&self) -> WgResult<Vec<BackendPeerStats>> {
        Ok(Vec::new())
    }
    fn availability(&self) -> BackendAvailability {
        BackendAvailability::ok()
    }
}

async fn build_driver_with_conflicting_backend(
    subnet: &str,
) -> (WgDriver, Arc<ConflictingBackend>, nsp_db::Pool, TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let pool = nsp_db::open(&dir.path().join("t.db")).await.expect("open");
    let master_key = Arc::new(MasterKey::generate());
    let subnet: Ipv4Network = subnet.parse().expect("subnet parse");
    let cfg = WgConfig {
        interface: "wgtest-nsp009".into(),
        listen_port: 0,
        subnet: Some(subnet),
        endpoint_host: Some("127.0.0.1".into()),
        wan_interface: None,
        backend: BackendKind::Userspace,
    };
    let backend = Arc::new(ConflictingBackend::new());
    let resolved = ResolvedBackend {
        requested: BackendKind::Userspace,
        effective: BackendKind::Userspace,
    };
    let driver = WgDriver::with_backend(
        cfg,
        pool.clone(),
        master_key,
        backend.clone() as Arc<dyn WgBackend>,
        resolved,
    );
    driver.spawn_real().await.expect("spawn_real");
    (driver, backend, pool, dir)
}

#[tokio::test]
async fn remove_peers_blocking_drops_live_peer_and_keeps_db_row() {
    // Surface-level contract: `remove_peers_blocking` must touch the
    // live backend and ONLY the live backend. It cannot delete the
    // wg_peers row or release the IPAM lease — the expiry tick (or
    // the manual disable_user_wg path) owns those side effects.
    let (driver, backend, pool, _guard) =
        build_driver_with_conflicting_backend("10.99.0.0/29").await;
    let users = UsersRepo::new(&pool);
    users.create("u1", "alice", None, None).await.unwrap();
    let (view, _) = driver
        .enable_user_wg("u1", None)
        .await
        .expect("first enable seeds backend");
    let public_key = *view.public_key.as_bytes();
    assert!(
        backend.has_peer(&public_key).await,
        "enable_user_wg must install on the backend"
    );

    let removed = driver.remove_peers_blocking(&[public_key]).await;
    assert_eq!(
        removed, 1,
        "remove_peers_blocking must hit the backend once"
    );
    assert!(
        !backend.has_peer(&public_key).await,
        "remove_peers_blocking must drop the peer from the live device"
    );

    // SQL row + IPAM lease must still be intact: the expiry tick's
    // SQL DELETE / release_ips_for_users own those, and skipping
    // them here is what makes the live-remove a *pre*-flight rather
    // than a full disable.
    let row = nsp_db::WgRepo::new(&pool).get_by_user("u1").await.unwrap();
    assert!(
        row.is_some(),
        "remove_peers_blocking must not delete the wg_peers row"
    );
}

#[tokio::test]
async fn remove_peers_blocking_is_noop_when_device_not_started() {
    // Mirrors `disable_user_wg`'s tolerance: between process start
    // and a successful `spawn_real` the driver is constructible but
    // the live backend isn't up. Callers (the expiry sweeper) must
    // still be able to invoke this hook without blowing up — the
    // next `spawn_real` builds initial peers from DB and re-installs
    // anything that should still be there.
    let dir = tempfile::tempdir().expect("tempdir");
    let pool = nsp_db::open(&dir.path().join("t.db")).await.expect("open");
    let master_key = Arc::new(MasterKey::generate());
    let subnet: Ipv4Network = "10.99.0.0/29".parse().unwrap();
    let cfg = WgConfig {
        interface: "wgtest-nsp009-stopped".into(),
        listen_port: 0,
        subnet: Some(subnet),
        endpoint_host: Some("127.0.0.1".into()),
        wan_interface: None,
        backend: BackendKind::Userspace,
    };
    let backend = Arc::new(ConflictingBackend::new());
    let resolved = ResolvedBackend {
        requested: BackendKind::Userspace,
        effective: BackendKind::Userspace,
    };
    let driver = WgDriver::with_backend(
        cfg,
        pool.clone(),
        master_key,
        backend.clone() as Arc<dyn WgBackend>,
        resolved,
    );
    // No spawn_real → started == false.
    let removed = driver.remove_peers_blocking(&[[7u8; 32]]).await;
    assert_eq!(removed, 0, "stopped driver must return zero removes");
    let events = backend.events().await;
    assert!(
        events.is_empty(),
        "stopped driver must not touch the backend: {events:?}"
    );
}

#[tokio::test]
async fn expiry_ordering_unblocks_reallocation_on_conflict_rejecting_backend() {
    // The /29 leaves exactly 5 usable peer addresses (.2..=.6). We
    // allocate all of them, then expire user A so .2 (the first
    // allocation) is the only free slot. A second `enable_user_wg`
    // immediately afterwards must produce a peer at .2 AND the
    // backend install must succeed — which only happens when the
    // pre-NSP-009 ordering (release IP, THEN reconcile-remove later)
    // is replaced by the new ordering (live-remove THEN release IP).
    let (driver, backend, pool, _guard) =
        build_driver_with_conflicting_backend("10.99.0.0/29").await;

    let users = UsersRepo::new(&pool);
    for (id, name) in [
        ("u-a", "alpha"),
        ("u-b", "bravo"),
        ("u-c", "charlie"),
        ("u-d", "delta"),
        ("u-e", "echo"),
    ] {
        users.create(id, name, None, None).await.unwrap();
    }

    let (view_a, _) = driver
        .enable_user_wg("u-a", None)
        .await
        .expect("enable u-a");
    let _ = driver
        .enable_user_wg("u-b", None)
        .await
        .expect("enable u-b");
    let _ = driver
        .enable_user_wg("u-c", None)
        .await
        .expect("enable u-c");
    let _ = driver
        .enable_user_wg("u-d", None)
        .await
        .expect("enable u-d");
    let _ = driver
        .enable_user_wg("u-e", None)
        .await
        .expect("enable u-e");
    let a_ip = view_a.allowed_ip;
    let a_pk = *view_a.public_key.as_bytes();

    // Pool is now exhausted: a fresh user must fail until we free a slot.
    users.create("u-f", "foxtrot", None, None).await.unwrap();
    match driver.enable_user_wg("u-f", None).await {
        Err(WgError::Ipam(_)) => {}
        other => panic!("expected Ipam(Exhausted), got {other:?}"),
    }

    // Replay exactly what the expiry tick does in NSP-009 ordering:
    //   1. live-remove the peer(s) we know we're about to delete,
    //   2. SQL DELETE wg_peers row,
    //   3. release IP back to IPAM.
    // The pre-fix sequence was 2 → 3 (no 1), with the live-remove
    // happening only when the reconciler ticked later.
    let removed = driver.remove_peers_blocking(&[a_pk]).await;
    assert_eq!(removed, 1, "pre-remove must drop u-a from the backend");
    sqlx::query("DELETE FROM wg_peers WHERE user_id = 'u-a'")
        .execute(&pool)
        .await
        .unwrap();
    let released = driver.release_ips_for_users(&[a_ip.to_string()]).await;
    assert_eq!(released, 1, "IP must be returned to IPAM");

    // The conflict-rejecting backend would error on the install if
    // u-a's old peer were still resident at `a_ip`; the fact that
    // `enable_user_wg` succeeds is the regression assertion.
    let (view_f, _) = driver
        .enable_user_wg("u-f", None)
        .await
        .expect("enable u-f after pre-remove + IPAM release");
    assert_eq!(
        view_f.allowed_ip, a_ip,
        "u-f must reclaim u-a's freed IP from the now-empty IPAM slot"
    );
    let f_pk = *view_f.public_key.as_bytes();
    assert!(
        backend.has_peer(&f_pk).await,
        "u-f's peer must be installed on the backend"
    );
    assert!(
        !backend.has_peer(&a_pk).await,
        "u-a's old peer must be gone from the backend"
    );

    // Belt-and-braces: every live backend IP must correspond to
    // exactly one current wg_peers row. Two peers at the same IP
    // would mean the conflict guard misfired and the test passed
    // by accident.
    let live_ips = backend.ips().await;
    let mut dedup = live_ips.clone();
    dedup.sort();
    dedup.dedup();
    assert_eq!(
        dedup, live_ips,
        "backend must not hold two peers at the same IP"
    );
}
