//! NSP-008 P3: prove that `release_ips_for_users` actually returns the
//! freed IPv4 address to the in-memory IPAM pool.
//!
//! NSP-007 added the hand-off but the only coverage was the
//! `tests/e2e/src/22-user-expiry.test.ts` re-enable assertion, which
//! checks `new_ip != old_ip` and `public_key != old_public_key`. Both
//! are consistent with a regression that no-ops the IPAM release —
//! the second enable would simply pick the next free IP from the
//! still-undeclared half of the pool, and `enable_user_wg` always
//! mints fresh keys regardless of IPAM behaviour. The only assertion
//! that proves the IP came back to the pool is "the next allocation
//! returns the exact IP we just released", which requires exhausting
//! the pool down to one slot. A `/30` subnet leaves exactly one
//! usable peer address (`.2`), making the test trivial to set up
//! without driving the live data plane.

use std::sync::Arc;

use ipnetwork::Ipv4Network;
use nsp_core::crypto::MasterKey;
use nsp_db::UsersRepo;
use nsp_wg_driver::{BackendKind, WgConfig, WgDriver, WgError};
use tempfile::TempDir;

async fn build_driver(subnet: &str) -> (WgDriver, nsp_db::Pool, TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("t.db");
    let pool = nsp_db::open(&db_path).await.expect("open db");
    let master_key = Arc::new(MasterKey::generate());
    let subnet: Ipv4Network = subnet.parse().expect("parse subnet");
    let cfg = WgConfig {
        interface: "wgtest-ipam-release".into(),
        listen_port: 0,
        subnet: Some(subnet),
        endpoint_host: Some("127.0.0.1".into()),
        wan_interface: None,
        // Construction is backend-agnostic; we never call spawn_real
        // so no TUN / no kernel module is touched.
        backend: BackendKind::Userspace,
    };
    let driver = WgDriver::new(cfg, pool.clone(), master_key);
    driver.prepare().await.expect("prepare seeds IPAM");
    (driver, pool, dir)
}

#[tokio::test]
async fn release_ips_for_users_returns_exact_ip() {
    // /30 → 4 addresses: .0 network, .1 server, .2 only usable peer,
    // .3 broadcast. The IPAM therefore has exactly one allocatable
    // slot, so the second enable below either reuses the freed IP or
    // fails with Exhausted — there is no "different IP" outcome to
    // mask a no-op release.
    let (driver, pool, _guard) = build_driver("10.99.0.0/30").await;

    let users = UsersRepo::new(&pool);
    users
        .create("u1", "alice", None, None)
        .await
        .expect("create u1");
    users
        .create("u2", "bob", None, None)
        .await
        .expect("create u2");

    let (view, _secrets) = driver
        .enable_user_wg("u1", None)
        .await
        .expect("first enable");
    let allocated_ip = view.allowed_ip.to_string();
    assert_eq!(
        allocated_ip, "10.99.0.2",
        "the /30's single peer slot must be .2"
    );

    // Pool is now exhausted. Confirm the allocator refuses a second
    // enable so the post-release assertion below can't be confused
    // with "we still had a free slot all along".
    match driver.enable_user_wg("u2", None).await {
        Err(WgError::Ipam(_)) => {}
        other => panic!("expected Ipam(Exhausted), got {other:?}"),
    }

    // Simulate exactly what `expire_due` does for an expired user:
    // drop the wg_peers row and hand the IP back to the in-memory
    // allocator via `release_ips_for_users`. We bypass the full
    // expiry sweep so the test stays focused on the IPAM contract.
    sqlx::query("DELETE FROM wg_peers WHERE user_id = ?")
        .bind("u1")
        .execute(&pool)
        .await
        .unwrap();
    let released = driver
        .release_ips_for_users(std::slice::from_ref(&allocated_ip))
        .await;
    assert_eq!(released, 1, "the released IP must be accepted");

    // The freed IP must come straight back: if `release_ips_for_users`
    // were a silent no-op the allocator would still believe .2 was
    // taken and this enable would fail with Exhausted.
    let (view2, _secrets) = driver
        .enable_user_wg("u2", None)
        .await
        .expect("second enable after release");
    assert_eq!(
        view2.allowed_ip.to_string(),
        allocated_ip,
        "release_ips_for_users must return the IP to the pool so the next allocation reuses it"
    );
}

#[tokio::test]
async fn release_ips_for_users_skips_unparseable_and_out_of_subnet() {
    // Regression guard for the tolerance contract in the release
    // docs: stale / malformed `wg_peers.allowed_ip` entries should
    // not poison the whole batch. The valid one must still be
    // accepted.
    let (driver, pool, _guard) = build_driver("10.99.0.0/30").await;
    let users = UsersRepo::new(&pool);
    users
        .create("u1", "alice", None, None)
        .await
        .expect("create u1");
    let (view, _) = driver.enable_user_wg("u1", None).await.expect("enable");
    let ip = view.allowed_ip.to_string();
    sqlx::query("DELETE FROM wg_peers WHERE user_id = ?")
        .bind("u1")
        .execute(&pool)
        .await
        .unwrap();

    let released = driver
        .release_ips_for_users(&[
            "not-an-ip".to_owned(),
            "10.255.255.5".to_owned(),
            ip.clone(),
        ])
        .await;
    assert_eq!(
        released, 1,
        "only the in-subnet allocated IP should be counted as released"
    );
}
