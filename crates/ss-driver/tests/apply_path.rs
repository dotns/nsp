//! Apply-loop contract regression tests (NSP-006).
//!
//! Companion to `crates/proxy-driver/tests/apply_path.rs`. NSP-003
//! introduced the same "blocking apply" plumbing on the SS driver;
//! the same two contract defects therefore apply by code-shape parity:
//!
//! 1. Reconciler ticks must serialize through the apply loop — the
//!    apply loop is the sole writer to the running SS user set so a
//!    stale reconciler snapshot can no longer resurrect rotated /
//!    removed PSKs.
//! 2. Swap failures must propagate back through the oneshot so a
//!    synchronous API mutation can fail 5xx instead of returning
//!    200 with credential material that the running server does not
//!    recognise.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use nsp_core::{config::PortRange, crypto::MasterKey, reconciler::ReconcileTarget};
use nsp_db::SsRepo;
use nsp_ss_driver::{driver::PSK_LEN, SsDriver, SsDriverConfig, SsError};
use tokio::net::{TcpListener, TcpStream};

async fn ephemeral_pool() -> (tempfile::TempDir, nsp_db::Pool) {
    let dir = tempfile::Builder::new()
        .prefix("nsp-ss-apply-")
        .tempdir()
        .expect("temp dir");
    let pool = nsp_db::open(&dir.path().join("test.db"))
        .await
        .expect("open db");
    (dir, pool)
}

fn fresh_config() -> SsDriverConfig {
    fresh_config_with_debounce(50)
}

fn fresh_config_with_debounce(debounce_ms: u64) -> SsDriverConfig {
    SsDriverConfig::new(
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        0,
        "127.0.0.1".to_owned(),
        debounce_ms,
    )
}

async fn stored_psk(pool: &nsp_db::Pool, master: &MasterKey, user_id: &str) -> [u8; PSK_LEN] {
    let row = SsRepo::new(pool)
        .get_user(user_id)
        .await
        .expect("load ss user")
        .expect("ss user row");
    let plain = master.data_key().open(&row.psk_enc).expect("decrypt psk");
    plain.try_into().expect("stored psk length")
}

async fn wait_for_psk_change(
    pool: &nsp_db::Pool,
    master: &MasterKey,
    user_id: &str,
    previous: [u8; PSK_LEN],
) -> [u8; PSK_LEN] {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let current = stored_psk(pool, master, user_id).await;
        if current != previous {
            return current;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for stored psk to change"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn reserve_tcp_port() -> u16 {
    let listener = std::net::TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("reserve tcp port");
    listener.local_addr().expect("reserved addr").port()
}

// ---- T1: failure propagation ----

/// Corrupt the encrypted user PSK after a successful add, force a
/// fresh apply, and assert the caller receives `SsError::Apply`
/// instead of `Ok(())`. Pre-fix the apply loop would have logged a
/// warning and notified the waiter with success; the API would have
/// returned 200 + new PSK while the running server's user manager
/// did not know about the user.
#[tokio::test]
async fn apply_failure_propagates_to_caller() {
    let (_dir, pool) = ephemeral_pool().await;
    let driver = SsDriver::new(
        fresh_config(),
        pool.clone(),
        Arc::new(MasterKey::generate()),
    );
    driver.start().await.expect("start");
    let alice = driver.add_user("alice", None).await.expect("add");
    assert_eq!(driver.status().await.users, 1);

    // Replace the encrypted PSK with random bytes; AEAD tag
    // verification fails inside `do_swap`.
    sqlx::query("UPDATE ss_credentials SET psk_enc = randomblob(8) WHERE user_id = ?")
        .bind(&alice.id)
        .execute(&pool)
        .await
        .expect("corrupt psk");

    let err = driver
        .apply_all_blocking()
        .await
        .expect_err("apply must propagate the swap failure");
    assert!(
        matches!(err, SsError::Apply(_)),
        "expected SsError::Apply, got: {err:?}"
    );

    let _ = driver.stop().await;
}

#[tokio::test]
async fn apply_completion_drop_returns_apply_aborted() {
    let (_dir, pool) = ephemeral_pool().await;
    let driver = SsDriver::new(
        fresh_config_with_debounce(200),
        pool,
        Arc::new(MasterKey::generate()),
    );
    driver.start().await.expect("start");

    let waiter_driver = driver.clone();
    let waiter = tokio::spawn(async move { waiter_driver.apply_all_blocking().await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    driver.stop().await.expect("stop");

    let err = waiter
        .await
        .expect("join waiter")
        .expect_err("dropped completion sender must fail");
    assert!(
        matches!(err, SsError::ApplyAborted),
        "expected SsError::ApplyAborted, got: {err:?}"
    );
}

// ---- T2: reconciler ticks serialize through the apply loop ----

/// Pre-fix `SsDriver::sync_from_db` would have queued through
/// `apply_all` (fire-and-forget) even when stopped — the tick would
/// either sit in the channel forever or block the caller on the
/// oneshot once the trait impl was switched to a blocking shape.
/// Post-fix the inherent method (and the trait impl that delegates
/// to it) bails on `!is_running`, so a reconciler tick against a
/// stopped driver is a true no-op.
#[tokio::test]
async fn reconciler_trait_is_noop_when_driver_stopped() {
    let (_dir, pool) = ephemeral_pool().await;
    let driver = SsDriver::new(
        fresh_config(),
        pool.clone(),
        Arc::new(MasterKey::generate()),
    );

    // Bring the driver up so add_user can render a client URL (needs
    // server_psk), then immediately stop. The credential row stays
    // in the DB — a stale reconciler tick at this point would, pre-
    // fix, attempt to queue a swap against a stopped driver.
    driver.start().await.expect("start");
    let _alice = driver.add_user("alice", None).await.expect("add");
    driver.stop().await.expect("stop");

    assert!(!driver.is_running().await);
    <SsDriver as ReconcileTarget>::sync_from_db(&driver)
        .await
        .expect("trait sync must be a no-op when stopped");
    assert_eq!(
        driver.status().await.users,
        0,
        "stopped driver's state must not be mutated by reconciler ticks"
    );
}

/// Concurrent reconciler ticks + an admin remove must converge to
/// DB-truth: every tick is queued through the apply loop, the apply
/// loop is the sole writer to the running SS user set, and the
/// latest DB read wins. With N parallel reconciler ticks pre-fix,
/// the trait impl would have queued multiple `apply_all` ticks
/// (fire-and-forget) and the admin remove could land between them,
/// leaving the runtime view inconsistent with DB.
///
/// Note: the race window is narrow enough that this test will pass
/// even against pre-fix code most of the time. It is here primarily
/// as a contract check.
#[tokio::test]
async fn parallel_reconciler_does_not_resurrect_removed_user() {
    let (_dir, pool) = ephemeral_pool().await;
    let driver = SsDriver::new(
        fresh_config(),
        pool.clone(),
        Arc::new(MasterKey::generate()),
    );
    driver.start().await.expect("start");
    let alice = driver.add_user("alice", None).await.expect("add");
    assert_eq!(driver.status().await.users, 1);

    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
        let d = driver.clone();
        handles.push(tokio::spawn(async move {
            <SsDriver as ReconcileTarget>::sync_from_db(&d).await
        }));
    }
    driver.remove_user(&alice.id).await.expect("remove");

    for h in handles {
        h.await.expect("join").expect("reconciler ok");
    }

    assert_eq!(
        driver.status().await.users,
        0,
        "removed user must not be resurrected by serialized reconciler ticks"
    );
    let _ = driver.stop().await;
}

// ---- T3: end-to-end blocking-apply contract ----

/// After a sequence of mutations completes synchronously
/// (`add_user`, then `remove_user`), the driver's `status().users`
/// must reflect DB-truth without any additional sleep. This
/// exercises the blocking-apply contract end-to-end: each mutation's
/// `apply_all_blocking` only returns once the apply loop has rebuilt
/// the server config against the post-mutation DB.
#[tokio::test]
async fn blocking_apply_keeps_user_count_in_sync_with_db() {
    let (_dir, pool) = ephemeral_pool().await;
    let driver = SsDriver::new(
        fresh_config(),
        pool.clone(),
        Arc::new(MasterKey::generate()),
    );
    driver.start().await.expect("start");

    let alice = driver.add_user("alice", None).await.expect("add alice");
    assert_eq!(driver.status().await.users, 1);

    let bob = driver.add_user("bob", None).await.expect("add bob");
    assert_eq!(driver.status().await.users, 2);

    driver.remove_user(&alice.id).await.expect("remove alice");
    assert_eq!(driver.status().await.users, 1);

    let rotated = driver.rotate_user(&bob.id).await.expect("rotate bob");
    assert_eq!(rotated.id, bob.id);
    assert_ne!(rotated.psk_hex, bob.psk_hex);
    // Rotation does not change the count but the swap still ran.
    assert_eq!(driver.status().await.users, 1);

    let _ = driver.stop().await;
}

#[tokio::test]
async fn same_user_rotations_do_not_update_db_while_prior_apply_is_pending() {
    let (_dir, pool) = ephemeral_pool().await;
    let master = Arc::new(MasterKey::generate());
    let driver = SsDriver::new(
        fresh_config_with_debounce(300),
        pool.clone(),
        master.clone(),
    );
    driver.start().await.expect("start");

    let alice = driver.add_user("alice", None).await.expect("add");
    let original = stored_psk(&pool, master.as_ref(), &alice.id).await;

    let first_driver = driver.clone();
    let first_id = alice.id.clone();
    let first = tokio::spawn(async move { first_driver.rotate_user(&first_id).await });
    let first_db_psk = wait_for_psk_change(&pool, master.as_ref(), &alice.id, original).await;

    let second_driver = driver.clone();
    let second_id = alice.id.clone();
    let second = tokio::spawn(async move { second_driver.rotate_user(&second_id).await });
    tokio::time::sleep(Duration::from_millis(75)).await;

    assert_eq!(
        stored_psk(&pool, master.as_ref(), &alice.id).await,
        first_db_psk,
        "second rotation must not overwrite the DB before the first apply completes"
    );

    let first_material = first.await.expect("join first").expect("first rotate");
    assert_eq!(first_material.psk_hex, hex::encode(first_db_psk));

    let second_material = second.await.expect("join second").expect("second rotate");
    assert_ne!(first_material.psk_hex, second_material.psk_hex);
    assert_eq!(
        second_material.psk_hex,
        hex::encode(stored_psk(&pool, master.as_ref(), &alice.id).await)
    );

    let _ = driver.stop().await;
}

#[tokio::test]
async fn failed_port_swap_restores_previous_listener() {
    let (_dir, pool) = ephemeral_pool().await;
    let old_port = reserve_tcp_port();
    let occupied = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("bind occupied port");
    let occupied_port = occupied.local_addr().expect("occupied addr").port();
    let port_range = PortRange {
        low: old_port.min(occupied_port),
        high: old_port.max(occupied_port),
    };
    let driver = SsDriver::new(
        SsDriverConfig::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            old_port,
            "127.0.0.1".to_owned(),
            50,
        )
        .with_port_range(port_range),
        pool,
        Arc::new(MasterKey::generate()),
    );
    driver.start().await.expect("start");
    let old_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), old_port);
    TcpStream::connect(old_addr)
        .await
        .expect("old listener accepts before failed swap");

    let err = driver
        .set_listen(None, Some(occupied_port), None)
        .await
        .expect_err("occupied port must fail swap");
    assert!(
        err.to_string().contains("build ss server"),
        "unexpected swap error: {err}"
    );

    TcpStream::connect(old_addr)
        .await
        .expect("old listener accepts after failed swap rollback");
    assert_eq!(driver.status().await.listen_port, old_port);

    drop(occupied);
    let _ = driver.stop().await;
}
