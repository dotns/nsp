//! Apply-loop contract regression tests (NSP-006).
//!
//! Companion to `crates/proxy-driver/tests/apply_path.rs`. NSP-003
//! introduced the same "blocking apply" plumbing on the SS driver;
//! the same two contract defects therefore apply by code-shape
//! parity (codex never re-reviewed the SS commit `f0bc97d`):
//!
//! 1. Reconciler ticks must serialize through the apply loop — the
//!    apply loop is the sole writer to the running SS user set so a
//!    stale reconciler snapshot can no longer resurrect rotated /
//!    removed PSKs.
//! 2. Swap failures must propagate back through the oneshot so a
//!    synchronous API mutation can fail 5xx instead of returning
//!    200 with credential material that the running server does not
//!    recognise.

use std::{net::IpAddr, sync::Arc};

use nsp_core::{crypto::MasterKey, reconciler::ReconcileTarget};
use nsp_ss_driver::{SsDriver, SsDriverConfig, SsError};

async fn ephemeral_pool() -> nsp_db::Pool {
    let dir = std::env::temp_dir().join(format!(
        "nsp-ss-apply-{}-{}",
        std::process::id(),
        uuid::Uuid::now_v7()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    nsp_db::open(&dir.join("test.db")).await.expect("open db")
}

fn fresh_config() -> SsDriverConfig {
    SsDriverConfig::new(
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        0,
        "127.0.0.1".to_owned(),
        50,
    )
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
    let pool = ephemeral_pool().await;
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
    let pool = ephemeral_pool().await;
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
    let pool = ephemeral_pool().await;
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
    let pool = ephemeral_pool().await;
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
