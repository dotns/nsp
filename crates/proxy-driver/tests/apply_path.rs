//! Apply-loop contract regression tests (NSP-006).
//!
//! NSP-003 / NSP-004 introduced "blocking apply" so admin mutations
//! could wait for the driver's in-memory auth map to reflect the new
//! DB state before returning. Two defects were found in follow-up
//! review:
//!
//! 1. The reconciler trait impl called `sync_from_db` directly,
//!    bypassing the apply loop. A stale reconciler snapshot could
//!    overwrite a freshly-applied mutation, resurrecting rotated /
//!    disabled credentials.
//! 2. The apply loop notified waiters with success even when
//!    `sync_from_db` failed. A mutation API would return 200 with
//!    the new credential while the runtime auth map still held the
//!    old one — clients hit 403 until the next reconciler tick.
//!
//! These tests pin both invariants. See the inline test
//! `blocking_ticks_are_notified_after_coalesced_sync` for the
//! plumbing coalescing contract.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use nsp_core::{crypto::MasterKey, reconciler::ReconcileTarget};
use nsp_db::{ProxyRepo, UsersRepo};
use nsp_proxy_driver::{ProxyDriver, ProxyDriverConfig, ProxyError};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use uuid::Uuid;

async fn ephemeral_pool() -> (tempfile::TempDir, nsp_db::Pool) {
    let dir = tempfile::Builder::new()
        .prefix("nsp-proxy-apply-")
        .tempdir()
        .expect("temp dir");
    let pool = nsp_db::open(&dir.path().join("test.db"))
        .await
        .expect("open db");
    (dir, pool)
}

fn fresh_config() -> ProxyDriverConfig {
    fresh_config_with_debounce(50)
}

fn fresh_config_with_debounce(debounce_ms: u64) -> ProxyDriverConfig {
    let mut cfg = ProxyDriverConfig::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        0,
        0,
        "127.0.0.1".to_owned(),
        debounce_ms,
    );
    // Loopback echo target; the production default rejects loopback.
    cfg.allow_loopback_destinations = true;
    cfg
}

async fn stored_password(pool: &nsp_db::Pool, master: &MasterKey, user_id: &str) -> String {
    let row = ProxyRepo::new(pool)
        .get_by_user(user_id)
        .await
        .expect("load proxy user")
        .expect("proxy credential row");
    let plain = master
        .data_key()
        .open(&row.password_enc)
        .expect("decrypt password");
    String::from_utf8(plain).expect("stored password is utf8")
}

async fn wait_for_password_change(
    pool: &nsp_db::Pool,
    master: &MasterKey,
    user_id: &str,
    previous: &str,
) -> String {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let current = stored_password(pool, master, user_id).await;
        if current != previous {
            return current;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for stored password to change"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn create_user(pool: &nsp_db::Pool, name: &str) -> String {
    let user_id = Uuid::now_v7().to_string();
    UsersRepo::new(pool)
        .create(&user_id, name, None, None)
        .await
        .expect("create user");
    user_id
}

// ---- T1: failure propagation ----

/// Corrupt the encrypted password after a successful enable, force
/// a fresh apply, and assert the caller receives `ProxyError::Apply`
/// instead of `Ok(())`. Pre-fix the apply loop would have logged a
/// warning and notified the waiter with success; the API would have
/// returned 200 + new credential while the auth map kept the old.
#[tokio::test]
async fn apply_failure_propagates_to_caller() {
    let (_dir, pool) = ephemeral_pool().await;
    let master = Arc::new(MasterKey::generate());
    let driver = ProxyDriver::new(fresh_config(), pool.clone(), master);

    let user_id = create_user(&pool, "alice").await;
    driver.start().await.expect("start");
    driver.enable_user(&user_id).await.expect("enable");
    assert_eq!(driver.status().await.users, 1);

    // Replace the encrypted password with random bytes; decryption
    // fails with AEAD tag-verification error inside sync_from_db.
    sqlx::query("UPDATE proxy_credentials SET password_enc = randomblob(8) WHERE user_id = ?")
        .bind(&user_id)
        .execute(&pool)
        .await
        .expect("corrupt cred");

    let err = driver
        .apply_all_blocking()
        .await
        .expect_err("apply must propagate the sync failure");
    assert!(
        matches!(err, ProxyError::Apply(_)),
        "expected ProxyError::Apply, got: {err:?}"
    );

    let _ = driver.stop().await;
}

#[tokio::test]
async fn apply_completion_drop_returns_apply_aborted() {
    let (_dir, pool) = ephemeral_pool().await;
    let master = Arc::new(MasterKey::generate());
    let driver = ProxyDriver::new(fresh_config_with_debounce(200), pool.clone(), master);

    let user_id = create_user(&pool, "abort-waiter").await;
    driver.start().await.expect("start");
    driver.enable_user(&user_id).await.expect("enable");

    let waiter_driver = driver.clone();
    let waiter = tokio::spawn(async move { waiter_driver.apply_all_blocking().await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    driver.stop().await.expect("stop");

    let err = waiter
        .await
        .expect("join waiter")
        .expect_err("dropped completion sender must fail");
    assert!(
        matches!(err, ProxyError::ApplyAborted),
        "expected ProxyError::ApplyAborted, got: {err:?}"
    );
}

// ---- T2: reconciler ticks serialize through the apply loop ----

/// Pre-fix the reconciler trait impl called `ProxyDriver::sync_from_db`
/// directly — which still wrote to the auth map even when the driver
/// was stopped (no `is_running` guard on the inherent method). Routing
/// through `apply_all_blocking` and bailing on `!is_running` is the
/// observable shape of the fix: a stopped driver must not have its
/// internal counters or auth map mutated by a reconciler tick, and
/// the trait impl must not return an error from a decryption that
/// only happens because we touched state we shouldn't have.
#[tokio::test]
async fn reconciler_trait_is_noop_when_driver_stopped() {
    let (_dir, pool) = ephemeral_pool().await;
    let master = Arc::new(MasterKey::generate());
    let driver = ProxyDriver::new(fresh_config(), pool.clone(), master);

    // Seed a credential with a random-bytes blob so any direct call
    // to `ProxyDriver::sync_from_db` would surface a decryption error
    // — and would have flipped `active_users` to 1 in the brief
    // window before the error.
    let user_id = create_user(&pool, "alice").await;
    sqlx::query(
        "INSERT INTO proxy_credentials(user_id, username, password_enc, created_at, updated_at)
         VALUES (?, ?, randomblob(24), 1, 1)",
    )
    .bind(&user_id)
    .bind("aaaaaaaaaaaaaaaa")
    .execute(&pool)
    .await
    .expect("seed");

    assert!(!driver.is_running().await);
    <ProxyDriver as ReconcileTarget>::sync_from_db(&driver)
        .await
        .expect("trait sync must be a no-op when stopped");
    assert_eq!(
        driver.status().await.users,
        0,
        "stopped driver's state must not be mutated by reconciler ticks"
    );
}

/// Concurrent reconciler ticks + an admin mutation must converge to
/// DB-truth: every tick is queued through the apply loop, the apply
/// loop is the sole writer to the auth map, and the latest DB read
/// wins. With N parallel reconciler ticks pre-fix, the trait impl
/// would call `ProxyDriver::sync_from_db` directly and the stale
/// snapshot from any tick that captured the DB before the mutation
/// could overwrite the post-mutation auth map.
///
/// Note: the race window is narrow enough that this test will pass
/// even against pre-fix code most of the time. It is here primarily
/// as a contract check — if regressed, it can flake. The
/// `reconciler_trait_is_noop_when_driver_stopped` test above is the
/// deterministic differentiator.
#[tokio::test]
async fn parallel_reconciler_does_not_resurrect_disabled_user() {
    let (_dir, pool) = ephemeral_pool().await;
    let master = Arc::new(MasterKey::generate());
    let driver = ProxyDriver::new(fresh_config(), pool.clone(), master);

    let user_id = create_user(&pool, "alice").await;
    driver.start().await.expect("start");
    driver.enable_user(&user_id).await.expect("enable");
    assert_eq!(driver.status().await.users, 1);

    // Kick off many stale-snapshot reconciler ticks concurrently
    // with a disable. The ticks now route through the apply loop
    // (which serializes against the disable's apply tick), so the
    // disable's apply wins and the user stays gone.
    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
        let d = driver.clone();
        handles.push(tokio::spawn(async move {
            <ProxyDriver as ReconcileTarget>::sync_from_db(&d).await
        }));
    }
    driver.disable_user(&user_id).await.expect("disable");

    for h in handles {
        h.await.expect("join").expect("reconciler ok");
    }

    assert_eq!(
        driver.status().await.users,
        0,
        "disabled user must not be resurrected by serialized reconciler ticks"
    );
    let _ = driver.stop().await;
}

// ---- T3: end-to-end rotate-then-use ----

async fn spawn_echo() -> SocketAddr {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("bind echo");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn socks5_connect(
    proxy: SocketAddr,
    user: &str,
    pass: &str,
    target: SocketAddr,
) -> std::io::Result<TcpStream> {
    let mut s = TcpStream::connect(proxy).await?;
    s.write_all(&[0x05, 0x01, 0x02]).await?;
    let mut head = [0u8; 2];
    s.read_exact(&mut head).await?;
    assert_eq!(head, [0x05, 0x02]);
    let mut msg = Vec::with_capacity(3 + user.len() + pass.len());
    msg.push(0x01);
    msg.push(user.len() as u8);
    msg.extend_from_slice(user.as_bytes());
    msg.push(pass.len() as u8);
    msg.extend_from_slice(pass.as_bytes());
    s.write_all(&msg).await?;
    let mut auth_reply = [0u8; 2];
    s.read_exact(&mut auth_reply).await?;
    if auth_reply[1] != 0x00 {
        return Err(std::io::Error::other("socks5 auth rejected"));
    }
    let ip = match target.ip() {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => panic!("test uses IPv4 echo"),
    };
    let port = target.port();
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&ip.octets());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;
    let mut resp = [0u8; 10];
    s.read_exact(&mut resp).await?;
    if resp[1] != 0x00 {
        return Err(std::io::Error::other(format!("socks5 REP={}", resp[1])));
    }
    Ok(s)
}

/// End-to-end: rotate a user's password and authenticate with the
/// new credential immediately — no `sleep` between rotate and use.
/// `rotate_user` calls `apply_all_blocking`; with the fix that call
/// only returns Ok after the apply loop has rebuilt the auth map
/// against the post-rotation DB, so the very next handshake must
/// succeed.
#[tokio::test]
async fn rotate_blocking_apply_makes_new_password_immediately_usable() {
    let echo = spawn_echo().await;
    let (_dir, pool) = ephemeral_pool().await;
    let master = Arc::new(MasterKey::generate());
    let driver = ProxyDriver::new(fresh_config(), pool.clone(), master);
    let user_id = create_user(&pool, "carol").await;

    driver.start().await.expect("start");
    let first = driver.enable_user(&user_id).await.expect("enable");
    let rotated = driver.rotate_user(&user_id).await.expect("rotate");
    assert_ne!(first.password, rotated.password);

    let proxy_port = driver.socks5_port().await;
    let proxy = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), proxy_port);

    // No `sleep` here on purpose: the contract is that
    // apply_all_blocking only returns after the swap landed.
    let mut s = socks5_connect(proxy, &rotated.username, &rotated.password, echo)
        .await
        .expect("connect with new password");
    s.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");

    // And the old one must be invalidated.
    let mut s = TcpStream::connect(proxy).await.expect("connect old");
    s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    let mut head = [0u8; 2];
    s.read_exact(&mut head).await.unwrap();
    let mut msg = Vec::new();
    msg.push(0x01);
    msg.push(rotated.username.len() as u8);
    msg.extend_from_slice(rotated.username.as_bytes());
    msg.push(first.password.len() as u8);
    msg.extend_from_slice(first.password.as_bytes());
    s.write_all(&msg).await.unwrap();
    let mut reply = [0u8; 2];
    s.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0x01, "old password must fail");

    let _ = driver.stop().await;
}

#[tokio::test]
async fn same_user_rotations_do_not_update_db_while_prior_apply_is_pending() {
    let (_dir, pool) = ephemeral_pool().await;
    let master = Arc::new(MasterKey::generate());
    let driver = ProxyDriver::new(
        fresh_config_with_debounce(300),
        pool.clone(),
        master.clone(),
    );
    let user_id = create_user(&pool, "dora").await;

    driver.start().await.expect("start");
    let first_enabled = driver.enable_user(&user_id).await.expect("enable");
    let original = first_enabled.password.clone();

    let first_driver = driver.clone();
    let first_id = user_id.clone();
    let first = tokio::spawn(async move { first_driver.rotate_user(&first_id).await });
    let first_db_password =
        wait_for_password_change(&pool, master.as_ref(), &user_id, &original).await;

    let second_driver = driver.clone();
    let second_id = user_id.clone();
    let second = tokio::spawn(async move { second_driver.rotate_user(&second_id).await });
    tokio::time::sleep(Duration::from_millis(75)).await;

    assert_eq!(
        stored_password(&pool, master.as_ref(), &user_id).await,
        first_db_password,
        "second rotation must not overwrite the DB before the first apply completes"
    );

    let first_material = first.await.expect("join first").expect("first rotate");
    assert_eq!(first_material.password, first_db_password);

    let second_material = second.await.expect("join second").expect("second rotate");
    assert_ne!(first_material.password, second_material.password);
    assert_eq!(
        second_material.password,
        stored_password(&pool, master.as_ref(), &user_id).await
    );

    let _ = driver.stop().await;
}
