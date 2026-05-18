//! Periodic user-expiry reconciler.
//!
//! Each tick scans `users.expires_at` for rows whose deadline has
//! elapsed and clears every protocol enable flag in one UPDATE. The
//! SS / WG / proxy reconcilers observe the flag transition on their
//! own next pass and tear the in-process data plane down — this loop
//! never talks to drivers directly. Per affected user we append one
//! `user.expired` audit row so the operator can reconstruct what the
//! sweeper did and when.
//!
//! NSP-007 grew two responsibilities on top of NSP-005's flag flip:
//!
//! - The candidate SELECT now reaches users whose enable flags are
//!   already zero but who still have leftover `wg_peers` /
//!   `proxy_credentials` rows from USR-001's pre-NSP-005 sweep. The
//!   audit hand-off is gated on whether anything actually changed so
//!   that genuinely clean rows don't accumulate a `user.expired`
//!   entry on every tick.
//! - After the per-chunk transactions commit we feed the freed
//!   `allowed_ip` set into [`WgDriver::release_ips_for_users`] so the
//!   in-memory IPAM doesn't double-book the released IPs.

use std::time::Duration;

use nsp_core::config::ExpiryConfig;
use nsp_core::ReconcilerHandle;
use nsp_db::{AuditRepo, Pool, UsersRepo};
use nsp_wg_driver::WgDriver;
use tokio::task::JoinHandle;

/// Spawn the expiry sweeper. Returns the `JoinHandle`; callers keep
/// it alive for the process lifetime (dropping aborts the task).
///
/// The handle is optional so tests can drive `run_once` without
/// standing up a real reconciler — in production main passes
/// `state.reconciler.clone()` so the WG and proxy drivers converge
/// in the same loop iteration that expires the user instead of
/// waiting for their next periodic tick. Without this nudge an
/// expired user's WireGuard handshake / SOCKS5 auth keeps working
/// for up to the reconciler tick interval (30 s by default).
///
/// `wg` is also optional and threads in the live WG driver so the
/// sweep can call [`WgDriver::release_ips_for_users`] after each
/// chunk commit. Passing `None` skips the IPAM hand-off entirely —
/// fine for tests that don't exercise the WG path.
pub fn spawn(
    pool: Pool,
    cfg: ExpiryConfig,
    reconciler: Option<ReconcilerHandle>,
    wg: Option<WgDriver>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let interval = Duration::from_secs(cfg.interval_secs.max(1));
        loop {
            if let Err(err) = run_once(&pool, reconciler.as_ref(), wg.as_ref()).await {
                tracing::warn!(%err, "expiry: sweep failed");
            }
            tokio::time::sleep(interval).await;
        }
    })
}

/// Run a single sweep. Public for tests so the e2e suite can advance
/// expiry deterministically instead of waiting for the timer.
pub async fn run_once(
    pool: &Pool,
    reconciler: Option<&ReconcilerHandle>,
    wg: Option<&WgDriver>,
) -> nsp_db::Result<usize> {
    let now = chrono::Utc::now().timestamp();
    let users = UsersRepo::new(pool);
    let sweep = users.expire_due(now).await?;
    if sweep.changed_user_ids.is_empty() && sweep.released_wg_ips.is_empty() {
        return Ok(0);
    }
    let audit = AuditRepo::new(pool);
    for id in &sweep.changed_user_ids {
        if let Err(err) = audit.append("system", "user.expired", Some(id), None).await {
            tracing::warn!(user_id = %id, %err, "expiry: audit append failed");
        }
    }
    // Release the IPAM entries that belonged to the deleted peer
    // rows. This is the targeted-release shape: we hand the driver
    // exactly the IPs we just freed in DB, avoiding the rebuild race
    // a wholesale `reload_ipam_from_db` would have with concurrent
    // `enable_user_wg` (which allocates from IPAM before its DB
    // insert lands).
    if let Some(wg) = wg {
        if !sweep.released_wg_ips.is_empty() {
            let released = wg.release_ips_for_users(&sweep.released_wg_ips).await;
            tracing::debug!(
                requested = sweep.released_wg_ips.len(),
                released,
                "expiry: returned wg IPs to IPAM"
            );
        }
    }
    // Wake the WG and proxy reconcilers immediately so an expired
    // user's peer / credential rows — which expire_due just dropped
    // from wg_peers and proxy_credentials — are torn out of the
    // driver's active set without waiting for the next periodic tick.
    if let Some(r) = reconciler {
        r.notify();
    }
    let changed = sweep.changed_user_ids.len();
    if changed > 0 {
        tracing::info!(count = changed, "expiry: soft-disabled users");
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nsp_db::{AuditRepo, UsersRepo};

    async fn pool() -> Pool {
        let dir = std::env::temp_dir().join(format!(
            "nsp-expiry-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        nsp_db::open(&dir.join("t.db")).await.expect("open")
    }

    #[tokio::test]
    async fn run_once_soft_disables_expired_user() {
        let pool = pool().await;
        let users = UsersRepo::new(&pool);
        users
            .create("u1", "alice", None, Some(0))
            .await
            .expect("create user");
        // Flip every protocol flag on so the sweep has work to do.
        sqlx::query(
            "UPDATE users SET ss_enabled = 1, wg_enabled = 1, proxy_enabled = 1 WHERE id = ?",
        )
        .bind("u1")
        .execute(&pool)
        .await
        .unwrap();

        let n = run_once(&pool, None, None).await.expect("sweep");
        assert_eq!(n, 1, "one user soft-disabled");

        let after = users.get("u1").await.unwrap().expect("user still exists");
        assert!(!after.ss_enabled);
        assert!(!after.wg_enabled);
        assert!(!after.proxy_enabled);
        assert_eq!(after.expires_at, Some(0));

        let audit = AuditRepo::new(&pool);
        let rows = audit.list(50).await.expect("audit list");
        let expired_rows: Vec<_> = rows
            .into_iter()
            .filter(|r| r.action == "user.expired" && r.target.as_deref() == Some("u1"))
            .collect();
        assert_eq!(expired_rows.len(), 1, "exactly one expiry audit row");
        assert_eq!(expired_rows[0].actor, "system");
    }

    #[tokio::test]
    async fn run_once_skips_future_and_clear_rows() {
        let pool = pool().await;
        let users = UsersRepo::new(&pool);
        // Future expiry → must remain enabled.
        let future = chrono::Utc::now().timestamp() + 3_600;
        users
            .create("u-future", "future", None, Some(future))
            .await
            .unwrap();
        sqlx::query("UPDATE users SET ss_enabled = 1 WHERE id = 'u-future'")
            .execute(&pool)
            .await
            .unwrap();
        // No expiry → must remain enabled.
        users.create("u-none", "none", None, None).await.unwrap();
        sqlx::query("UPDATE users SET wg_enabled = 1 WHERE id = 'u-none'")
            .execute(&pool)
            .await
            .unwrap();

        let n = run_once(&pool, None, None).await.expect("sweep");
        assert_eq!(n, 0, "no rows touched");

        let future_row = users.get("u-future").await.unwrap().unwrap();
        assert!(future_row.ss_enabled);
        let none_row = users.get("u-none").await.unwrap().unwrap();
        assert!(none_row.wg_enabled);
    }

    #[tokio::test]
    async fn run_once_idempotent_when_flags_already_clear() {
        let pool = pool().await;
        let users = UsersRepo::new(&pool);
        users.create("u2", "bob", None, Some(0)).await.unwrap();
        // No flags set, so even though the row is past its deadline
        // the sweeper should treat it as already-disabled and write
        // no audit row.
        let n = run_once(&pool, None, None).await.expect("sweep");
        assert_eq!(n, 0);
        let audit = AuditRepo::new(&pool);
        let rows = audit.list(50).await.unwrap();
        assert!(rows.iter().all(|r| r.action != "user.expired"));
    }

    #[tokio::test]
    async fn run_once_emits_audit_for_orphan_only_user() {
        // Pins NSP-007 #1 at the sweep layer: a user whose flags are
        // already 0 but whose wg_peers / proxy_credentials rows are
        // still attached (the pre-NSP-005 USR-001 leftover state)
        // must produce both an audit row and a fully-cleaned DB
        // state on the next tick.
        let pool = pool().await;
        let users = UsersRepo::new(&pool);
        users
            .create("u-orphan", "orphan", None, Some(0))
            .await
            .unwrap();
        let now = chrono::Utc::now().timestamp();
        sqlx::query(
            "INSERT INTO wg_peers(id, user_id, name, public_key, preshared_key_enc,
                                  allowed_ip, endpoint, keepalive, created_at, updated_at)
             VALUES (?, ?, NULL, ?, NULL, ?, NULL, NULL, ?, ?)",
        )
        .bind("peer-orphan")
        .bind("u-orphan")
        .bind([3u8; 32].as_slice())
        .bind("10.0.0.3")
        .bind(now)
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO proxy_credentials(user_id, username, password_enc, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind("u-orphan")
        .bind("orphan-user")
        .bind(b"sealed-blob".as_slice())
        .bind(now)
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();

        let n = run_once(&pool, None, None).await.expect("sweep");
        assert_eq!(n, 1, "orphan landed in changed_user_ids");

        let audit = AuditRepo::new(&pool);
        let rows = audit.list(50).await.unwrap();
        let expired: Vec<_> = rows
            .into_iter()
            .filter(|r| r.action == "user.expired" && r.target.as_deref() == Some("u-orphan"))
            .collect();
        assert_eq!(expired.len(), 1);
    }
}
