//! Periodic user-expiry reconciler.
//!
//! Each tick scans `users.expires_at` for rows whose deadline has
//! elapsed and clears every protocol enable flag in one UPDATE. The
//! SS / WG / proxy reconcilers observe the flag transition on their
//! own next pass and tear the in-process data plane down — this loop
//! never talks to drivers directly. Per affected user we append one
//! `user.expired` audit row so the operator can reconstruct what the
//! sweeper did and when.

use std::time::Duration;

use nsp_core::config::ExpiryConfig;
use nsp_core::ReconcilerHandle;
use nsp_db::{AuditRepo, Pool, UsersRepo};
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
pub fn spawn(
    pool: Pool,
    cfg: ExpiryConfig,
    reconciler: Option<ReconcilerHandle>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let interval = Duration::from_secs(cfg.interval_secs.max(1));
        loop {
            if let Err(err) = run_once(&pool, reconciler.as_ref()).await {
                tracing::warn!(%err, "expiry: sweep failed");
            }
            tokio::time::sleep(interval).await;
        }
    })
}

/// Run a single sweep. Public for tests so the e2e suite can advance
/// expiry deterministically instead of waiting for the timer.
pub async fn run_once(pool: &Pool, reconciler: Option<&ReconcilerHandle>) -> nsp_db::Result<usize> {
    let now = chrono::Utc::now().timestamp();
    let users = UsersRepo::new(pool);
    let expired_ids = users.expire_due(now).await?;
    if expired_ids.is_empty() {
        return Ok(0);
    }
    let audit = AuditRepo::new(pool);
    for id in &expired_ids {
        if let Err(err) = audit.append("system", "user.expired", Some(id), None).await {
            tracing::warn!(user_id = %id, %err, "expiry: audit append failed");
        }
    }
    // Wake the WG and proxy reconcilers immediately so an expired
    // user's peer / credential rows — which expire_due just dropped
    // from wg_peers and proxy_credentials — are torn out of the
    // driver's active set without waiting for the next periodic tick.
    if let Some(r) = reconciler {
        r.notify();
    }
    tracing::info!(count = expired_ids.len(), "expiry: soft-disabled users");
    Ok(expired_ids.len())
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

        let n = run_once(&pool, None).await.expect("sweep");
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

        let n = run_once(&pool, None).await.expect("sweep");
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
        // the sweeper should treat it as already-disabled.
        let n = run_once(&pool, None).await.expect("sweep");
        assert_eq!(n, 0);
        // And no audit row should have been written.
        let audit = AuditRepo::new(&pool);
        let rows = audit.list(50).await.unwrap();
        assert!(rows.iter().all(|r| r.action != "user.expired"));
    }
}
