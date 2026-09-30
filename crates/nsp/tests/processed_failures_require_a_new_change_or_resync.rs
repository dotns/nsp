#[allow(dead_code)]
#[path = "../src/expiry.rs"]
mod expiry;
#[allow(dead_code)]
#[path = "../src/managed_users.rs"]
mod managed_users;

use managed_users::{ManagedUsers, ResultKind, Section};
use nsp_core::{crypto::MasterKey, managed::RichUser};
use std::{sync::Arc, time::Duration};

#[tokio::test]
async fn unchanged_failed_proxy_grant_is_not_reprocessed_on_every_runtime_tick() {
    let dir = tempfile::tempdir().unwrap();
    let pool = nsp_db::open(&dir.path().join("processed.sqlite"))
        .await
        .unwrap();
    let master = Arc::new(MasterKey::generate());
    let projector = ManagedUsers::new(
        pool.clone(),
        master.data_key(),
        None,
        None,
        None,
        String::new(),
        vec![],
    );
    let user: RichUser = serde_json::from_value(serde_json::json!({
        "id": "alice", "name": "Alice", "note": null, "expires_at": null,
        "proxy": {"username": "alice", "password": "supplied_password"}, "wg_peers": []
    }))
    .unwrap();
    let outcomes = projector.reconcile("alice", Some(&user), "processed").await;
    assert!(outcomes
        .iter()
        .any(|item| item.section == Section::Proxy && item.result == ResultKind::RuntimeFailure));
    let initial_reports: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM managed_report_outbox")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        initial_reports, 1,
        "control: exactly one processed attempt was recorded"
    );
    let pending_removals: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM server_config WHERE key LIKE 'managed.%'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        pending_removals, 0,
        "control: no unfinished removal needs live retries"
    );
    drop(projector);
    let runtime = managed_users::start(
        pool.clone(),
        master.clone(),
        None,
        None,
        None,
        &serde_json::json!({}),
    )
    .await
    .unwrap();
    // Allow startup convergence and a subsequent timer tick, without a center change or resync.
    tokio::time::sleep(Duration::from_secs(6)).await;
    let reports: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM managed_report_outbox")
        .fetch_one(&pool)
        .await
        .unwrap();
    let results: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT sequence,cursor,result FROM managed_outcomes WHERE user_id='alice' AND section='proxy'")
        .fetch_all(&pool).await.unwrap();
    drop(runtime);
    assert!(reports <= initial_reports + 1,
        "an unchanged processed failure may recover once on startup, but must not be reprocessed on every timer tick: reports={reports}, outcomes={results:?}");
}
