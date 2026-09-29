use nsp_core::crypto::DataKey;
use nsp_db::{
    managed_control::{ManagedControlRepo, Outcome, OutcomeResult, WorkItem},
    open,
};
use serde_json::json;

fn database_path() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("managed-control-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("state.db")
}

#[tokio::test]
async fn work_survives_crash_and_only_complete_work_advances_cursor() {
    let path = database_path();
    let key = DataKey::Encrypted([7; 32]);
    let pool = open(&path).await.unwrap();
    let repo = ManagedControlRepo::new(&pool, &key);
    let work = repo
        .receive(
            "opaque cursor",
            "full",
            br#"{"password":"synthetic-secret-123"}"#,
            &[
                WorkItem::new("user", Some("alice"), None),
                WorkItem::new("settings", None, None),
            ],
        )
        .await
        .unwrap();
    assert!(repo.complete(work).await.is_err());
    drop(pool);

    let pool = open(&path).await.unwrap();
    let repo = ManagedControlRepo::new(&pool, &key);
    let pending = repo.incomplete().await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].cursor, "opaque cursor");
    assert_eq!(
        pending[0].payload,
        br#"{"password":"synthetic-secret-123"}"#
    );
    assert_eq!(repo.processed_cursor().await.unwrap(), None);
    repo.record_progress(
        work,
        &WorkItem::new("user", Some("alice"), None),
        &Outcome::new("rejected", Some("bad_user"), Some("digest-a")),
        1,
    )
    .await
    .unwrap();
    assert!(repo.complete(work).await.is_err());
    repo.record_progress(
        work,
        &WorkItem::new("settings", None, None),
        &Outcome::new("runtime_failure", Some("apply_failed"), None),
        2,
    )
    .await
    .unwrap();
    repo.complete(work).await.unwrap();
    assert_eq!(
        repo.processed_cursor().await.unwrap().as_deref(),
        Some("opaque cursor")
    );
    assert!(repo.incomplete().await.unwrap().is_empty());
    let failures = repo.unresolved_failures().await.unwrap();
    assert_eq!(failures.len(), 2);
    assert!(failures
        .iter()
        .any(|failure| failure.result == OutcomeResult::Rejected));
    assert!(failures
        .iter()
        .any(|failure| failure.result == OutcomeResult::RuntimeFailure));
    repo.receive(
        "unfinished",
        "delta",
        b"{}",
        &[WorkItem::new("user", Some("bob"), None)],
    )
    .await
    .unwrap();
    repo.reset().await.unwrap();
    assert_eq!(repo.processed_cursor().await.unwrap(), None);
    assert!(repo.incomplete().await.unwrap().is_empty());
    drop(pool);
    let raw = std::fs::read(&path).unwrap();
    assert!(!raw
        .windows(b"synthetic-secret-123".len())
        .any(|w| w == b"synthetic-secret-123"));
    let wal = path.with_extension("db-wal");
    if wal.exists() {
        let raw = std::fs::read(wal).unwrap();
        assert!(!raw
            .windows(b"synthetic-secret-123".len())
            .any(|w| w == b"synthetic-secret-123"));
    }
}

#[tokio::test]
async fn outbox_retries_and_outcomes_follow_local_sequence() {
    let path = database_path();
    let key = DataKey::Encrypted([9; 32]);
    let pool = open(&path).await.unwrap();
    let repo = ManagedControlRepo::new(&pool, &key);
    let id = repo
        .enqueue_report(br#"{"cursor":"c","outcomes":[]}"#, 100)
        .await
        .unwrap();
    drop(pool);
    let pool = open(&path).await.unwrap();
    let repo = ManagedControlRepo::new(&pool, &key);
    assert_eq!(repo.claim_due_reports(100, 10).await.unwrap().len(), 1);
    let next = repo.reschedule_report(id, 100).await.unwrap();
    assert!(next > 100);
    assert!(repo
        .claim_due_reports(next - 1, 10)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(repo.claim_due_reports(next, 10).await.unwrap().len(), 1);
    let later = repo.reschedule_report(id, next).await.unwrap();
    assert!(later - next > next - 100);
    repo.mark_report_delivered(id).await.unwrap();
    assert!(repo
        .claim_due_reports(i64::MAX, 10)
        .await
        .unwrap()
        .is_empty());

    let item = WorkItem::new("user", Some("alice"), None);
    let older_sequence = repo.next_outcome_sequence().await.unwrap();
    let newer_sequence = repo.next_outcome_sequence().await.unwrap();
    let newer = repo
        .receive("new", "delta", b"{}", std::slice::from_ref(&item))
        .await
        .unwrap();
    repo.record_progress(
        newer,
        &item,
        &Outcome::new("runtime_failure", Some("driver_down"), None),
        newer_sequence,
    )
    .await
    .unwrap();
    repo.complete(newer).await.unwrap();
    let older = repo
        .receive("old", "delta", b"{}", std::slice::from_ref(&item))
        .await
        .unwrap();
    repo.record_progress(
        older,
        &item,
        &Outcome::new("rejected", Some("old_content"), Some("digest")),
        older_sequence,
    )
    .await
    .unwrap();
    repo.complete(older).await.unwrap();
    let failures = repo.unresolved_failures().await.unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].code.as_deref(), Some("driver_down"));
    let done = repo
        .receive("done", "delta", b"{}", std::slice::from_ref(&item))
        .await
        .unwrap();
    let done_sequence = repo.next_outcome_sequence().await.unwrap();
    repo.record_progress(
        done,
        &item,
        &Outcome::new("completed", None, None),
        done_sequence,
    )
    .await
    .unwrap();
    repo.complete(done).await.unwrap();
    assert!(repo.unresolved_failures().await.unwrap().is_empty());
}

#[tokio::test]
async fn desired_content_is_sealed_and_digest_describes_plaintext() {
    let path = database_path();
    let key = DataKey::Encrypted([11; 32]);
    let pool = open(&path).await.unwrap();
    let repo = ManagedControlRepo::new(&pool, &key);
    let user = json!({
        "id": "alice", "name": "Alice", "note": null, "expires_at": null,
        "ss": {"psk": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
        "wg_peers": []
    });
    let digest = repo.put_desired_user("alice", &user).await.unwrap();
    assert_eq!(
        repo.desired_user("alice").await.unwrap(),
        Some((user, digest))
    );
    let firewall = json!([]);
    let firewall_digest = repo
        .put_desired_policy("firewall", &firewall)
        .await
        .unwrap();
    assert_eq!(
        repo.desired_policy("firewall").await.unwrap(),
        Some((firewall, firewall_digest))
    );
    drop(pool);
    let pool = open(&path).await.unwrap();
    let repo = ManagedControlRepo::new(&pool, &key);
    assert!(repo.desired_user("alice").await.unwrap().is_some());
    assert!(repo.desired_policy("firewall").await.unwrap().is_some());
    drop(pool);
    let raw = std::fs::read(&path).unwrap();
    assert!(!raw
        .windows(b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".len())
        .any(|window| window == b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
}
