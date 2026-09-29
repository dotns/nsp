use nsp_core::crypto::DataKey;
use nsp_db::{
    managed_control::{ManagedControlRepo, Outcome, OutcomeResult, WorkItem},
    open, DbError,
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
        &Outcome::new("rejected", Some("bad_user"), Some(&"a".repeat(64))),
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
    let first_claim = repo.claim_due_reports(100, 10).await.unwrap();
    assert_eq!(first_claim.len(), 1);
    assert_eq!(first_claim[0].id, id);
    let next = repo.reschedule_report(&first_claim[0], 100).await.unwrap();
    assert!(next > 100);
    assert!(repo
        .claim_due_reports(next - 1, 10)
        .await
        .unwrap()
        .is_empty());
    let second_claim = repo.claim_due_reports(next, 10).await.unwrap();
    assert_eq!(second_claim.len(), 1);
    let later = repo
        .reschedule_report(&second_claim[0], next)
        .await
        .unwrap();
    assert!(later - next > next - 100);
    let third_claim = repo.claim_due_reports(later, 10).await.unwrap();
    repo.mark_report_delivered(&third_claim[0]).await.unwrap();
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
        &Outcome::new("rejected", Some("old_content"), Some(&"b".repeat(64))),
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
#[tokio::test]
async fn later_work_cannot_acknowledge_an_unprocessed_earlier_work() {
    let dir = std::env::temp_dir().join(format!("managed-order-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let pool = open(&dir.join("state.db")).await.unwrap();
    let key = DataKey::Encrypted([31; 32]);
    let repo = ManagedControlRepo::new(&pool, &key);
    let first_item = WorkItem::new("user", Some("alice"), None);
    let later_item = WorkItem::new("user", Some("bob"), None);
    let first = repo
        .receive("first", "delta", b"{}", std::slice::from_ref(&first_item))
        .await
        .unwrap();
    let later = repo
        .receive("later", "delta", b"{}", std::slice::from_ref(&later_item))
        .await
        .unwrap();

    repo.record_progress(
        later,
        &later_item,
        &Outcome::new("completed", None, None),
        repo.next_outcome_sequence().await.unwrap(),
    )
    .await
    .unwrap();
    repo.complete(later).await.unwrap();

    assert_eq!(repo.incomplete().await.unwrap().len(), 1);
    assert_eq!(repo.incomplete().await.unwrap()[0].id, first);
    assert_eq!(
        repo.processed_cursor().await.unwrap(),
        None,
        "a later cursor must not acknowledge an earlier unfinished work"
    );
    repo.record_progress(
        first,
        &first_item,
        &Outcome::new("completed", None, None),
        repo.next_outcome_sequence().await.unwrap(),
    )
    .await
    .unwrap();
    repo.complete(first).await.unwrap();
    assert_eq!(
        repo.processed_cursor().await.unwrap().as_deref(),
        Some("later")
    );
}
#[tokio::test]
async fn expired_claim_cannot_delete_a_report_reclaimed_for_delivery() {
    let dir = std::env::temp_dir().join(format!("managed-outbox-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let pool = open(&dir.join("state.db")).await.unwrap();
    let key = DataKey::Encrypted([41; 32]);
    let repo = ManagedControlRepo::new(&pool, &key);
    let id = repo
        .enqueue_report(br#"{"cursor":"cursor","outcomes":[]}"#, 100)
        .await
        .unwrap();

    let first_claim = repo.claim_due_reports(100, 1).await.unwrap();
    assert_eq!(first_claim[0].id, id);
    let second_claim = repo.claim_due_reports(160, 1).await.unwrap();
    assert_eq!(second_claim[0].id, id);

    assert!(
        repo.mark_report_delivered(&first_claim[0]).await.is_err(),
        "the expired claimant must not delete a report owned by a newer claim"
    );
    assert!(
        repo.reschedule_report(&first_claim[0], 160).await.is_err(),
        "the expired claimant must not delay a report owned by a newer claim"
    );
    let third_claim = repo.claim_due_reports(220, 1).await.unwrap();
    assert_eq!(third_claim.len(), 1);
    assert_eq!(third_claim[0].attempts, 0);
    assert_eq!(third_claim[0].payload, second_claim[0].payload);
    repo.mark_report_delivered(&third_claim[0]).await.unwrap();
}
#[tokio::test]
async fn invalid_outcome_code_cannot_enter_the_failure_set() {
    let dir = std::env::temp_dir().join(format!("managed-code-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let pool = open(&dir.join("state.db")).await.unwrap();
    let key = DataKey::Encrypted([51; 32]);
    let repo = ManagedControlRepo::new(&pool, &key);
    let item = WorkItem::new("user", Some("alice"), None);
    let work = repo
        .receive("cursor", "delta", b"{}", std::slice::from_ref(&item))
        .await
        .unwrap();

    let sequence = repo.next_outcome_sequence().await.unwrap();
    assert!(
        matches!(
            repo.record_progress(
                work,
                &item,
                &Outcome::new("runtime_failure", Some("Bad Code"), None),
                sequence,
            )
            .await,
            Err(DbError::Invalid(_))
        ),
        "outcome codes must match the managed wire grammar"
    );
    assert!(repo.unresolved_failures().await.unwrap().is_empty());
    for invalid_code in ["", "Bad Code", "a-b", &"a".repeat(65)] {
        assert!(matches!(
            repo.record_progress(
                work,
                &item,
                &Outcome::new("runtime_failure", Some(invalid_code), None),
                sequence,
            )
            .await,
            Err(DbError::Invalid(_))
        ));
    }
    for invalid_digest in ["short", &"A".repeat(64), &"g".repeat(64), &"a".repeat(65)] {
        assert!(matches!(
            repo.record_progress(
                work,
                &item,
                &Outcome::new("rejected", Some("bad_user"), Some(invalid_digest)),
                sequence,
            )
            .await,
            Err(DbError::Invalid(_))
        ));
    }
    assert_eq!(repo.incomplete().await.unwrap()[0].items.len(), 1);
    assert!(repo.unresolved_failures().await.unwrap().is_empty());
    repo.record_progress(
        work,
        &item,
        &Outcome::new("runtime_failure", Some("driver_down"), None),
        sequence,
    )
    .await
    .unwrap();
    assert_eq!(repo.unresolved_failures().await.unwrap().len(), 1);
}

#[tokio::test]
async fn reset_disqualifies_completed_work_from_the_previous_epoch() {
    let dir = std::env::temp_dir().join(format!("managed-reset-order-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state.db");
    let pool = open(&path).await.unwrap();
    let key = DataKey::Encrypted([61; 32]);
    let repo = ManagedControlRepo::new(&pool, &key);
    let item = WorkItem::new("user", Some("alice"), None);

    repo.receive(
        "unfinished-before-reset",
        "delta",
        b"{}",
        std::slice::from_ref(&item),
    )
    .await
    .unwrap();
    let old_completed = repo
        .receive("before-reset", "delta", b"{}", &[])
        .await
        .unwrap();
    repo.complete(old_completed).await.unwrap();
    assert_eq!(repo.processed_cursor().await.unwrap(), None);

    repo.reset().await.unwrap();
    assert_eq!(repo.processed_cursor().await.unwrap(), None);
    drop(pool);
    let pool = open(&path).await.unwrap();
    let repo = ManagedControlRepo::new(&pool, &key);
    let first_after_reset = repo
        .receive(
            "unfinished-after-reset",
            "delta",
            b"{}",
            std::slice::from_ref(&item),
        )
        .await
        .unwrap();
    let new_completed = repo
        .receive("after-reset", "delta", b"{}", &[])
        .await
        .unwrap();
    repo.complete(new_completed).await.unwrap();

    assert_eq!(repo.incomplete().await.unwrap().len(), 1);
    assert_eq!(
        repo.processed_cursor().await.unwrap(),
        None,
        "a completed work from before reset must not be acknowledged after reset"
    );
    repo.record_progress(
        first_after_reset,
        &item,
        &Outcome::new("completed", None, None),
        repo.next_outcome_sequence().await.unwrap(),
    )
    .await
    .unwrap();
    repo.complete(first_after_reset).await.unwrap();
    assert_eq!(
        repo.processed_cursor().await.unwrap().as_deref(),
        Some("after-reset")
    );
}
