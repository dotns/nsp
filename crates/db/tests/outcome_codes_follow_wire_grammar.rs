use nsp_core::crypto::DataKey;
use nsp_db::{
    managed_control::{ManagedControlRepo, Outcome, WorkItem},
    open, DbError,
};

#[tokio::test]
async fn invalid_outcome_code_cannot_enter_the_failure_set() {
    let dir = std::env::temp_dir().join(format!("managed-code-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let pool = open(&dir.join("state.db")).await.unwrap();
    let key = DataKey::Encrypted([51; 32]);
    let repo = ManagedControlRepo::new(&pool, &key);
    let item = WorkItem::new("user", Some("alice"), None);
    let work = repo
        .receive("cursor", "delta", b"{}", &[item.clone()])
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
