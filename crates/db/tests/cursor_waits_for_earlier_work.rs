use nsp_core::crypto::DataKey;
use nsp_db::{
    managed_control::{ManagedControlRepo, Outcome, WorkItem},
    open,
};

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
        .receive("first", "delta", b"{}", &[first_item])
        .await
        .unwrap();
    let later = repo
        .receive("later", "delta", b"{}", &[later_item.clone()])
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
}
