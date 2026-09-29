use nsp_core::crypto::DataKey;
use nsp_db::{
    managed_control::{ManagedControlRepo, WorkItem},
    open,
};

#[tokio::test]
async fn reset_disqualifies_completed_work_from_the_previous_epoch() {
    let dir = std::env::temp_dir().join(format!("managed-reset-order-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let pool = open(&dir.join("state.db")).await.unwrap();
    let key = DataKey::Encrypted([61; 32]);
    let repo = ManagedControlRepo::new(&pool, &key);
    let item = WorkItem::new("user", Some("alice"), None);

    repo.receive("unfinished-before-reset", "delta", b"{}", &[item.clone()])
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
    repo.receive("unfinished-after-reset", "delta", b"{}", &[item])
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
}
