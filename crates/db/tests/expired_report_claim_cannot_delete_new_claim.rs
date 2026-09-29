use nsp_core::crypto::DataKey;
use nsp_db::{managed_control::ManagedControlRepo, open};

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
        repo.mark_report_delivered(first_claim[0].id).await.is_err(),
        "the expired claimant must not delete a report owned by a newer claim"
    );
    assert_eq!(repo.claim_due_reports(220, 1).await.unwrap().len(), 1);
}
