#[tokio::test]
async fn control_empty_full_resolves_failure_for_never_installed_identity() {
    let mut rejected = user("never-installed");
    rejected["ss"] = json!({"psk":"invalid-key"});
    let f = Fixture::new(vec![
        full("rejected", vec![rejected]),
        full("removed", vec![]),
    ])
    .await;
    let client = f.client();
    client.pull().await.unwrap();
    assert!(UsersRepo::new(&f.pool)
        .get("never-installed")
        .await
        .unwrap()
        .is_none());
    assert!(client
        .repo()
        .unresolved_failures()
        .await
        .unwrap()
        .iter()
        .any(|failure| failure.user_id.as_deref() == Some("never-installed")));
    client.pull().await.unwrap();
    assert_eq!(
        client.repo().processed_cursor().await.unwrap().as_deref(),
        Some("removed")
    );
    client.status().await.unwrap();
    let status = f
        .center
        .state
        .statuses
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    assert!(status["runtime"]["managed_failures"].as_array().unwrap().iter().all(|failure| failure["user_id"] != "never-installed"), "full replacement removed the rejected assignment, so its failure must be resolved by a completed deletion outcome");
}
