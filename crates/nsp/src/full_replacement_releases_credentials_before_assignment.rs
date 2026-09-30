#[tokio::test]
async fn control_full_can_transfer_explicit_credential_from_omitted_identity() {
    let mut previous = user("z-previous");
    previous["ss"] = json!({"psk":B64.encode([37; 16])});
    let mut next = user("a-next");
    next["ss"] = previous["ss"].clone();
    let f = Fixture::new(vec![
        full("initial-owner", vec![previous]),
        full("replacement-owner", vec![next]),
    ])
    .await;
    let client = f.client();
    client.pull().await.unwrap();
    assert!(client
        .repo()
        .desired_user("z-previous")
        .await
        .unwrap()
        .is_some());
    client.pull().await.unwrap();
    assert_eq!(
        client.repo().processed_cursor().await.unwrap().as_deref(),
        Some("replacement-owner")
    );
    assert!(client
        .repo()
        .desired_user("z-previous")
        .await
        .unwrap()
        .is_none());
    assert!(client.repo().desired_user("a-next").await.unwrap().is_some(), "the valid final full set has one credential owner; an omitted old owner must not cause rejection of the new assignment");
}
