#[tokio::test]
async fn control_settings_digest_uses_accepted_intent_during_runtime_failure() {
    let mut settings = crate::managed_policy::tests::settings();
    settings["quic"]["enabled"] = true.into();
    let expected = managed::hash_settings(&settings).unwrap();
    let f = Fixture::new(vec![
        json!({"kind":"delta", "cursor":"settings-pending", "settings":settings}),
    ])
    .await;
    let client = f.client();
    client.pull().await.unwrap();
    assert!(client
        .repo()
        .unresolved_failures()
        .await
        .unwrap()
        .iter()
        .any(|failure| failure.section == "settings"
            && failure.result == OutcomeResult::RuntimeFailure));
    assert_eq!(
        client
            .repo()
            .desired_policy("settings")
            .await
            .unwrap()
            .unwrap()
            .1,
        expected
    );
    client.pull().await.unwrap();
    let request = f
        .center
        .state
        .configs
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    assert_eq!(request["state"]["settings_hash"], expected, "the config digest describes persisted desired policy even while runtime convergence is pending");
}

#[tokio::test]
async fn control_firewall_digest_uses_accepted_intent_without_available_manager() {
    let rules = json!([{"id":"accepted-rule", "priority":1, "table":"filter", "chain":"INPUT", "spec":"-p tcp --dport 18080 -j ACCEPT", "comment":null}]);
    let expected = managed::hash_firewall(&rules).unwrap();
    let f = Fixture::new(vec![
        json!({"kind":"delta", "cursor":"firewall-pending", "firewall":rules}),
    ])
    .await;
    let client = f.client();
    client.pull().await.unwrap();
    assert!(client
        .repo()
        .unresolved_failures()
        .await
        .unwrap()
        .iter()
        .any(|failure| failure.section == "firewall"
            && failure.result == OutcomeResult::RuntimeFailure));
    assert_eq!(
        client
            .repo()
            .desired_policy("firewall")
            .await
            .unwrap()
            .unwrap()
            .1,
        expected
    );
    client.pull().await.unwrap();
    let request = f
        .center
        .state
        .configs
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    assert_eq!(
        request["state"]["firewall_hash"], expected,
        "firewall intent survives missing runtime support and must determine the config digest"
    );
}
