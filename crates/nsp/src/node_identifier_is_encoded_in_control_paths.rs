#[test]
fn control_paths_encode_assigned_node_identifier() {
    let cfg = ControlConfig {
        enabled: true,
        url: Some("https://control.test".into()),
        ..ControlConfig::default()
    };
    let identity = crate::enroll::Identity {
        node_id: "node/a?b#c".into(),
        center_url: "https://control.test".into(),
        bearer: "secret".into(),
    };
    let client = build_client(&cfg, &identity).expect("valid assigned node identity");
    assert_eq!(
        client.config_url(),
        "https://control.test/api/v1/nodes/node%2Fa%3Fb%23c/config"
    );
    assert_eq!(
        client.status_url(),
        "https://control.test/api/v1/nodes/node%2Fa%3Fb%23c/status"
    );
    assert_eq!(
        client.report_url(),
        "https://control.test/api/v1/nodes/node%2Fa%3Fb%23c/report"
    );
}
