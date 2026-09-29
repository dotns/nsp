#[test]
fn control_paths_use_validated_node_identifier() {
    let cfg = ControlConfig {
        enabled: true,
        url: Some("https://control.test".into()),
        ..ControlConfig::default()
    };
    for node_id in ["node-1", "n.2", "node_3"] {
        let identity = crate::enroll::Identity {
            node_id: node_id.into(),
            center_url: "https://control.test".into(),
            bearer: "secret".into(),
        };
        let client = build_client(&cfg, &identity).unwrap();
        assert_eq!(
            client.config_url(),
            format!("https://control.test/api/v1/nodes/{node_id}/config")
        );
        assert_eq!(
            client.status_url(),
            format!("https://control.test/api/v1/nodes/{node_id}/status")
        );
        assert_eq!(
            client.report_url(),
            format!("https://control.test/api/v1/nodes/{node_id}/report")
        );
    }
}
