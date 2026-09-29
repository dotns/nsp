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

#[test]
fn control_paths_keep_special_utf8_identifiers_in_one_segment() {
    let cfg = ControlConfig {
        enabled: true,
        url: Some("https://control.test".into()),
        ..ControlConfig::default()
    };
    for (node_id, encoded) in [
        ("a%b", "a%25b"),
        ("nödé", "n%C3%B6d%C3%A9"),
    ] {
        let identity = crate::enroll::Identity {
            node_id: node_id.into(),
            center_url: "https://control.test".into(),
            bearer: "secret".into(),
        };
        let client = build_client(&cfg, &identity).unwrap();
        assert_eq!(
            client.config_url(),
            format!("https://control.test/api/v1/nodes/{encoded}/config")
        );
    }
}

#[test]
fn control_paths_reject_dot_segments_before_sending_requests() {
    let cfg = ControlConfig {
        enabled: true,
        url: Some("https://control.test".into()),
        ..ControlConfig::default()
    };
    for node_id in [".", ".."] {
        let identity = crate::enroll::Identity {
            node_id: node_id.into(),
            center_url: "https://control.test".into(),
            bearer: "secret".into(),
        };
        assert!(build_client(&cfg, &identity).is_err());
    }
}
