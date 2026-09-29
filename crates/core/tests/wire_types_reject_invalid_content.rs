use nsp_core::managed::{ConfigResponse, Descriptor, SsGrant};
use serde_json::json;

#[test]
fn config_response_type_rejects_unknown_kind() {
    let valid = json!({ "kind": "noop" });
    assert!(serde_json::from_value::<ConfigResponse>(valid).is_ok());

    let invalid = json!({ "kind": "unexpected" });
    assert!(serde_json::from_value::<ConfigResponse>(invalid).is_err());
}

#[test]
fn descriptor_type_rejects_incomplete_capability() {
    let valid = json!({ "public_host": "example.test", "capabilities": [] });
    assert!(serde_json::from_value::<Descriptor>(valid).is_ok());

    let invalid = json!({ "public_host": "example.test", "capabilities": ["wg"] });
    assert!(serde_json::from_value::<Descriptor>(invalid).is_err());
}

#[test]
fn ss_grant_type_rejects_malformed_key_and_missing_rate_port() {
    let valid = json!({ "psk": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" });
    assert!(serde_json::from_value::<SsGrant>(valid).is_ok());

    let invalid = json!({ "psk": "short", "rate_kbps": 1 });
    assert!(serde_json::from_value::<SsGrant>(invalid).is_err());
}
