use nsp_core::managed::{
    hash_firewall, hash_settings, hash_users, parse_message, ConfigResponse, Descriptor, Message,
    SsGrant,
};
use serde_json::{json, Value};
use std::{fs, path::PathBuf};
const EXPECTED_FIXTURES: &[&str] = &[
    "config-delta.json",
    "config-full.json",
    "config-noop.json",
    "config-request.json",
    "config-reset.json",
    "descriptor-http_connect.json",
    "descriptor-quic.json",
    "descriptor-socks5.json",
    "descriptor-ss.json",
    "descriptor-wg.json",
    "descriptor-without-proxy-quic.json",
    "error-bootstrap_consumed.json",
    "error-bootstrap_expired.json",
    "error-bootstrap_unknown.json",
    "error-node_not_empty.json",
    "error-unauthorized.json",
    "event-initial.json",
    "event.json",
    "hash-firewall-comment.json",
    "hash-firewall.json",
    "hash-settings.json",
    "hash-users.json",
    "invalid-ambiguous.json",
    "invalid-descriptor-http_connect-extra.json",
    "invalid-descriptor-http_connect-missing.json",
    "invalid-descriptor-quic-extra.json",
    "invalid-descriptor-quic-missing.json",
    "invalid-descriptor-socks5-extra.json",
    "invalid-descriptor-socks5-missing.json",
    "invalid-descriptor-ss-extra.json",
    "invalid-descriptor-ss-missing.json",
    "invalid-descriptor-wg-extra.json",
    "invalid-descriptor-wg-missing.json",
    "invalid-duplicate-capability.json",
    "invalid-duplicate-deleted-identity.json",
    "invalid-duplicate-firewall-hash-id.json",
    "invalid-duplicate-firewall-id.json",
    "invalid-duplicate-peer.json",
    "invalid-duplicate-report-outcome.json",
    "invalid-duplicate-reserved-address.json",
    "invalid-duplicate-user.json",
    "invalid-malformed-key.json",
    "invalid-ss-psk-32.json",
    "invalid-ss-identity-key-32.json",
    "invalid-old-mode.json",
    "invalid-register-node-dot.json",
    "invalid-register-node-dotdot.json",
    "invalid-register-node-slash.json",
    "invalid-register-node-space.json",
    "invalid-register-node-empty.json",
    "invalid-register-node-long.json",
    "invalid-removed-field.json",
    "invalid-report-code-base64.json",
    "invalid-report-code-credential.json",
    "invalid-report-code-empty.json",
    "invalid-report-code-long.json",
    "invalid-report-code-message.json",
    "invalid-report-firewall-identity.json",
    "invalid-report-settings-identity.json",
    "invalid-report-user-identity.json",
    "invalid-scalar-firewall.json",
    "invalid-scalar-hash-firewall.json",
    "invalid-settings-dns-query_timeout_ms-absent.json",
    "invalid-settings-domain-absent.json",
    "invalid-settings-host-dns-port.json",
    "invalid-settings-host-dns-primary_bind.json",
    "invalid-settings-host-dns-secondary_bind.json",
    "invalid-settings-host-split_tunnel-interface_cn.json",
    "invalid-settings-host-split_tunnel-interface_default.json",
    "invalid-settings-quic-hello_rate_global_per_min-below-per-ip.json",
    "invalid-settings-quic-hello_rate_global_per_min-overflow.json",
    "invalid-settings-quic-hello_rate_per_ip_per_min-overflow.json",
    "invalid-settings-quic-hello_rate_per_ip_per_min-zero.json",
    "invalid-settings-quic-idle_timeout_secs-overflow.json",
    "invalid-settings-quic-idle_timeout_secs-zero.json",
    "invalid-settings-quic-max_conns-overflow.json",
    "invalid-settings-quic-max_conns-zero.json",
    "invalid-settings-quic-max_streams_per_conn-overflow.json",
    "invalid-settings-quic-max_streams_per_conn-zero.json",
    "invalid-settings-split_tunnel-enabled-absent.json",
    "invalid-settings-split_tunnel-mark_cn-absent.json",
    "invalid-settings-split_tunnel-mark_cn-overflow.json",
    "invalid-settings-split_tunnel-mark_cn-zero.json",
    "invalid-settings-split_tunnel-mark_default-absent.json",
    "invalid-settings-split_tunnel-mark_default-overflow.json",
    "invalid-settings-split_tunnel-mark_default-zero.json",
    "invalid-settings-split_tunnel-mark_outbound_proxies-absent.json",
    "invalid-settings-split_tunnel-marks-equal-null-default.json",
    "invalid-settings-split_tunnel-marks-equal.json",
    "invalid-settings-split_tunnel-refresh-above-maximum.json",
    "invalid-settings-split_tunnel-refresh-below-minimum.json",
    "invalid-settings-split_tunnel-refresh-zero.json",
    "invalid-settings-split_tunnel-refresh_interval_secs-absent.json",
    "invalid-settings-split_tunnel-source-absent.json",
    "invalid-settings-wg_subnet-absent.json",
    "invalid-ss-rate-without-port.json",
    "invalid-status-issue-code-base64.json",
    "invalid-status-issue-code-credential.json",
    "invalid-status-issue-code-empty.json",
    "invalid-status-issue-code-long.json",
    "invalid-status-issue-code-message.json",
    "invalid-status-managed-failures-code-base64.json",
    "invalid-status-managed-failures-code-empty.json",
    "invalid-status-managed-failures-code-long.json",
    "invalid-status-managed-failures-completed.json",
    "invalid-status-managed-failures-credential.json",
    "invalid-status-managed-failures-duplicate.json",
    "invalid-status-managed-failures-message.json",
    "invalid-status-managed-failures-rejected-digest.json",
    "invalid-status-managed-failures-settings-identity.json",
    "invalid-unknown-field.json",
    "invalid-upsert-delete-overlap.json",
    "register-request.json",
    "register-response.json",
    "report-code-max.json",
    "report-code-one.json",
    "report-code-unknown.json",
    "report-firewall-section.json",
    "report-firewall.json",
    "report-settings.json",
    "report-user.json",
    "report.json",
    "settings-dns-query_timeout_ms-null.json",
    "settings-dns-query_timeout_ms-value.json",
    "settings-domain-null.json",
    "settings-domain-value.json",
    "settings-quic-disabled-zero-limits.json",
    "settings-quic-policy-bounds.json",
    "settings-split_tunnel-enabled-null.json",
    "settings-split_tunnel-enabled-value.json",
    "settings-split_tunnel-mark_cn-null.json",
    "settings-split_tunnel-mark_cn-value.json",
    "settings-split_tunnel-mark_default-null.json",
    "settings-split_tunnel-mark_default-value.json",
    "settings-split_tunnel-mark_outbound_proxies-null.json",
    "settings-split_tunnel-mark_outbound_proxies-value.json",
    "settings-split_tunnel-policy-bounds.json",
    "settings-split_tunnel-refresh_interval_secs-null.json",
    "settings-split_tunnel-refresh_interval_secs-value.json",
    "settings-split_tunnel-source-null.json",
    "settings-split_tunnel-source-value.json",
    "settings-wg_subnet-null.json",
    "settings-wg_subnet-value.json",
    "status-issue-code-max.json",
    "status-issue-code-one.json",
    "status-issue-code-unknown.json",
    "status-issue-code.json",
    "status-managed-failures-code-max.json",
    "status-managed-failures-code-one.json",
    "status-managed-failures-code-unknown.json",
    "status-managed-failures.json",
    "status-managed-firewall-failure.json",
    "status.json",
];

const INVALID_PATHS: &[(&str, &str)] = &[
    ("invalid-ambiguous.json", "upsert"),
    (
        "invalid-descriptor-http_connect-extra.json",
        "service.http_connect_port",
    ),
    (
        "invalid-descriptor-http_connect-missing.json",
        "service.http_connect_port",
    ),
    ("invalid-descriptor-quic-extra.json", "service.quic_port"),
    ("invalid-descriptor-quic-missing.json", "service.quic_port"),
    (
        "invalid-descriptor-socks5-extra.json",
        "service.socks5_port",
    ),
    (
        "invalid-descriptor-socks5-missing.json",
        "service.socks5_port",
    ),
    ("invalid-descriptor-ss-extra.json", "service.ss_shared_port"),
    (
        "invalid-descriptor-ss-missing.json",
        "service.ss_shared_port",
    ),
    ("invalid-descriptor-wg-extra.json", "service.wg_port"),
    ("invalid-descriptor-wg-missing.json", "service.wg_port"),
    (
        "invalid-duplicate-capability.json",
        "service.capabilities[1]",
    ),
    ("invalid-duplicate-deleted-identity.json", "delete[1]"),
    ("invalid-duplicate-firewall-hash-id.json", "[1].id"),
    ("invalid-duplicate-firewall-id.json", "firewall[1].id"),
    ("invalid-duplicate-peer.json", "users[1].wg_peers[2].id"),
    (
        "invalid-duplicate-report-outcome.json",
        "outcomes[3].section",
    ),
    (
        "invalid-duplicate-reserved-address.json",
        "service.wg_reserved_addresses[1]",
    ),
    ("invalid-duplicate-user.json", "users[2].id"),
    ("invalid-malformed-key.json", "users[1].ss.psk"),
    ("invalid-ss-psk-32.json", "users[1].ss.psk"),
    ("invalid-ss-identity-key-32.json", "service.ss_identity_key"),
    ("invalid-old-mode.json", "mode"),
    ("invalid-register-node-dot.json", "node_id"),
    ("invalid-register-node-dotdot.json", "node_id"),
    ("invalid-register-node-slash.json", "node_id"),
    ("invalid-register-node-space.json", "node_id"),
    ("invalid-register-node-empty.json", "node_id"),
    ("invalid-register-node-long.json", "node_id"),
    ("invalid-removed-field.json", "settings.ss_listen_port"),
    ("invalid-report-code-base64.json", "outcomes[1].code"),
    ("invalid-report-code-credential.json", "outcomes[1].code"),
    ("invalid-report-code-empty.json", "outcomes[1].code"),
    ("invalid-report-code-long.json", "outcomes[1].code"),
    ("invalid-report-code-message.json", "outcomes[1].code"),
    (
        "invalid-report-firewall-identity.json",
        "outcomes[0].user_id",
    ),
    (
        "invalid-report-settings-identity.json",
        "outcomes[0].user_id",
    ),
    ("invalid-report-user-identity.json", "outcomes[0].user_id"),
    ("invalid-scalar-firewall.json", "firewall[1]"),
    ("invalid-scalar-hash-firewall.json", "[1]"),
    (
        "invalid-settings-dns-query_timeout_ms-absent.json",
        "dns.query_timeout_ms",
    ),
    ("invalid-settings-domain-absent.json", "domain"),
    ("invalid-settings-host-dns-port.json", "dns.port"),
    (
        "invalid-settings-host-dns-primary_bind.json",
        "dns.primary_bind",
    ),
    (
        "invalid-settings-host-dns-secondary_bind.json",
        "dns.secondary_bind",
    ),
    (
        "invalid-settings-host-split_tunnel-interface_cn.json",
        "split_tunnel.interface_cn",
    ),
    (
        "invalid-settings-host-split_tunnel-interface_default.json",
        "split_tunnel.interface_default",
    ),
    (
        "invalid-settings-quic-hello_rate_global_per_min-below-per-ip.json",
        "quic.hello_rate_global_per_min",
    ),
    (
        "invalid-settings-quic-hello_rate_global_per_min-overflow.json",
        "quic.hello_rate_global_per_min",
    ),
    (
        "invalid-settings-quic-hello_rate_per_ip_per_min-overflow.json",
        "quic.hello_rate_per_ip_per_min",
    ),
    (
        "invalid-settings-quic-hello_rate_per_ip_per_min-zero.json",
        "quic.hello_rate_per_ip_per_min",
    ),
    (
        "invalid-settings-quic-idle_timeout_secs-overflow.json",
        "quic.idle_timeout_secs",
    ),
    (
        "invalid-settings-quic-idle_timeout_secs-zero.json",
        "quic.idle_timeout_secs",
    ),
    (
        "invalid-settings-quic-max_conns-overflow.json",
        "quic.max_conns",
    ),
    (
        "invalid-settings-quic-max_conns-zero.json",
        "quic.max_conns",
    ),
    (
        "invalid-settings-quic-max_streams_per_conn-overflow.json",
        "quic.max_streams_per_conn",
    ),
    (
        "invalid-settings-quic-max_streams_per_conn-zero.json",
        "quic.max_streams_per_conn",
    ),
    (
        "invalid-settings-split_tunnel-enabled-absent.json",
        "split_tunnel.enabled",
    ),
    (
        "invalid-settings-split_tunnel-mark_cn-absent.json",
        "split_tunnel.mark_cn",
    ),
    (
        "invalid-settings-split_tunnel-mark_cn-overflow.json",
        "split_tunnel.mark_cn",
    ),
    (
        "invalid-settings-split_tunnel-mark_cn-zero.json",
        "split_tunnel.mark_cn",
    ),
    (
        "invalid-settings-split_tunnel-mark_default-absent.json",
        "split_tunnel.mark_default",
    ),
    (
        "invalid-settings-split_tunnel-mark_default-overflow.json",
        "split_tunnel.mark_default",
    ),
    (
        "invalid-settings-split_tunnel-mark_default-zero.json",
        "split_tunnel.mark_default",
    ),
    (
        "invalid-settings-split_tunnel-mark_outbound_proxies-absent.json",
        "split_tunnel.mark_outbound_proxies",
    ),
    (
        "invalid-settings-split_tunnel-marks-equal-null-default.json",
        "split_tunnel.mark_default",
    ),
    (
        "invalid-settings-split_tunnel-marks-equal.json",
        "split_tunnel.mark_default",
    ),
    (
        "invalid-settings-split_tunnel-refresh-above-maximum.json",
        "split_tunnel.refresh_interval_secs",
    ),
    (
        "invalid-settings-split_tunnel-refresh-below-minimum.json",
        "split_tunnel.refresh_interval_secs",
    ),
    (
        "invalid-settings-split_tunnel-refresh-zero.json",
        "split_tunnel.refresh_interval_secs",
    ),
    (
        "invalid-settings-split_tunnel-refresh_interval_secs-absent.json",
        "split_tunnel.refresh_interval_secs",
    ),
    (
        "invalid-settings-split_tunnel-source-absent.json",
        "split_tunnel.source",
    ),
    ("invalid-settings-wg_subnet-absent.json", "wg_subnet"),
    ("invalid-ss-rate-without-port.json", "[1].ss.port"),
    ("invalid-status-issue-code-base64.json", "runtime.issues[0]"),
    (
        "invalid-status-issue-code-credential.json",
        "runtime.issues[0]",
    ),
    ("invalid-status-issue-code-empty.json", "runtime.issues[0]"),
    ("invalid-status-issue-code-long.json", "runtime.issues[0]"),
    (
        "invalid-status-issue-code-message.json",
        "runtime.issues[0]",
    ),
    (
        "invalid-status-managed-failures-code-base64.json",
        "runtime.managed_failures[0].code",
    ),
    (
        "invalid-status-managed-failures-code-empty.json",
        "runtime.managed_failures[0].code",
    ),
    (
        "invalid-status-managed-failures-code-long.json",
        "runtime.managed_failures[0].code",
    ),
    (
        "invalid-status-managed-failures-completed.json",
        "runtime.managed_failures[0].result",
    ),
    (
        "invalid-status-managed-failures-credential.json",
        "runtime.managed_failures[0].code",
    ),
    (
        "invalid-status-managed-failures-duplicate.json",
        "runtime.managed_failures[2].section",
    ),
    (
        "invalid-status-managed-failures-message.json",
        "runtime.managed_failures[0].code",
    ),
    (
        "invalid-status-managed-failures-rejected-digest.json",
        "runtime.managed_failures[0].content_digest",
    ),
    (
        "invalid-status-managed-failures-settings-identity.json",
        "runtime.managed_failures[1].user_id",
    ),
    ("invalid-unknown-field.json", "stranger"),
    ("invalid-upsert-delete-overlap.json", "upsert[0].id"),
];

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/control-center/fixtures")
}
fn fixture(name: &str) -> Value {
    let path = fixtures().join(name);
    serde_json::from_str(
        &fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())),
    )
    .unwrap()
}
#[test]
fn every_contract_fixture_validates() {
    let actual: std::collections::BTreeSet<_> = fs::read_dir(fixtures())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_str().unwrap().to_owned())
        .filter(|name| name.ends_with(".json"))
        .collect();
    let expected: std::collections::BTreeSet<_> = EXPECTED_FIXTURES
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    assert_eq!(actual, expected, "fixture inventory changed");
    let invalid_names: std::collections::BTreeSet<_> = EXPECTED_FIXTURES
        .iter()
        .copied()
        .filter(|name| name.starts_with("invalid-"))
        .collect();
    let mapped_names: std::collections::BTreeSet<_> =
        INVALID_PATHS.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        invalid_names, mapped_names,
        "invalid fixture path map is incomplete"
    );
    for control in [
        "config-full.json",
        "register-request.json",
        "report.json",
        "status.json",
        "hash-users.json",
        "hash-settings.json",
        "hash-firewall.json",
    ] {
        let item = fixture(control);
        assert!(
            parse_message(item["message"].as_str().unwrap(), item["body"].clone()).is_ok(),
            "valid control {control}"
        );
    }
    for name in EXPECTED_FIXTURES {
        let item = fixture(name);
        let result = parse_message(item["message"].as_str().unwrap(), item["body"].clone());
        if name.starts_with("invalid-") {
            let error = result.expect_err(name);
            let expected_path = INVALID_PATHS
                .iter()
                .find(|(fixture, _)| *fixture == *name)
                .unwrap_or_else(|| panic!("missing path expectation for {name}"))
                .1;
            assert_eq!(error.path, expected_path, "{name}");
        } else {
            assert!(result.is_ok(), "{name}: {result:?}");
        }
    }
}
#[test]
fn registration_response_node_id_uses_path_safe_grammar() {
    for id in ["node-001.eu_west", "A", &"a".repeat(64)] {
        let mut body = fixture("register-response.json")["body"].clone();
        body["node_id"] = json!(id);
        assert!(parse_message("registration_response", body).is_ok(), "{id}");
    }
    for name in [
        "invalid-register-node-dot.json",
        "invalid-register-node-dotdot.json",
        "invalid-register-node-slash.json",
        "invalid-register-node-space.json",
        "invalid-register-node-empty.json",
        "invalid-register-node-long.json",
    ] {
        let body = fixture(name)["body"].clone();
        let error = parse_message("registration_response", body).expect_err(name);
        assert_eq!(error.path, "node_id", "{name}");
    }
}
#[test]
fn section_hashes_match_golden_vectors() {
    for (name, hash) in [
        ("hash-users.json", hash_users as fn(&Value) -> _),
        ("hash-settings.json", hash_settings),
        ("hash-firewall.json", hash_firewall),
        ("hash-firewall-comment.json", hash_firewall),
    ] {
        let item = fixture(name);
        assert_eq!(
            hash(&item["body"]).unwrap(),
            item["expected_digest"].as_str().unwrap(),
            "{name}"
        );
    }
    let full = fixture("config-full.json");
    let request = fixture("config-request.json");
    for (field, hash) in [
        ("users", hash_users as fn(&Value) -> _),
        ("settings", hash_settings),
        ("firewall", hash_firewall),
    ] {
        let gold = fixture(&format!("hash-{field}.json"));
        let computed = hash(&full["body"][field]).unwrap();
        assert_eq!(
            computed,
            gold["expected_digest"].as_str().unwrap(),
            "full {field} golden vector"
        );
        assert_eq!(
            computed,
            request["body"]["state"][format!("{field}_hash")]
                .as_str()
                .unwrap(),
            "config request {field} hash"
        );
    }
    let mut users = fixture("hash-users.json")["body"].clone();
    let expected = hash_users(&users).unwrap();
    users.as_array_mut().unwrap().reverse();
    for user in users.as_array_mut().unwrap() {
        user["wg_peers"].as_array_mut().unwrap().reverse();
    }
    assert_eq!(hash_users(&users).unwrap(), expected);
}
#[test]
fn cursor_secret_and_code_boundaries() {
    let full = fixture("config-full.json")["body"].clone();
    let message = parse_message("config_response", full).unwrap();
    let Message::ConfigResponse(response) = message else {
        panic!("wrong type")
    };
    assert_eq!(response.cursor().as_deref(), Some("opaque|\ncafé"));
    assert_eq!(
        serde_json::to_value(&response).unwrap()["cursor"],
        "opaque|\ncafé"
    );
    assert!(!format!("{:?}", response.users().as_ref().unwrap()[1]).contains("FAKE-PASSWORD"));
    let mut invalid_ip = fixture("hash-users.json")["body"].clone();
    invalid_ip[1]["wg_peers"][0]["allowed_ip"] = "not-an-ip".into();
    assert_eq!(
        parse_message("hash_users", invalid_ip).unwrap_err().path,
        "[1].wg_peers[0].allowed_ip"
    );
    let mut report = fixture("report.json")["body"].clone();
    report["outcomes"][1]["code"] = "future_valid_code_4".into();
    assert!(parse_message("report_request", report.clone()).is_ok());
    report["outcomes"][1]["code"] = "Bad Code".into();
    assert!(parse_message("report_request", report)
        .unwrap_err()
        .path
        .contains("code"));
}

#[test]
fn machine_codes_reject_empty_and_malformed_values_without_panicking() {
    let cases = [
        (
            "status_request",
            "status-managed-failures.json",
            "/runtime/managed_failures/0/code",
            "runtime.managed_failures[0].code",
        ),
        (
            "report_request",
            "report.json",
            "/outcomes/1/code",
            "outcomes[1].code",
        ),
        (
            "status_request",
            "status-issue-code.json",
            "/runtime/issues/0",
            "runtime.issues[0]",
        ),
    ];

    let mut codes = vec![String::new()];
    let alphabet = ["a", "0", "_", "A", "é"];
    for first in alphabet {
        codes.push(first.to_owned());
        for second in alphabet {
            codes.push(format!("{first}{second}"));
        }
    }

    for (kind, name, pointer, path) in cases {
        let control = fixture(name)["body"].clone();
        for candidate in &codes {
            let mut body = control.clone();
            *body.pointer_mut(pointer).expect("code field exists") = json!(candidate);
            let result = parse_message(kind, body);
            let valid = ["a", "aa", "a0", "a_"].contains(&candidate.as_str());
            if valid {
                assert!(result.is_ok(), "{path}: {candidate:?}: {result:?}");
            } else {
                let error = result.unwrap_err();
                assert_eq!(error.path, path, "{candidate:?}");
                assert_eq!(error.reason, "invalid machine code", "{candidate:?}");
            }
        }
    }
}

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
    let valid = json!({ "psk": "AAAAAAAAAAAAAAAAAAAAAA==" });
    assert!(serde_json::from_value::<SsGrant>(valid).is_ok());

    let invalid = json!({ "psk": "short", "rate_kbps": 1 });
    assert!(serde_json::from_value::<SsGrant>(invalid).is_err());
}

#[test]
fn shadowsocks_keys_require_sixteen_bytes() {
    let key16 = "RkFLRUZBS0VGQUtFRkFLRQ==";
    let key32 = "RkFLRUZBS0VGQUtFRkFLRUZBS0VGQUtFRkFLRUZBS0U=";

    let grant = json!({ "psk": key16 });
    assert!(serde_json::from_value::<SsGrant>(grant.clone()).is_ok());
    let mut long_grant = grant;
    long_grant["psk"] = json!(key32);
    assert_eq!(SsGrant::try_from(long_grant).unwrap_err().path, "psk");

    let mut descriptor = fixture("descriptor-ss.json")["body"]["service"].clone();
    descriptor["ss_identity_key"] = json!(key16);
    assert!(serde_json::from_value::<Descriptor>(descriptor.clone()).is_ok());
    descriptor["ss_identity_key"] = json!(key32);
    assert_eq!(
        Descriptor::try_from(descriptor).unwrap_err().path,
        "ss_identity_key"
    );
}

#[test]
fn public_construction_requires_validation() {
    let invalid = json!({ "kind": "unexpected" });
    assert!(ConfigResponse::try_from(invalid).is_err());
    let valid = ConfigResponse::try_from(json!({ "kind": "noop" })).unwrap();
    assert_eq!(
        serde_json::to_value(valid).unwrap(),
        json!({ "kind": "noop" })
    );
}

fn direct_type_check<T: serde::de::DeserializeOwned>(
    name: &str,
    mut valid: Value,
    invalidate: impl FnOnce(&mut Value),
) {
    assert!(
        serde_json::from_value::<T>(valid.clone()).is_ok(),
        "valid {name} control"
    );
    invalidate(&mut valid);
    assert!(
        serde_json::from_value::<T>(valid).is_err(),
        "invalid {name} was accepted"
    );
}

#[test]
fn every_public_wire_type_checks_its_own_subtree() {
    use nsp_core::managed::*;
    let registration = fixture("register-request.json")["body"].clone();
    let response = fixture("register-response.json")["body"].clone();
    let config = fixture("config-full.json")["body"].clone();
    let request = fixture("config-request.json")["body"].clone();
    let report = fixture("report.json")["body"].clone();
    let status = fixture("status-managed-failures.json")["body"].clone();
    let settings = fixture("hash-settings.json")["body"].clone();
    let user = config["users"][1].clone();
    let peer = user["wg_peers"][1].clone();

    direct_type_check::<Secret>("Secret", json!("credential"), |v| *v = json!(""));
    direct_type_check::<Descriptor>("Descriptor", registration["service"].clone(), |v| {
        v.as_object_mut().unwrap().remove("wg_port");
    });
    direct_type_check::<QuicProfile>(
        "QuicProfile",
        registration["service"]["quic_profile"].clone(),
        |v| v["alpn"] = json!(""),
    );
    direct_type_check::<RegistrationRequest>("RegistrationRequest", registration, |v| {
        v["service"]["capabilities"][0] = json!("unknown")
    });
    direct_type_check::<RegistrationResponse>("RegistrationResponse", response, |v| {
        v["bearer"] = json!("")
    });
    direct_type_check::<ErrorResponse>(
        "ErrorResponse",
        fixture("error-unauthorized.json")["body"].clone(),
        |v| v["code"] = json!("unknown"),
    );
    direct_type_check::<ConfigRequest>("ConfigRequest", request.clone(), |v| {
        v["state"]["users_hash"] = json!("bad")
    });
    direct_type_check::<SectionHashes>("SectionHashes", request["state"].clone(), |v| {
        v["firewall_hash"] = json!("bad")
    });
    direct_type_check::<ConfigResponse>("ConfigResponse", config, |v| {
        v["kind"] = json!("unexpected")
    });
    direct_type_check::<RichUser>("RichUser", user.clone(), |v| {
        v["ss"].as_object_mut().unwrap().remove("port");
    });
    direct_type_check::<SsGrant>("SsGrant", user["ss"].clone(), |v| {
        v.as_object_mut().unwrap().remove("port");
    });
    direct_type_check::<ProxyGrant>("ProxyGrant", user["proxy"].clone(), |v| {
        v["password"] = json!("")
    });
    direct_type_check::<WgPeer>("WgPeer", peer.clone(), |v| {
        v["allowed_ip"] = json!("not-an-ip")
    });
    direct_type_check::<TunnelGrant>("TunnelGrant", peer["tunnel"].clone(), |v| {
        v["psk"] = json!("short")
    });
    direct_type_check::<ManagedSettings>("ManagedSettings", settings.clone(), |v| {
        v["split_tunnel"]["mark_cn"] = json!(0)
    });
    direct_type_check::<DnsPolicy>("DnsPolicy", settings["dns"].clone(), |v| {
        v.as_object_mut().unwrap().remove("query_timeout_ms");
    });
    direct_type_check::<Upstream>(
        "Upstream",
        settings["dns"]["primary_upstreams"][0].clone(),
        |v| v["url"] = json!(""),
    );
    direct_type_check::<SplitPolicy>("SplitPolicy", settings["split_tunnel"].clone(), |v| {
        v["mark_default"] = json!(256)
    });
    direct_type_check::<QuicPolicy>("QuicPolicy", settings["quic"].clone(), |v| {
        v["mode"] = json!("unknown")
    });
    direct_type_check::<FirewallRule>(
        "FirewallRule",
        fixture("hash-firewall.json")["body"][0].clone(),
        |v| v["id"] = json!(""),
    );
    direct_type_check::<StatusRequest>("StatusRequest", status.clone(), |v| {
        v["runtime"]["issues"] = json!(["Bad Code"])
    });
    direct_type_check::<Runtime>("Runtime", status["runtime"].clone(), |v| {
        v["issues"] = json!(["Bad Code"])
    });
    direct_type_check::<ManagedFailure>(
        "ManagedFailure",
        status["runtime"]["managed_failures"][0].clone(),
        |v| v["result"] = json!("completed"),
    );
    direct_type_check::<ReportRequest>("ReportRequest", report.clone(), |v| {
        v["outcomes"][1]["code"] = json!("Bad Code")
    });
    direct_type_check::<Outcome>("Outcome", report["outcomes"][1].clone(), |v| {
        v["code"] = json!("Bad Code")
    });
    direct_type_check::<EventData>("EventData", fixture("event.json")["body"].clone(), |v| {
        v["cursor"] = json!("x".repeat(4096))
    });
}

#[test]
fn oversized_event_data_is_rejected_before_use() {
    let known_frame = "event: config_changed\ndata: {\"cursor\":\"next\"}\n\n";
    assert_eq!(known_frame.len(), 47);
    let short = json!({ "cursor": "next" });
    let serialized = format!(
        "event: config_changed\ndata: {}\n\n",
        serde_json::to_string(&short).unwrap()
    );
    assert_eq!(serialized.as_bytes(), known_frame.as_bytes());
    assert!(parse_message("event", short).is_ok());

    let empty_frame = "event: config_changed\ndata: {\"cursor\":\"\"}\n\n";
    let max_cursor = "x".repeat(4096 - empty_frame.len());
    let boundary = json!({ "cursor": max_cursor });
    let boundary_frame = format!(
        "event: config_changed\ndata: {}\n\n",
        serde_json::to_string(&boundary).unwrap()
    );
    assert_eq!(boundary_frame.len(), 4096);
    assert!(parse_message("event", boundary).is_ok());

    let oversized = json!({ "cursor": "x".repeat(4096) });
    let frame = format!(
        "event: config_changed\ndata: {}\n\n",
        serde_json::to_string(&oversized).unwrap()
    );
    assert!(frame.len() > 4096);
    let error = parse_message("event", oversized).expect_err("oversized event frame was accepted");
    assert_eq!(error.path, "cursor");

    let escaped = json!({ "cursor": "\n".repeat(3000) });
    let escaped_error = parse_message("event", escaped)
        .expect_err("escaped cursor exceeded the serialized frame limit");
    assert_eq!(escaped_error.path, "cursor");
}

#[test]
fn wire_addresses_accept_valid_ip_families_and_reject_bad_syntax() {
    use nsp_core::managed::{Descriptor, ManagedSettings, WgPeer};

    let mut peer = fixture("hash-users.json")["body"][1]["wg_peers"][0].clone();
    peer["allowed_ip"] = json!("2001:db8::7");
    assert!(serde_json::from_value::<WgPeer>(peer.clone()).is_ok());
    let mut users = fixture("hash-users.json")["body"].clone();
    users[1]["wg_peers"][0]["allowed_ip"] = json!("2001:db8::7");
    assert!(parse_message("hash_users", users.clone()).is_ok());
    assert!(hash_users(&users).is_ok());
    peer["allowed_ip"] = json!("not-an-ip");
    assert!(serde_json::from_value::<WgPeer>(peer).is_err());

    let mut descriptor = fixture("register-request.json")["body"]["service"].clone();
    descriptor["wg_reserved_addresses"] = json!(["2001:db8::1"]);
    assert!(serde_json::from_value::<Descriptor>(descriptor.clone()).is_ok());
    descriptor["wg_reserved_addresses"] = json!(["2001:db8::gg"]);
    assert!(serde_json::from_value::<Descriptor>(descriptor).is_err());

    let mut settings = fixture("hash-settings.json")["body"].clone();
    settings["wg_subnet"] = json!("2001:db8::/64");
    assert!(serde_json::from_value::<ManagedSettings>(settings.clone()).is_ok());
    settings["wg_subnet"] = json!("2001:db8::/129");
    assert!(serde_json::from_value::<ManagedSettings>(settings).is_err());
}
