include!("managed_contract_vectors.rs");

#[test]
fn managed_settings_reject_invalid_split_tunnel_policy_values() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../docs/control-center/fixtures/hash-settings.json"
    ))
    .unwrap();
    let mut accepted = Vec::new();
    for (name, field, value) in [
        ("zero China mark", "mark_cn", Value::from(0)),
        ("equal marks", "mark_cn", Value::from(257)),
        (
            "mark wider than u32",
            "mark_cn",
            Value::from(u64::from(u32::MAX) + 1),
        ),
        (
            "refresh below minimum",
            "refresh_interval_secs",
            Value::from(59),
        ),
        (
            "refresh above maximum",
            "refresh_interval_secs",
            Value::from(86_400_u64 * 365 + 1),
        ),
    ] {
        let mut settings = fixture["body"].clone();
        settings["split_tunnel"][field] = value;
        if validate("hash_settings", &settings, &tables(), &mut BTreeSet::new()).is_ok() {
            accepted.push(name);
        }
    }
    assert!(
        accepted.is_empty(),
        "invalid split-tunnel policies accepted: {accepted:?}"
    );
}
