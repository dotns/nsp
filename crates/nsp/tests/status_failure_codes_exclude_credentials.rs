include!("managed_contract_vectors.rs");

#[test]
fn status_failure_code_excludes_bearer_credentials() {
    let all = tables();
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../docs/control-center/fixtures/status-managed-failures.json"
    ))
    .unwrap();
    let mut body = fixture["body"].clone();
    assert!(validate("status_request", &body, &all, &mut BTreeSet::new()).is_ok());

    body["runtime"]["managed_failures"][0]["code"] = fixture["headers"]["Authorization"].clone();
    assert!(
        validate("status_request", &body, &all, &mut BTreeSet::new()).is_err(),
        "status accepted a bearer credential as a managed failure code"
    );
}
