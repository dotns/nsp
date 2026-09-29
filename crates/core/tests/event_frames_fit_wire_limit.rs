use nsp_core::managed::parse_message;
use serde_json::json;

#[test]
fn oversized_event_data_is_rejected_before_use() {
    let short = json!({ "cursor": "next" });
    assert!(parse_message("event", short).is_ok());

    let oversized = json!({ "cursor": "x".repeat(4096) });
    let frame = format!(
        "event: config_changed\ndata: {}\n\n",
        serde_json::to_string(&oversized).unwrap()
    );
    assert!(frame.len() > 4096);
    let error = parse_message("event", oversized).expect_err("oversized event frame was accepted");
    assert_eq!(error.path, "cursor");
}
