use nsp_core::managed::parse_message;
use serde_json::json;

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
