#[tokio::test]
async fn control_delivery_redirect_keeps_correlated_outcome_pending() {
    let f = Fixture::new(vec![]).await;
    let mut client = f.client();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    client.transport.base_url = format!("http://{}", listener.local_addr().unwrap());
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let observed = attempts.clone();
    let response_status = Arc::new(Mutex::new(StatusCode::SERVICE_UNAVAILABLE));
    let response = response_status.clone();
    let app = Router::new().route(
        "/api/v1/nodes/node-test/report",
        post(move || {
            let observed = observed.clone();
            let response = response.clone();
            async move {
                observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                *response.lock().unwrap()
            }
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let now = chrono::Utc::now().timestamp();
    client.repo().enqueue_report(
        &serde_json::to_vec(&json!({"cursor":"delivery", "outcomes":[{"section":"user", "user_id":"alice", "result":"completed"}]})).unwrap(),
        now,
    ).await.unwrap();
    client.drain_reports(now).await.unwrap();
    assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
    let unavailable = client
        .repo()
        .claim_due_reports(now + 120, 32)
        .await
        .unwrap();
    assert_eq!(
        unavailable.len(),
        1,
        "a genuine service failure preserves the queued report"
    );
    *response_status.lock().unwrap() = StatusCode::FOUND;
    client.drain_reports(now + 240).await.unwrap();
    assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 2);
    let pending = client
        .repo()
        .claim_due_reports(now + 360, 32)
        .await
        .unwrap();
    server.abort();
    assert_eq!(pending.len(), 1, "a 302 response did not accept the report; its durable payload must remain available for retry");
}
