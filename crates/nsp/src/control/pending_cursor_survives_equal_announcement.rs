#[tokio::test]
async fn changed_cursor_survives_processed_duplicate_in_one_chunk() {
    let f = Fixture::new(vec![]).await;
    assert_eq!(f.center.state.configs.lock().unwrap().len(), 0);
    f.client().pull().await.unwrap();
    assert_eq!(f.center.state.configs.lock().unwrap().len(), 1);
    let _running = RunningControl(start_control(&f, 60));
    until(async || !f.center.state.event_clients.lock().unwrap().is_empty()).await;
    settled_count(&f).await;

    // A real single notification is the positive control for stream delivery.
    f.center.state.script.lock().unwrap().push(
        json!({"kind":"delta", "cursor":"already-processed", "upsert":[user("positive-control")]}),
    );
    send_frame(
        &f,
        b"event: config_changed\ndata: {\"cursor\":\"already-processed\"}\n\n",
    );
    processed(&f, "already-processed").await;
    assert!(f
        .client()
        .repo()
        .desired_user("positive-control")
        .await
        .unwrap()
        .is_some());
    let before = settled_count(&f).await;

    f.center
        .state
        .script
        .lock()
        .unwrap()
        .push(json!({"kind":"delta", "cursor":"pending-change", "upsert":[user("pending-user")]}));
    // The equal announcement must be ignored without erasing the differing wake.
    send_frame(
        &f,
        b"event: config_changed\ndata: {\"cursor\":\"pending-change\"}\n\nevent: config_changed\ndata: {\"cursor\":\"already-processed\"}\n\n",
    );
    let delivered = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if f.client()
                .repo()
                .processed_cursor()
                .await
                .unwrap()
                .as_deref()
                == Some("pending-change")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let cursor = f.client().repo().processed_cursor().await.unwrap();
    let after = f.center.state.configs.lock().unwrap().len();
    assert!(
        delivered.is_ok(),
        "a processed duplicate erased the pending change: cursor={cursor:?}, fetches before={before}, after={after}",
    );
    assert!(f
        .client()
        .repo()
        .desired_user("pending-user")
        .await
        .unwrap()
        .is_some());
    assert_eq!(after, before + 1);
}

#[tokio::test]
async fn inflight_change_survives_returned_cursor_duplicate_in_one_chunk() {
    use std::sync::atomic::Ordering::SeqCst;

    let f = Fixture::new(vec![
        json!({"kind":"delta", "cursor":"initially-processed", "upsert":[user("initial-control")]}),
    ])
    .await;
    f.client().pull().await.unwrap();
    assert_eq!(f.center.state.configs.lock().unwrap().len(), 1);
    assert_eq!(
        f.client()
            .repo()
            .processed_cursor()
            .await
            .unwrap()
            .as_deref(),
        Some("initially-processed")
    );

    let client = Arc::new(f.client());
    let (wakes, notifications) = tokio::sync::watch::channel(events::Wake::default());
    let mut witness = notifications.clone();
    let loop_client = client.clone();
    let _config = RunningControl(tokio::spawn(async move {
        loop_client
            .config_loop(Duration::from_secs(60), notifications)
            .await;
    }));
    let stream_client = client.clone();
    let _stream = RunningControl(tokio::spawn(async move {
        stream_client.transport.events(wakes).await;
    }));
    until(async || !f.center.state.event_clients.lock().unwrap().is_empty()).await;
    let before = settled_count(&f).await;

    f.center
        .state
        .script
        .lock()
        .unwrap()
        .push(json!({"kind":"delta", "cursor":"fetch-result", "upsert":[user("first-inflight")]}));
    f.center.state.hold_config.store(true, SeqCst);
    send_frame(
        &f,
        b"event: config_changed\ndata: {\"cursor\":\"fetch-result\"}\n\n",
    );
    tokio::time::timeout(
        Duration::from_secs(4),
        f.center.state.config_entered.notified(),
    )
    .await
    .unwrap();
    assert_eq!(f.center.state.configs.lock().unwrap().len(), before + 1);

    f.center.state.script.lock().unwrap().push(
        json!({"kind":"delta", "cursor":"during-pending", "upsert":[user("second-inflight")]}),
    );
    witness.borrow_and_update();
    send_frame(
        &f,
        b"event: config_changed\ndata: {\"cursor\":\"during-pending\"}\n\nevent: config_changed\ndata: {\"cursor\":\"fetch-result\"}\n\n",
    );
    // Observe actual stream consumption before releasing the authoritative response.
    until(async || {
        witness.has_changed().unwrap() && witness.borrow().cursor.as_deref() == Some("fetch-result")
    })
    .await;
    f.center.state.config_release.notify_one();
    processed(&f, "fetch-result").await;
    assert!(f
        .client()
        .repo()
        .desired_user("first-inflight")
        .await
        .unwrap()
        .is_some());
    let delivered = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if f.client()
                .repo()
                .processed_cursor()
                .await
                .unwrap()
                .as_deref()
                == Some("during-pending")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let cursor = f.client().repo().processed_cursor().await.unwrap();
    let after = f.center.state.configs.lock().unwrap().len();
    assert!(
        delivered.is_ok(),
        "an in-flight pending change was erased by a duplicate: cursor={cursor:?}, fetches before={before}, after={after}",
    );
    assert_eq!(after, before + 2);
}
