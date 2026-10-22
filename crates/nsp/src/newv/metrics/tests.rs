use std::net::SocketAddr;

use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use nsp_db::UsersRepo;
use nsp_wg_driver::UserPeerCreate;
use tower::ServiceExt;

use super::*;
use crate::newv::test_support;

#[test]
fn render_matches_the_wireguard_exporter_format() {
    let peers = [
        ExportPeer {
            public_key: "AQEB".to_owned(),
            allowed_ip: "22.65.229.155".parse().unwrap(),
            sent: 247_731_704,
            received: 1_024,
            handshake_age: Some(30),
        },
        ExportPeer {
            public_key: "AgIC".to_owned(),
            allowed_ip: "22.0.0.2".parse().unwrap(),
            sent: 0,
            received: 0,
            handshake_age: None,
        },
    ];

    let text = render("wg0", &peers, 1_792_677_536);

    assert_eq!(
        text,
        "# HELP wireguard_sent_bytes_total Bytes sent to the peer\n\
         # TYPE wireguard_sent_bytes_total counter\n\
         wireguard_sent_bytes_total{interface=\"wg0\",public_key=\"AQEB\",allowed_ips=\"22.65.229.155/32\"} 247731704\n\
         wireguard_sent_bytes_total{interface=\"wg0\",public_key=\"AgIC\",allowed_ips=\"22.0.0.2/32\"} 0\n\
         # HELP wireguard_received_bytes_total Bytes received from the peer\n\
         # TYPE wireguard_received_bytes_total counter\n\
         wireguard_received_bytes_total{interface=\"wg0\",public_key=\"AQEB\",allowed_ips=\"22.65.229.155/32\"} 1024\n\
         wireguard_received_bytes_total{interface=\"wg0\",public_key=\"AgIC\",allowed_ips=\"22.0.0.2/32\"} 0\n\
         # HELP wireguard_latest_handshake_seconds Seconds from the last handshake\n\
         # TYPE wireguard_latest_handshake_seconds gauge\n\
         wireguard_latest_handshake_seconds{interface=\"wg0\",public_key=\"AQEB\",allowed_ips=\"22.65.229.155/32\"} 1792677506\n\
         wireguard_latest_handshake_seconds{interface=\"wg0\",public_key=\"AgIC\",allowed_ips=\"22.0.0.2/32\"} 0\n"
    );
}

async fn scrape(app: &Router, from: [u8; 4]) -> (StatusCode, Option<String>, String) {
    let mut request = Request::get("/metrics").body(Body::empty()).unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((from, 40000))));
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let content_type = response
        .headers()
        .get("content-type")
        .map(|v| v.to_str().unwrap().to_owned());
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (
        status,
        content_type,
        String::from_utf8(body.to_vec()).unwrap(),
    )
}

#[tokio::test]
async fn metrics_list_recently_active_peers_for_allowed_sources() {
    let dir = tempfile::tempdir().unwrap();
    let pool = nsp_db::open(&dir.path().join("t.db")).await.unwrap();
    let (wg, backend) = test_support::driver(&pool, "22.0.0.0/8").await;
    for (n, user) in ["active", "idle", "never"].into_iter().enumerate() {
        UsersRepo::new(&pool)
            .create(user, user, None, None)
            .await
            .unwrap();
        wg.add_user_peer(
            user,
            UserPeerCreate {
                public_key: Some([n as u8 + 1; 32]),
                allowed_ip: Some(format!("22.0.0.{}", n + 10).parse().unwrap()),
                without_preshared_key: true,
                ..UserPeerCreate::default()
            },
        )
        .await
        .unwrap();
    }
    let mut handshakes = backend.handshakes.lock().await;
    handshakes.insert([1; 32], std::time::Duration::from_secs(30));
    handshakes.insert([2; 32], std::time::Duration::from_secs(600));
    drop(handshakes);
    let app = router(wg, vec!["10.0.0.0/8".parse().unwrap()]);

    let (status, content_type, body) = scrape(&app, [10, 1, 2, 3]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(content_type.as_deref(), Some("text/plain; version=0.0.4"));
    assert!(body.contains(
        "wireguard_sent_bytes_total{interface=\"wgtest-newv\",public_key=\"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\",allowed_ips=\"22.0.0.10/32\"} 0\n"
    ));
    assert!(!body.contains("22.0.0.11/32"), "idle peer exported: {body}");
    assert!(
        !body.contains("22.0.0.12/32"),
        "never connected peer exported: {body}"
    );

    let (status, _, _) = scrape(&app, [192, 0, 2, 1]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}
