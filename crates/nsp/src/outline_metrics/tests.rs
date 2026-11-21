use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use metrics_exporter_prometheus::PrometheusBuilder;
use nsp_core::config::ShadowsocksConfig;
use tower::ServiceExt;

use super::*;

async fn scrape(app: Router, from: &str) -> (StatusCode, String) {
    let mut request = Request::get("/metrics").body(Body::empty()).unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(from.parse::<SocketAddr>().unwrap()));
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    if status == StatusCode::OK {
        assert_eq!(
            response.headers()["content-type"],
            "text/plain; version=0.0.4"
        );
    }
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test]
async fn outline_scrape_exports_only_client_directions_and_user_ids() {
    let cfg = ShadowsocksConfig {
        outline_compat: true,
        ..ShadowsocksConfig::default()
    };
    let exporter = Exporter::new(&cfg).unwrap();
    let admin = PrometheusBuilder::new().build_recorder();
    metrics::with_local_recorder(&admin, || {
        metrics::counter!(nsp_ss_driver::METRIC_SS_RX_BYTES, "user" => "alice", "port" => "4433")
            .increment(20);
        exporter.metrics.record("user-123", 7, 11);
        exporter.metrics.record("user-123", 13, 19);
    });
    let app = exporter.router(vec!["10.0.0.0/8".parse().unwrap()]);
    let (status, body) = scrape(app, "10.1.2.3:40000").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("# TYPE shadowsocks_data_bytes counter\n"));
    assert!(body.contains(
        "shadowsocks_data_bytes{access_key=\"user-123\",dir=\"c>p\",status=\"OK\"} 20\n"
    ));
    assert!(body.contains(
        "shadowsocks_data_bytes{access_key=\"user-123\",dir=\"c<p\",status=\"OK\"} 30\n"
    ));
    assert_eq!(
        body.lines()
            .filter(|line| line.starts_with("shadowsocks_data_bytes{"))
            .count(),
        2
    );
    assert!(!body.contains("nsp_ss_"));
    let admin = admin.handle().render();
    assert!(admin.contains("nsp_ss_rx_bytes_total"));
    assert!(!admin.contains("shadowsocks_data_bytes"));
}

#[tokio::test]
async fn outline_allowlist_checks_source_and_ipv4_mapped_ipv6() {
    let cfg = ShadowsocksConfig {
        outline_compat: true,
        ..ShadowsocksConfig::default()
    };
    let exporter = Exporter::new(&cfg).unwrap();
    let app = exporter.router(vec![
        "10.0.0.0/8".parse().unwrap(),
        "2001:db8::/32".parse().unwrap(),
    ]);
    for from in ["10.1.2.3:1", "[::ffff:10.1.2.3]:1", "[2001:db8::1]:1"] {
        assert_eq!(scrape(app.clone(), from).await.0, StatusCode::OK);
    }
    assert_eq!(scrape(app, "192.0.2.1:1").await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        scrape(exporter.router(vec![]), "192.0.2.1:1").await.0,
        StatusCode::OK
    );
}

#[test]
fn outline_disabled_creates_no_exporter_even_with_listener_configured() {
    let cfg = ShadowsocksConfig {
        metrics_listen: Some("127.0.0.1:40387".parse().unwrap()),
        ..ShadowsocksConfig::default()
    };
    assert!(Exporter::new(&cfg).is_none());
}
