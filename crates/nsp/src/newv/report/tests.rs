use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, Uri},
    routing::any,
    Router,
};
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::{rdata::A, RData, Record};
use secrecy::SecretString;
use tokio::net::{TcpListener, UdpSocket};

use super::*;

fn client() -> reqwest::Client {
    crate::tls::install_default_crypto_provider();
    reqwest::Client::new()
}

#[test]
fn online_count_takes_handshakes_younger_than_two_minutes() {
    let ages = [Some(0), Some(119), Some(120), Some(600), None];

    assert_eq!(online_count(ages), 2);
}

#[test]
fn check_status_sets_one_bit_per_failure() {
    assert_eq!(check_status(true, Some(true), true), 0);
    assert_eq!(check_status(true, None, true), 0);
    assert_eq!(check_status(false, Some(true), true), SERVICE_DOWN);
    assert_eq!(check_status(true, Some(false), true), DNS_FAILING);
    assert_eq!(check_status(true, Some(true), false), NETWORK_UNREACHABLE);
    assert_eq!(check_status(false, Some(false), false), 1 | 2 | 8);
}

#[test]
fn tx_rate_reports_megabits_per_second() {
    let start = Instant::now();
    let mut rate = TxRate::default();

    assert_eq!(rate.sample(start, 1_000), 0.0);
    assert_eq!(rate.sample(start + Duration::from_secs(2), 2_501_000), 10.0);
    assert_eq!(
        rate.sample(start + Duration::from_secs(3), 2_501_123),
        0.001
    );
    // Interface rebuilt: the counter restarts.
    assert_eq!(rate.sample(start + Duration::from_secs(4), 10), 0.0);
    assert_eq!(rate.sample(start + Duration::from_secs(4), 20), 0.0);
}

#[test]
fn loadavg_takes_the_fifteen_minute_value() {
    assert_eq!(parse_loadavg("0.10 0.20 0.35 1/100 1234\n"), Some(0.35));
    assert_eq!(parse_loadavg("0.10 0.20"), None);
}

type Request = (Method, String, HeaderMap, Bytes);

#[derive(Clone, Default)]
struct Seen(Arc<Mutex<Vec<Request>>>);

async fn record(
    State(seen): State<Seen>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) {
    seen.0
        .lock()
        .unwrap()
        .push((method, uri.path().to_owned(), headers, body));
}

async fn http_stub() -> (String, Seen) {
    let seen = Seen::default();
    let app = Router::new().fallback(any(record)).with_state(seen.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), seen)
}

#[tokio::test]
async fn online_report_posts_the_newv_body() {
    let (base, seen) = http_stub().await;

    send_online(
        &client(),
        &format!("{base}/api/app/sync/allow_ip"),
        "156.146.56.201:19724",
        42,
    )
    .await
    .unwrap();

    let seen = seen.0.lock().unwrap();
    let (method, path, _, body) = &seen[0];
    assert_eq!(method, Method::POST);
    assert_eq!(path, "/api/app/sync/allow_ip");
    let body: serde_json::Value = serde_json::from_slice(body).unwrap();
    assert_eq!(
        body,
        serde_json::json!({ "online": 42, "route_id": "156.146.56.201:19724" })
    );
}

#[tokio::test]
async fn line_report_puts_the_newv_body_with_the_api_key() {
    let (base, seen) = http_stub().await;
    let status = LineStatus {
        endpoint: "156.146.56.201:19724".to_owned(),
        check_status: 2,
        now_num: 7,
        bandwidth: 12.5,
        load: 0.35,
    };

    send_line(
        &client(),
        &format!("{base}/v2/line_info"),
        &SecretString::from("secret-key"),
        &status,
    )
    .await
    .unwrap();

    let seen = seen.0.lock().unwrap();
    let (method, path, headers, body) = &seen[0];
    assert_eq!(method, Method::PUT);
    assert_eq!(path, "/v2/line_info");
    assert_eq!(headers.get("APIKEY").unwrap(), "secret-key");
    let body: serde_json::Value = serde_json::from_slice(body).unwrap();
    assert_eq!(
        body,
        serde_json::json!({
            "endpoint": "156.146.56.201:19724",
            "check_status": 2,
            "now_num": 7,
            "bandwidth": 12.5,
            "load": 0.35,
        })
    );
}

#[tokio::test]
async fn reports_fail_on_an_error_status() {
    let app = Router::new().fallback(any(|| async { axum::http::StatusCode::FORBIDDEN }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let result = send_online(&client(), &format!("http://{addr}/"), "r", 1).await;

    assert!(result.is_err());
}

/// A one-shot UDP DNS server answering the first query with `answers`
/// A records.
async fn dns_stub(answers: usize) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        let (len, peer) = socket.recv_from(&mut buf).await.unwrap();
        let mut response = Message::from_vec(&buf[..len]).unwrap();
        response.metadata.message_type = MessageType::Response;
        response.metadata.response_code = ResponseCode::NoError;
        let name = response.queries[0].name().clone();
        for i in 0..answers {
            response.add_answer(Record::from_rdata(
                name.clone(),
                60,
                RData::A(A(Ipv4Addr::new(192, 0, 2, i as u8 + 1))),
            ));
        }
        socket
            .send_to(&response.to_vec().unwrap(), peer)
            .await
            .unwrap();
    });
    addr
}

#[tokio::test]
async fn dns_probe_needs_an_a_record() {
    let timeout = Duration::from_secs(2);

    assert!(dns_probe(dns_stub(1).await, "google.com", timeout).await);
    assert!(!dns_probe(dns_stub(0).await, "google.com", timeout).await);
}

#[tokio::test]
async fn dns_probe_fails_without_an_answer() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    assert!(
        !dns_probe(
            silent.local_addr().unwrap(),
            "google.com",
            Duration::from_millis(200)
        )
        .await
    );
}

#[tokio::test]
async fn net_probe_needs_one_answering_url() {
    let client = client();
    let timeout = Duration::from_secs(2);
    let (base, _) = http_stub().await;
    let closed = "http://127.0.0.1:1".to_owned();

    assert!(net_probe(&client, &[], timeout).await);
    assert!(net_probe(&client, &[closed.clone(), base.clone()], timeout).await);
    assert!(
        net_probe(
            &client,
            &[base.trim_start_matches("http://").to_owned()],
            timeout
        )
        .await
    );
    assert!(!net_probe(&client, &[closed], timeout).await);
}
