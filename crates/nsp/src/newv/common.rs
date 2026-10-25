//! The two reports a newv backend expects from a node: the online count
//! and the line status. Bodies, intervals and thresholds follow the newv
//! node scripts (see `docs/newv.md`).

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;

#[cfg(test)]
#[path = "report/tests.rs"]
mod tests;

/// The line status goes out every 10 s.
pub(crate) const LINE_INTERVAL: Duration = Duration::from_secs(10);
/// The online count goes out on every sixth line tick, i.e. every 60 s.
pub(crate) const ONLINE_EVERY: u32 = 6;
/// A peer with a handshake in the last 120 s counts as online.
const ONLINE_WINDOW_SECS: u64 = 120;

/// `check_status` bits.
pub(crate) const SERVICE_DOWN: u8 = 1;
pub(crate) const DNS_FAILING: u8 = 2;
pub(crate) const NETWORK_UNREACHABLE: u8 = 8;

/// Count peers whose last handshake is younger than the online window.
/// Each item is a peer's handshake age in seconds, `None` when it never
/// completed one.
pub(crate) fn online_count(handshake_ages: impl IntoIterator<Item = Option<u64>>) -> u64 {
    handshake_ages
        .into_iter()
        .filter(|age| age.is_some_and(|secs| secs < ONLINE_WINDOW_SECS))
        .count() as u64
}

/// Build the `check_status` bitmask. `dns_ok` is `None` when the node
/// runs no DNS forwarder. Bit 4 (relay line) never applies to a direct
/// node.
pub(crate) fn check_status(wireguard_running: bool, dns_ok: Option<bool>, network_ok: bool) -> u8 {
    let mut status = 0;
    if !wireguard_running {
        status |= SERVICE_DOWN;
    }
    if dns_ok == Some(false) {
        status |= DNS_FAILING;
    }
    if !network_ok {
        status |= NETWORK_UNREACHABLE;
    }
    status
}

/// Transmit rate of an interface in Mbit/s, from successive byte counters.
#[derive(Debug, Default)]
pub(crate) struct TxRate {
    last: Option<(Instant, u64)>,
}

impl TxRate {
    /// Record a counter reading and return the rate since the previous one,
    /// rounded to four decimals like newv. The first reading, a counter that
    /// went backwards (interface rebuilt) and a zero interval give 0.
    pub(crate) fn sample(&mut self, at: Instant, bytes: u64) -> f64 {
        let rate = match self.last {
            Some((prev_at, prev_bytes)) if bytes >= prev_bytes => {
                let secs = at.saturating_duration_since(prev_at).as_secs_f64();
                if secs > 0.0 {
                    let mbps = (bytes - prev_bytes) as f64 * 8.0 / 1_000_000.0 / secs;
                    (mbps * 10_000.0).round() / 10_000.0
                } else {
                    0.0
                }
            }
            _ => 0.0,
        };
        self.last = Some((at, bytes));
        rate
    }
}

/// The 15-minute load average from the contents of `/proc/loadavg`.
pub(crate) fn parse_loadavg(contents: &str) -> Option<f64> {
    contents.split_whitespace().nth(2)?.parse().ok()
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct LineStatus {
    pub endpoint: String,
    pub check_status: u8,
    pub now_num: u64,
    pub bandwidth: f64,
    pub load: f64,
}

/// `POST {"online", "route_id"}` to the online-count URL.
pub(crate) async fn send_online(
    client: &reqwest::Client,
    url: &str,
    route_id: &str,
    online: u64,
) -> reqwest::Result<()> {
    client
        .post(url)
        .json(&serde_json::json!({ "online": online, "route_id": route_id }))
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

/// `PUT` the line status with the `APIKEY` header.
pub(crate) async fn send_line(
    client: &reqwest::Client,
    url: &str,
    api_key: &SecretString,
    status: &LineStatus,
) -> reqwest::Result<()> {
    client
        .put(url)
        .header("APIKEY", api_key.expose_secret())
        .json(status)
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

/// Resolve `name` (type A) through the DNS server at `server`; true when
/// it answers NOERROR with at least one A record within `timeout`.
pub(crate) async fn dns_probe(server: SocketAddr, name: &str, timeout: Duration) -> bool {
    tokio::time::timeout(timeout, dns_query(server, name))
        .await
        .is_ok_and(|answered| answered.unwrap_or(false))
}

async fn dns_query(server: SocketAddr, name: &str) -> std::io::Result<bool> {
    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::{Name, RData, RecordType};

    let fqdn = Name::from_ascii(name)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
    let id = rand::random::<u16>();
    let mut query = Message::new(id, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(fqdn, RecordType::A));
    let bytes = query
        .to_vec()
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;

    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse().expect("valid address")
    } else {
        "[::]:0".parse().expect("valid address")
    };
    let socket = tokio::net::UdpSocket::bind(bind).await?;
    socket.connect(server).await?;
    socket.send(&bytes).await?;
    let mut buf = vec![0u8; 4096];
    loop {
        let len = socket.recv(&mut buf).await?;
        let Ok(response) = Message::from_vec(&buf[..len]) else {
            continue;
        };
        if response.metadata.id != id {
            continue;
        }
        return Ok(response.metadata.response_code == ResponseCode::NoError
            && response
                .answers
                .iter()
                .any(|record| matches!(record.data, RData::A(_))));
    }
}

/// True when any of `urls` answers an HTTP request within `timeout`, with
/// any status; a URL without a scheme is tried over plain HTTP. An empty
/// list is treated as reachable.
pub(crate) async fn net_probe(
    client: &reqwest::Client,
    urls: &[String],
    timeout: Duration,
) -> bool {
    if urls.is_empty() {
        return true;
    }
    for url in urls {
        let url = if url.contains("://") {
            url.clone()
        } else {
            format!("http://{url}")
        };
        if client.get(&url).timeout(timeout).send().await.is_ok() {
            return true;
        }
    }
    false
}

pub(crate) fn http_client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
}

pub(crate) fn load(cpu_count: usize) -> f64 {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| parse_loadavg(&s))
        .unwrap_or(0.0)
        / cpu_count.max(1) as f64
}

pub(crate) async fn dns_server(dns: Option<&dns_driver::DnsDriver>) -> Option<SocketAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let mut addr = dns?.listener_addresses().await.first()?.udp;
    match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => addr.set_ip(Ipv4Addr::LOCALHOST.into()),
        IpAddr::V6(ip) if ip.is_unspecified() => addr.set_ip(Ipv6Addr::LOCALHOST.into()),
        _ => {}
    }
    Some(addr)
}
