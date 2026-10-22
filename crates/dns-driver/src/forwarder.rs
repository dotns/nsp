//! Concurrent fan-out forwarder.
//!
//! Sends the client query to every upstream in an [`UpstreamSet`] in
//! parallel and returns the first response whose RCODE is NOERROR or
//! NXDOMAIN. SERVFAIL / errors are treated as failure for the race.
//! If every upstream fails, or the wall-clock timeout elapses first,
//! a SERVFAIL is synthesised with the original query's ID and Question
//! section preserved. Names in the group's `hosts` are answered locally
//! before any upstream is asked.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::{rdata::A, RData, Record, RecordType};
use tracing::debug;

use crate::cache::AnswerCache;
use crate::error::DnsError;
use crate::upstream::url::{ParsedUpstream, UpstreamProto};
use crate::upstream::{plain, tls};

/// A group of upstream resolvers raced together with a shared wall-clock
/// timeout. The `Arc<UpstreamSet>` is cheap to clone for sharing across
/// per-query tasks.
#[derive(Debug, Clone)]
pub struct UpstreamSet {
    pub upstreams: Vec<ParsedUpstream>,
    pub timeout: Duration,
    /// Names answered locally, lowercase without the trailing dot.
    pub hosts: Arc<BTreeMap<String, Ipv4Addr>>,
    /// Answers of this group, served again until their TTL runs out.
    pub cache: Arc<AnswerCache>,
}

/// TTL of local answers, as coredns' hosts plugin.
const HOSTS_TTL: u32 = 3600;

/// Key `hosts` by lowercase name without the trailing dot.
pub fn normalise_hosts(hosts: &BTreeMap<String, Ipv4Addr>) -> BTreeMap<String, Ipv4Addr> {
    hosts
        .iter()
        .map(|(name, ip)| (normalise_name(name), *ip))
        .collect()
}

fn normalise_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Answer a single-question query for a name in `hosts`: an A record for
/// type A, an empty NOERROR otherwise. `None` when the name is not listed.
fn local_answer(query: &[u8], hosts: &BTreeMap<String, Ipv4Addr>) -> Option<Vec<u8>> {
    if hosts.is_empty() {
        return None;
    }
    let mut msg = Message::from_vec(query).ok()?;
    let [question] = msg.queries.as_slice() else {
        return None;
    };
    let ip = *hosts.get(&normalise_name(&question.name().to_ascii()))?;
    let answer = (question.query_type() == RecordType::A)
        .then(|| Record::from_rdata(question.name().clone(), HOSTS_TTL, RData::A(A(ip))));
    msg.metadata.message_type = MessageType::Response;
    msg.metadata.authoritative = true;
    msg.metadata.recursion_available = true;
    msg.metadata.response_code = ResponseCode::NoError;
    if let Some(record) = answer {
        msg.add_answer(record);
    }
    msg.to_vec().ok()
}

/// Race `query` against every upstream and return the response bytes.
///
/// Always returns *some* bytes — on full failure / timeout, a synthesised
/// SERVFAIL with the original query's ID, RD bit, and Question section.
pub async fn forward(query: &[u8], group: &UpstreamSet) -> Vec<u8> {
    if let Some(answer) = local_answer(query, &group.hosts) {
        return answer;
    }
    let parsed = Message::from_vec(query).ok();
    if let Some(hit) = parsed.as_ref().and_then(|q| group.cache.lookup(q)) {
        return hit;
    }
    // Each upstream runs to completion on its own, bounded by its timeout:
    // aborting the losers of the race would drop their pooled DoT
    // connections and force a new handshake on the next query.
    let (tx, mut rx) = tokio::sync::mpsc::channel(group.upstreams.len().max(1));
    for up in &group.upstreams {
        let addr = up.addr.clone();
        let proto = up.proto;
        let server_name = up.server_name.clone();
        let tls_insecure = up.tls_insecure;
        let tls_files = up.tls_files.clone();
        let to = group.timeout;
        let q = query.to_vec();
        let tx = tx.clone();
        tokio::spawn(async move {
            let result: Result<Vec<u8>, DnsError> = match proto {
                UpstreamProto::Udp => plain::query_udp(&addr, &q, to).await,
                UpstreamProto::Tcp => plain::query_tcp(&addr, &q, to).await,
                UpstreamProto::Tls => {
                    tls::query_dot(
                        &addr,
                        server_name.as_deref(),
                        tls_insecure,
                        &tls_files,
                        &q,
                        to,
                    )
                    .await
                }
            };
            let _ = tx.send(result).await;
        });
    }
    drop(tx);

    let race = async {
        while let Some(result) = rx.recv().await {
            match result {
                Ok(bytes) if response_is_acceptable(&bytes) => return Some(bytes),
                Ok(_) => debug!("upstream returned non-acceptable rcode; waiting for siblings"),
                Err(e) => debug!("upstream failed: {e}"),
            }
        }
        None
    };

    match tokio::time::timeout(group.timeout, race).await {
        Ok(Some(bytes)) => {
            if let Some(q) = &parsed {
                group.cache.store(q, &bytes);
            }
            bytes
        }
        Ok(None) | Err(_) => synthesize_servfail(query),
    }
}

fn response_is_acceptable(bytes: &[u8]) -> bool {
    match Message::from_vec(bytes) {
        Ok(m) => matches!(
            m.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        ),
        Err(_) => false,
    }
}

/// Build a SERVFAIL response for `query`.
///
/// Preserves the query's ID, Opcode, RD bit, and Question section by parsing
/// and re-emitting; falls back to a minimal hand-rolled 12-byte header if
/// the query is malformed (the ID is still recovered from bytes 0..2).
fn synthesize_servfail(query: &[u8]) -> Vec<u8> {
    let recovered_id = query
        .get(..2)
        .map_or(0u16, |b| u16::from_be_bytes([b[0], b[1]]));

    if let Ok(mut msg) = Message::from_vec(query) {
        msg.metadata.message_type = MessageType::Response;
        msg.metadata.op_code = OpCode::Query;
        msg.metadata.recursion_available = true;
        msg.metadata.response_code = ResponseCode::ServFail;
        // SERVFAIL carries only the Question section.
        let _ = msg.take_all_sections();
        if let Ok(bytes) = msg.to_vec() {
            return bytes;
        }
    }

    minimal_servfail(recovered_id)
}

/// Hand-rolled 12-byte SERVFAIL header. Used only when hickory cannot parse
/// or re-emit the query. QR=1, Opcode=0, RD=0, RA=1, RCODE=2; all counts zero.
fn minimal_servfail(id: u16) -> Vec<u8> {
    let mut buf = vec![0u8; 12];
    buf[..2].copy_from_slice(&id.to_be_bytes());
    buf[2] = 0x80; // QR=1, Opcode=Query(0), AA=0, TC=0, RD=0
    buf[3] = 0x82; // RA=1, Z=0, RCODE=ServFail(2)
    buf
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::{Name, RecordType};
    use tokio::net::{TcpListener, UdpSocket};
    use tokio::sync::Notify;
    use tokio::task::JoinHandle;

    use super::*;
    use crate::upstream::url::ParsedUpstream;

    const QID: u16 = 0x1234;

    fn build_query() -> Vec<u8> {
        let mut q = Message::new(QID, MessageType::Query, OpCode::Query);
        q.metadata.recursion_desired = true;
        let name = Name::from_ascii("example.com.").expect("name");
        q.add_query(Query::query(name, RecordType::A));
        q.to_vec().expect("serialize query")
    }

    fn build_noerror_response(query: &[u8]) -> Vec<u8> {
        let mut m = Message::from_vec(query).expect("parse query");
        m.metadata.message_type = MessageType::Response;
        m.metadata.recursion_available = true;
        m.metadata.response_code = ResponseCode::NoError;
        m.to_vec().expect("serialize response")
    }

    /// Spawn a one-shot UDP echo upstream. Returns `(addr, handle)`.
    /// On first packet: optionally notify, optionally sleep, then send
    /// the supplied response bytes back to the sender.
    async fn spawn_udp_upstream(
        notify: Option<Arc<Notify>>,
        delay: Option<Duration>,
        response_fn: impl FnOnce(&[u8]) -> Vec<u8> + Send + 'static,
    ) -> (String, JoinHandle<()>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
        let addr = sock.local_addr().expect("local_addr").to_string();
        let handle = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let (n, peer) = match sock.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => return,
            };
            if let Some(n) = notify {
                n.notify_one();
            }
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }
            let resp = response_fn(&buf[..n]);
            let _ = sock.send_to(&resp, peer).await;
        });
        (addr, handle)
    }

    fn group(addrs: Vec<(UpstreamProto, &str)>, timeout: Duration) -> UpstreamSet {
        UpstreamSet {
            upstreams: addrs
                .into_iter()
                .map(|(proto, addr)| ParsedUpstream {
                    proto,
                    addr: addr.to_owned(),
                    server_name: None,
                    tls_insecure: false,
                    tls_files: Default::default(),
                })
                .collect(),
            timeout,
            hosts: Arc::default(),
            cache: Arc::default(),
        }
    }

    fn query_for(name: &str, kind: RecordType) -> Vec<u8> {
        let mut q = Message::new(QID, MessageType::Query, OpCode::Query);
        q.metadata.recursion_desired = true;
        q.add_query(Query::query(Name::from_ascii(name).expect("name"), kind));
        q.to_vec().expect("serialize query")
    }

    fn with_hosts(mut g: UpstreamSet) -> UpstreamSet {
        g.hosts = Arc::new(normalise_hosts(
            &[("K.Cloud.com.".to_owned(), Ipv4Addr::new(22, 0, 0, 1))].into(),
        ));
        g
    }

    #[tokio::test]
    async fn hosts_answer_locally_and_other_names_are_forwarded() {
        // No upstream answers: anything that reaches one becomes SERVFAIL.
        let g = with_hosts(group(
            vec![(UpstreamProto::Udp, "127.0.0.1:1")],
            Duration::from_millis(300),
        ));

        let a = Message::from_vec(&forward(&query_for("k.cloud.com.", RecordType::A), &g).await)
            .expect("parse A");
        assert_eq!(a.id, QID);
        assert_eq!(a.response_code, ResponseCode::NoError);
        assert_eq!(a.answers.len(), 1);
        assert!(matches!(a.answers[0].data, RData::A(A(ip)) if ip == Ipv4Addr::new(22, 0, 0, 1)));
        assert_eq!(a.answers[0].ttl, 3600);

        let aaaa =
            Message::from_vec(&forward(&query_for("K.CLOUD.COM.", RecordType::AAAA), &g).await)
                .expect("parse AAAA");
        assert_eq!(aaaa.response_code, ResponseCode::NoError);
        assert!(aaaa.answers.is_empty());

        let other =
            Message::from_vec(&forward(&query_for("example.com.", RecordType::A), &g).await)
                .expect("parse other");
        assert_eq!(other.response_code, ResponseCode::ServFail);
    }

    /// A UDP resolver answering every query with one A record (TTL 300),
    /// counting the queries it gets.
    async fn counting_udp_upstream() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
        let addr = sock.local_addr().expect("addr").to_string();
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = Arc::clone(&count);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((len, peer)) = sock.recv_from(&mut buf).await {
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut m = Message::from_vec(&buf[..len]).expect("query");
                m.metadata.message_type = MessageType::Response;
                m.metadata.response_code = ResponseCode::NoError;
                let name = m.queries[0].name().clone();
                m.add_answer(Record::from_rdata(
                    name,
                    300,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, 7))),
                ));
                let _ = sock.send_to(&m.to_vec().expect("answer"), peer).await;
            }
        });
        (addr, count)
    }

    #[tokio::test]
    async fn repeated_queries_are_answered_from_the_cache() {
        let (addr, count) = counting_udp_upstream().await;
        let g = group(vec![(UpstreamProto::Udp, &addr)], Duration::from_secs(1));

        let first =
            Message::from_vec(&forward(&query_for("example.com.", RecordType::A), &g).await)
                .expect("first");
        let mut again = query_for("example.com.", RecordType::A);
        again[0] = 0xAB;
        again[1] = 0xCD;
        let second = Message::from_vec(&forward(&again, &g).await).expect("second");

        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(first.answers.len(), 1);
        assert_eq!(second.metadata.id, 0xABCD);
        assert_eq!(second.answers.len(), 1);
        assert!(second.answers[0].ttl <= crate::cache::MAX_TTL);
    }

    #[tokio::test]
    async fn a_slower_dot_upstream_keeps_its_connection_after_losing_a_race() {
        use crate::upstream::tls::tests::delayed_server;
        use std::sync::atomic::Ordering;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (fast, _) = delayed_server(false, Duration::ZERO).await;
        let (slow, slow_accepts) = delayed_server(false, Duration::from_millis(150)).await;
        let dot = |addr: &str| ParsedUpstream {
            proto: UpstreamProto::Tls,
            addr: addr.to_owned(),
            server_name: Some("localhost".into()),
            tls_insecure: true,
            tls_files: Default::default(),
        };
        let g = UpstreamSet {
            upstreams: vec![dot(&fast), dot(&slow)],
            timeout: Duration::from_secs(2),
            hosts: Arc::default(),
            cache: Arc::default(),
        };

        forward(&query_for("one.example.", RecordType::A), &g).await;
        // Let the slow upstream finish its answer to the first query.
        tokio::time::sleep(Duration::from_millis(400)).await;
        forward(&query_for("two.example.", RecordType::A), &g).await;
        tokio::time::sleep(Duration::from_millis(400)).await;

        assert_eq!(slow_accepts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn happy_udp_loopback() {
        let (addr, _h) = spawn_udp_upstream(None, None, build_noerror_response).await;
        let q = build_query();
        let g = group(vec![(UpstreamProto::Udp, &addr)], Duration::from_secs(1));
        let resp = forward(&q, &g).await;
        let parsed = Message::from_vec(&resp).expect("parse resp");
        assert_eq!(parsed.id, QID);
        assert_eq!(parsed.response_code, ResponseCode::NoError);
        assert_eq!(parsed.message_type, MessageType::Response);
    }

    #[tokio::test]
    async fn first_ok_wins() {
        let slow_notify = Arc::new(Notify::new());
        let (slow_addr, _h_slow) = spawn_udp_upstream(
            Some(slow_notify.clone()),
            Some(Duration::from_millis(150)),
            build_noerror_response,
        )
        .await;
        let (fast_addr, _h_fast) = spawn_udp_upstream(None, None, build_noerror_response).await;

        let q = build_query();
        let g = group(
            vec![
                (UpstreamProto::Udp, &slow_addr),
                (UpstreamProto::Udp, &fast_addr),
            ],
            Duration::from_secs(1),
        );

        let start = std::time::Instant::now();
        let resp = forward(&q, &g).await;
        let elapsed = start.elapsed();

        let parsed = Message::from_vec(&resp).expect("parse resp");
        assert_eq!(parsed.id, QID);
        assert_eq!(parsed.response_code, ResponseCode::NoError);
        // Fast path returns well before the slow upstream's 150ms delay.
        assert!(
            elapsed < Duration::from_millis(100),
            "expected <100ms, got {elapsed:?}"
        );

        // Slow upstream must have received the query before we cancelled it.
        tokio::time::timeout(Duration::from_secs(1), slow_notify.notified())
            .await
            .expect("slow upstream should have received the query");
    }

    #[tokio::test]
    async fn all_fail_returns_servfail() {
        // Bind+drop two TCP listeners to obtain ports that will refuse
        // connections deterministically (rather than relying on random
        // ports being free).
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap().to_string();
        drop(l1);
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap().to_string();
        drop(l2);

        let q = build_query();
        let g = group(
            vec![(UpstreamProto::Tcp, &a1), (UpstreamProto::Tcp, &a2)],
            Duration::from_millis(500),
        );
        let resp = forward(&q, &g).await;
        let parsed = Message::from_vec(&resp).expect("parse servfail");
        assert_eq!(parsed.id, QID);
        assert_eq!(parsed.response_code, ResponseCode::ServFail);
        assert_eq!(parsed.message_type, MessageType::Response);
        // Question section preserved.
        assert_eq!(parsed.queries.len(), 1);
    }

    #[tokio::test]
    async fn timeout_returns_servfail() {
        // Upstream that binds but never responds — recv hangs until forwarder
        // times out.
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap().to_string();
        let _h = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let _ = sock.recv_from(&mut buf).await;
            // intentionally never reply
            std::future::pending::<()>().await;
        });

        let q = build_query();
        let g = group(
            vec![(UpstreamProto::Udp, &addr)],
            Duration::from_millis(150),
        );
        let start = std::time::Instant::now();
        let resp = forward(&q, &g).await;
        let elapsed = start.elapsed();

        let parsed = Message::from_vec(&resp).expect("parse servfail");
        assert_eq!(parsed.id, QID);
        assert_eq!(parsed.response_code, ResponseCode::ServFail);
        assert!(
            elapsed >= Duration::from_millis(140),
            "should wait for timeout, got {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn tls_upstream_connect_fails_but_udp_wins() {
        let (addr, _h) = spawn_udp_upstream(None, None, build_noerror_response).await;
        // Bind+drop a TCP listener to obtain a port that will refuse
        // connections deterministically — the TLS upstream's connect will
        // fail, the sibling UDP upstream wins.
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = l.local_addr().unwrap().to_string();
        drop(l);

        let g = group(
            vec![
                (UpstreamProto::Tls, &dead_addr),
                (UpstreamProto::Udp, &addr),
            ],
            Duration::from_secs(1),
        );
        let q = build_query();
        let resp = forward(&q, &g).await;
        let parsed = Message::from_vec(&resp).expect("parse resp");
        assert_eq!(parsed.response_code, ResponseCode::NoError);
        assert_eq!(parsed.id, QID);
    }
}
