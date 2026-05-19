//! Concurrent fan-out forwarder.
//!
//! Sends the client query to every upstream in an [`UpstreamSet`] in
//! parallel and returns the first response whose RCODE is NOERROR or
//! NXDOMAIN. SERVFAIL / errors are treated as failure for the race.
//! If every upstream fails, or the wall-clock timeout elapses first,
//! a SERVFAIL is synthesised with the original query's ID and Question
//! section preserved.

use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use tokio::task::JoinSet;
use tracing::debug;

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
}

/// Race `query` against every upstream and return the response bytes.
///
/// Always returns *some* bytes — on full failure / timeout, a synthesised
/// SERVFAIL with the original query's ID, RD bit, and Question section.
pub async fn forward(query: &[u8], group: &UpstreamSet) -> Vec<u8> {
    let mut tasks: JoinSet<Result<Vec<u8>, DnsError>> = JoinSet::new();
    for up in &group.upstreams {
        let addr = up.addr.clone();
        let proto = up.proto;
        let server_name = up.server_name.clone();
        let tls_insecure = up.tls_insecure;
        let to = group.timeout;
        let q = query.to_vec();
        tasks.spawn(async move {
            match proto {
                UpstreamProto::Udp => plain::query_udp(&addr, &q, to).await,
                UpstreamProto::Tcp => plain::query_tcp(&addr, &q, to).await,
                UpstreamProto::Tls => {
                    tls::query_dot(&addr, server_name.as_deref(), tls_insecure, &q, to).await
                }
            }
        });
    }

    let race = async {
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok(Ok(bytes)) if response_is_acceptable(&bytes) => return Some(bytes),
                Ok(Ok(_)) => debug!("upstream returned non-acceptable rcode; waiting for siblings"),
                Ok(Err(e)) => debug!("upstream failed: {e}"),
                Err(e) => debug!("upstream task join error: {e}"),
            }
        }
        None
    };

    match tokio::time::timeout(group.timeout, race).await {
        Ok(Some(bytes)) => {
            // Drop the JoinSet to abort any in-flight sibling tasks.
            drop(tasks);
            bytes
        }
        Ok(None) | Err(_) => synthesize_servfail(query),
    }
}

fn response_is_acceptable(bytes: &[u8]) -> bool {
    match Message::from_vec(bytes) {
        Ok(m) => matches!(
            m.response_code(),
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
        msg.set_message_type(MessageType::Response)
            .set_op_code(OpCode::Query)
            .set_recursion_available(true)
            .set_response_code(ResponseCode::ServFail);
        // SERVFAIL carries only the Question section.
        msg.take_answers();
        msg.take_name_servers();
        msg.take_additionals();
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
        let mut q = Message::new();
        q.set_id(QID)
            .set_message_type(MessageType::Query)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true);
        let name = Name::from_ascii("example.com.").expect("name");
        q.add_query(Query::query(name, RecordType::A));
        q.to_vec().expect("serialize query")
    }

    fn build_noerror_response(query: &[u8]) -> Vec<u8> {
        let mut m = Message::from_vec(query).expect("parse query");
        m.set_message_type(MessageType::Response)
            .set_recursion_available(true)
            .set_response_code(ResponseCode::NoError);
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
                })
                .collect(),
            timeout,
        }
    }

    #[tokio::test]
    async fn happy_udp_loopback() {
        let (addr, _h) = spawn_udp_upstream(None, None, build_noerror_response).await;
        let q = build_query();
        let g = group(vec![(UpstreamProto::Udp, &addr)], Duration::from_secs(1));
        let resp = forward(&q, &g).await;
        let parsed = Message::from_vec(&resp).expect("parse resp");
        assert_eq!(parsed.id(), QID);
        assert_eq!(parsed.response_code(), ResponseCode::NoError);
        assert_eq!(parsed.message_type(), MessageType::Response);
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
        assert_eq!(parsed.id(), QID);
        assert_eq!(parsed.response_code(), ResponseCode::NoError);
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
        assert_eq!(parsed.id(), QID);
        assert_eq!(parsed.response_code(), ResponseCode::ServFail);
        assert_eq!(parsed.message_type(), MessageType::Response);
        // Question section preserved.
        assert_eq!(parsed.queries().len(), 1);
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
        assert_eq!(parsed.id(), QID);
        assert_eq!(parsed.response_code(), ResponseCode::ServFail);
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
        assert_eq!(parsed.response_code(), ResponseCode::NoError);
        assert_eq!(parsed.id(), QID);
    }
}
