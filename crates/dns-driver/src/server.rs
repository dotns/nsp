//! UDP + TCP listeners for the forwarding resolver.
//!
//! [`ServerListener::spawn`] returns one tokio task per transport. The
//! caller (driver lifecycle wiring, P6) owns the [`JoinHandle`]s and can
//! abort them to shut a listener down. Per-query work is bounded by a
//! shared [`Semaphore`] on the UDP path to prevent unbounded fan-out;
//! TCP relies on accept-loop backpressure.
//!
//! P8 introduced [`UpstreamSlot`]: each listener holds an
//! `Arc<ArcSwap<UpstreamSet>>` rather than a fixed `Arc<UpstreamSet>`,
//! so a `DnsDriver::apply` call can swap the upstream group atomically
//! without rebinding the socket. A query that has already dereferenced
//! the slot keeps its captured snapshot (snapshot-on-spawn, matching
//! the forwarder's race semantics); queries arriving after the swap
//! see the new set on the next `recv_from` / `accept`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::error::DnsError;
use crate::forwarder::{forward, UpstreamSet};

/// UDP per-query in-flight cap. Roughly tracks the original BIND
/// `recursive-clients` default; trades memory ceiling for tail latency.
const UDP_INFLIGHT_CAP: usize = 1024;

/// TCP in-flight connection cap per listener. Mirrors the UDP shape:
/// once exceeded, new accepts are rejected (the conn is closed) rather
/// than queued, so a slow-loris flood can't grow tokio tasks + file
/// descriptors without bound.
const TCP_CONN_CAP: usize = 256;

/// Per-read/write deadline on TCP connections. A peer that opens a
/// connection and then goes silent (or trickles bytes below the
/// length-prefix threshold) is closed at this bound rather than holding
/// a task + fd forever. Generous enough that healthy clients on slow
/// links still complete their queries.
const TCP_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Max DNS message size over TCP (RFC 1035 §4.2.2 length prefix is u16).
const TCP_MSG_CAP: usize = u16::MAX as usize;

/// Hot-swappable upstream set shared by the UDP + TCP listener loops on
/// one bind. Cloning is cheap (`Arc::clone`); a writer publishes a new
/// set with [`UpstreamSlot::store`].
pub type UpstreamSlot = Arc<ArcSwap<UpstreamSet>>;

/// Spec for a `(udp, tcp)` listener pair on a single socket address that
/// forwards through a shared, hot-swappable [`UpstreamSet`].
pub struct ServerListener {
    pub bind: SocketAddr,
    pub group: UpstreamSlot,
}

/// Actual socket addresses owned by a live listener pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListenerAddresses {
    pub udp: SocketAddr,
    pub tcp: SocketAddr,
}

/// Bound addresses and lifecycle handles returned after both sockets bind.
pub struct SpawnedListener {
    pub addresses: ListenerAddresses,
    pub udp_handle: JoinHandle<()>,
    pub tcp_handle: JoinHandle<()>,
}

impl ServerListener {
    /// Bind UDP + TCP sockets on `self.bind`, then spawn one task per
    /// transport. Bind happens synchronously so a port-in-use / EACCES
    /// failure surfaces to the caller instead of disappearing inside a
    /// spawned task — [`DnsDriver::apply`](crate::DnsDriver::apply)
    /// relies on this to roll back partial spawns and propagate the
    /// underlying [`std::io::Error`].
    ///
    /// Port zero is selected independently by each transport. On success,
    /// returns both actual addresses and task handles. If TCP bind fails
    /// after UDP bind succeeded the UDP socket is dropped (closing the
    /// port) before the error is returned — no orphaned listener tasks
    /// are spawned.
    pub async fn spawn(self) -> Result<SpawnedListener, DnsError> {
        let ServerListener { bind, group } = self;
        let udp_sock = Arc::new(UdpSocket::bind(bind).await?);
        let tcp_listener = match TcpListener::bind(bind).await {
            Ok(l) => l,
            Err(e) => {
                // Drop the UDP socket explicitly so the port is released
                // before we return; otherwise the retry the caller does
                // would race the kernel's socket teardown.
                drop(udp_sock);
                return Err(DnsError::Io(e));
            }
        };
        let addresses = ListenerAddresses {
            udp: udp_sock.local_addr()?,
            tcp: tcp_listener.local_addr()?,
        };
        let udp = tokio::spawn(run_udp(udp_sock, group.clone()));
        let tcp = tokio::spawn(run_tcp(tcp_listener, group));
        Ok(SpawnedListener {
            addresses,
            udp_handle: udp,
            tcp_handle: tcp,
        })
    }
}

async fn run_udp(sock: Arc<UdpSocket>, slot: UpstreamSlot) {
    let sem = Arc::new(Semaphore::new(UDP_INFLIGHT_CAP));

    let mut buf = vec![0u8; 4096];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                warn!("dns udp recv_from failed: {e}");
                continue;
            }
        };
        let permit = match sem.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                debug!("dns udp inflight cap reached; dropping query from {peer}");
                continue;
            }
        };
        let query = buf[..n].to_vec();
        let sock = sock.clone();
        // Snapshot the live upstream set for this query. A concurrent
        // apply() swap publishes a new Arc; queries already in flight
        // keep the previous one (intentional — matches forwarder's
        // snapshot-on-spawn race semantics).
        let group = slot.load_full();
        tokio::spawn(async move {
            let resp = forward(&query, &group).await;
            if let Err(e) = sock.send_to(&resp, peer).await {
                warn!("dns udp send_to {peer} failed: {e}");
            }
            drop(permit);
        });
    }
}

async fn run_tcp(listener: TcpListener, slot: UpstreamSlot) {
    let sem = Arc::new(Semaphore::new(TCP_CONN_CAP));

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                warn!("dns tcp accept failed: {e}");
                continue;
            }
        };
        // Bound in-flight connections per listener. `try_acquire_owned`
        // is non-blocking — a flood gets dropped at accept instead of
        // queuing up tokio tasks behind a full semaphore.
        let permit = match sem.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                warn!("dns tcp inflight cap reached; dropping conn from {peer}");
                drop(stream);
                continue;
            }
        };
        // Snapshot per-connection. Same rationale as the UDP path.
        let group = slot.load_full();
        tokio::spawn(async move {
            if let Err(e) = handle_tcp_conn(stream, group).await {
                debug!("dns tcp conn from {peer} ended: {e}");
            }
            drop(permit);
        });
    }
}

async fn handle_tcp_conn(
    mut stream: tokio::net::TcpStream,
    group: Arc<UpstreamSet>,
) -> std::io::Result<()> {
    loop {
        let mut len_buf = [0u8; 2];
        // Every read/write is bounded by TCP_IO_TIMEOUT so a peer that
        // opens a connection and then trickles or stalls bytes cannot
        // hold a task + fd indefinitely. Timeout is treated as a clean
        // close: the per-conn task returns Ok and the caller logs it
        // at debug. The first read is the same — a peer that opens the
        // socket and then never sends the length prefix is closed too.
        let first_read =
            tokio::time::timeout(TCP_IO_TIMEOUT, stream.read_exact(&mut len_buf)).await;
        match first_read {
            Ok(Ok(_)) => {}
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(Err(e)) => return Err(e),
            Err(_) => return Ok(()),
        }
        let qlen = u16::from_be_bytes(len_buf) as usize;
        if qlen == 0 || qlen > TCP_MSG_CAP {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid dns tcp length prefix",
            ));
        }
        let mut query = vec![0u8; qlen];
        match tokio::time::timeout(TCP_IO_TIMEOUT, stream.read_exact(&mut query)).await {
            Ok(res) => {
                res?;
            }
            Err(_) => return Ok(()),
        }

        let resp = forward(&query, &group).await;
        let rlen: u16 = resp.len().try_into().map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "response too large")
        })?;
        match tokio::time::timeout(TCP_IO_TIMEOUT, stream.write_all(&rlen.to_be_bytes())).await {
            Ok(res) => res?,
            Err(_) => return Ok(()),
        }
        match tokio::time::timeout(TCP_IO_TIMEOUT, stream.write_all(&resp)).await {
            Ok(res) => res?,
            Err(_) => return Ok(()),
        }
        match tokio::time::timeout(TCP_IO_TIMEOUT, stream.flush()).await {
            Ok(res) => res?,
            Err(_) => return Ok(()),
        }
    }
}
