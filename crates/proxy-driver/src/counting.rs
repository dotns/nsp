//! Byte-counting wrapper for the client side of an authenticated proxy
//! connection.
//!
//! [`CountingStream`] sits between the proxy listener's client socket
//! and the upstream `io::copy_bidirectional` loop. Each chunk it sees on
//! the way **in** (client -> upstream) is reported as `tx` (uploaded by
//! the user); each chunk on the way **out** (upstream -> client) is
//! reported as `rx` (downloaded by the user). The bytes are emitted
//! against per-user labelled Prometheus counters and accumulated in an
//! `Arc<TrafficCounters>` so the driver flusher can persist them to
//! `proxy_user_traffic_samples` periodically and at connection close.

use std::{
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Connection protocol label. Used both for prom labels and for routing
/// inside the driver flusher; kept short to keep cardinality tight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyKind {
    Socks5,
    Connect,
}

impl ProxyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Socks5 => "socks5",
            Self::Connect => "connect",
        }
    }
}

/// Shared chunk-level counters for one proxy connection. Owned by the
/// [`CountingStream`] adapter and read by the driver's flusher task.
#[derive(Debug, Default)]
pub struct TrafficCounters {
    /// Bytes the client received from the upstream (download).
    pub rx: AtomicU64,
    /// Bytes the client sent to the upstream (upload).
    pub tx: AtomicU64,
}

impl TrafficCounters {
    pub fn new() -> Self {
        Self::default()
    }

    /// Atomically reset both counters to zero and return the prior
    /// values. Used by the flusher to take a delta snapshot.
    pub fn take(&self) -> (u64, u64) {
        let rx = self.rx.swap(0, Ordering::AcqRel);
        let tx = self.tx.swap(0, Ordering::AcqRel);
        (rx, tx)
    }
}

/// Inner observer wired through every byte: increments the live prom
/// counters and the per-connection atomics. Cheap to clone (`Arc`).
#[derive(Clone)]
pub struct ByteObserver {
    counters: Arc<TrafficCounters>,
    user_name: Arc<str>,
    kind: ProxyKind,
}

impl ByteObserver {
    pub fn new(counters: Arc<TrafficCounters>, user_name: Arc<str>, kind: ProxyKind) -> Self {
        Self {
            counters,
            user_name,
            kind,
        }
    }

    pub fn note_rx(&self, n: u64) {
        if n == 0 {
            return;
        }
        self.counters.rx.fetch_add(n, Ordering::Relaxed);
        metrics::counter!(
            crate::METRIC_PROXY_RX_BYTES,
            "user" => self.user_name.as_ref().to_owned(),
            "kind" => self.kind.as_str(),
        )
        .increment(n);
    }

    pub fn note_tx(&self, n: u64) {
        if n == 0 {
            return;
        }
        self.counters.tx.fetch_add(n, Ordering::Relaxed);
        metrics::counter!(
            crate::METRIC_PROXY_TX_BYTES,
            "user" => self.user_name.as_ref().to_owned(),
            "kind" => self.kind.as_str(),
        )
        .increment(n);
    }
}

/// `AsyncRead + AsyncWrite` wrapper that counts every byte that crosses
/// the client socket. The wrapped stream is the **client** half of the
/// proxy: reads coming off it are the user's TX (upload), writes are
/// the user's RX (download).
#[pin_project::pin_project]
pub struct CountingStream<S> {
    #[pin]
    inner: S,
    observer: ByteObserver,
}

impl<S> CountingStream<S> {
    pub fn new(inner: S, observer: ByteObserver) -> Self {
        Self { inner, observer }
    }
}

impl<S: AsyncRead> AsyncRead for CountingStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.project();
        let filled_before = buf.filled().len();
        let res = this.inner.poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let delta = buf.filled().len().saturating_sub(filled_before) as u64;
            this.observer.note_tx(delta);
        }
        res
    }
}

impl<S: AsyncWrite> AsyncWrite for CountingStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.project();
        let res = this.inner.poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            this.observer.note_rx(*n as u64);
        }
        res
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.project().inner.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.project().inner.poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.project();
        let res = this.inner.poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = &res {
            this.observer.note_rx(*n as u64);
        }
        res
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    fn observer() -> (Arc<TrafficCounters>, ByteObserver) {
        let counters = Arc::new(TrafficCounters::new());
        let observer = ByteObserver::new(
            counters.clone(),
            Arc::<str>::from("alice"),
            ProxyKind::Socks5,
        );
        (counters, observer)
    }

    #[tokio::test]
    async fn reads_count_against_tx() {
        let (counters, obs) = observer();
        let (a, mut b) = duplex(64);
        let mut wrapped = CountingStream::new(a, obs);
        b.write_all(b"hello").await.unwrap();
        drop(b);
        let mut buf = [0u8; 16];
        let n = wrapped.read(&mut buf).await.unwrap();
        assert_eq!(n, 5);
        assert_eq!(counters.tx.load(Ordering::Acquire), 5);
        assert_eq!(counters.rx.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn writes_count_against_rx() {
        let (counters, obs) = observer();
        let (a, mut b) = duplex(64);
        let mut wrapped = CountingStream::new(a, obs);
        wrapped.write_all(b"abcdefg").await.unwrap();
        let mut buf = [0u8; 16];
        let n = b.read(&mut buf).await.unwrap();
        assert_eq!(n, 7);
        assert_eq!(counters.rx.load(Ordering::Acquire), 7);
        assert_eq!(counters.tx.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn take_returns_and_resets_atomics() {
        let counters = Arc::new(TrafficCounters::new());
        counters.rx.store(100, Ordering::Release);
        counters.tx.store(200, Ordering::Release);
        let (rx, tx) = counters.take();
        assert_eq!(rx, 100);
        assert_eq!(tx, 200);
        assert_eq!(counters.rx.load(Ordering::Acquire), 0);
        assert_eq!(counters.tx.load(Ordering::Acquire), 0);
    }
}
