//! Byte-counting helpers for the Shadowsocks 2022 data plane.
//!
//! # Wiring strategy — Path B (replicate `run_server`)
//!
//! `shadowsocks-service` does not expose a per-user byte hook on its
//! TCP/UDP relay path: routing (AEAD-2022 EIH identity-hash lookup
//! against [`ServerUserManager`]) and chunk decryption both live inside
//! the relay, and the upstream `run_server` entry point only returns
//! after the server exits — there is no boundary at which nsp can
//! inject a custom AsyncRead / AsyncWrite wrapper without forking the
//! crate. Vendoring `shadowsocks-rust` was rejected.
//!
//! Two paths were available for capturing the byte counts:
//!
//! * **Path A** — keep [`shadowsocks_service::run_server`] and obtain
//!   `FlowStat` through a side channel. There is no such side channel
//!   in 1.24: `ServiceContext` is constructed inside `ServerBuilder` and
//!   `run_server` consumes the config without returning a handle.
//!
//! * **Path B** *(chosen)* — drive the server through
//!   [`ServerBuilder`] so we can call `builder.flow_stat()` before
//!   `build()`. The previous attempt (commit `e6f1493`, cherry-pick
//!   `c99217e`) tried this but constructed the `ServerConfig` directly
//!   and skipped the small per-instance config glue
//!   `shadowsocks_service::server::run` applies, which broke EIH for
//!   multi-user. v2 keeps the original
//!   `SsServiceConfig` + `ServerInstanceConfig` wrapper from the
//!   `run_server` code path and consumes it via a thin
//!   reimplementation of upstream's `run` for the single-server case;
//!   the user manager travels with `inst.config` unmodified, so EIH
//!   keeps working.
//!
//! The flusher polls the captured global `FlowStat` at the driver flush
//! cadence and attributes deltas through the per-user counter and DB
//! repo. When exactly one user is enabled every delta is attributed to
//! that user; with zero users we drop the delta; with two or more we
//! drop and log because the global counter has no per-user
//! attribution. The watermark advances on every poll either way, so a
//! transient multi-user period does not produce one giant attribution
//! when the set collapses back to a single user.
//!
//! [`CountingStream`] is scaffolding shared with `proxy-driver::counting`
//! for a future per-connection wrapper; it is unused on the SS data
//! path today.
//!
//! [`ServerUserManager`]: shadowsocks_service::shadowsocks::config::ServerUserManager

use std::{
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Shared chunk-level counters for one SS connection. Owned by the
/// driver flusher; mirrors `nsp_proxy_driver::counting::TrafficCounters`.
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

/// Per-user byte observer. Used by the SS driver flusher to attribute a
/// global-FlowStat delta to a known SS-enabled user: each `note_rx` /
/// `note_tx` call bumps the in-memory atomics AND emits a per-user,
/// per-port prom counter under the `nsp_ss_{rx,tx}_bytes_total` series.
#[derive(Clone)]
pub struct ByteObserver {
    counters: Arc<TrafficCounters>,
    user_name: Arc<str>,
    port: u16,
}

impl ByteObserver {
    pub fn new(counters: Arc<TrafficCounters>, user_name: Arc<str>, port: u16) -> Self {
        Self {
            counters,
            user_name,
            port,
        }
    }

    pub fn note_rx(&self, n: u64) {
        if n == 0 {
            return;
        }
        self.counters.rx.fetch_add(n, Ordering::Relaxed);
        let labels = [
            ("user", self.user_name.as_ref().to_owned()),
            ("port", self.port.to_string()),
        ];
        metrics::counter!(crate::METRIC_SS_RX_BYTES, &labels,).increment(n);
    }

    pub fn note_tx(&self, n: u64) {
        if n == 0 {
            return;
        }
        self.counters.tx.fetch_add(n, Ordering::Relaxed);
        let labels = [
            ("user", self.user_name.as_ref().to_owned()),
            ("port", self.port.to_string()),
        ];
        metrics::counter!(crate::METRIC_SS_TX_BYTES, &labels,).increment(n);
    }
}

/// `AsyncRead + AsyncWrite` wrapper that counts every byte that crosses
/// the wrapped stream. Reads count toward `tx` (client upload); writes
/// count toward `rx` (client download). Mirrors the proxy half so a
/// future front-the-listener implementation can drop this in without
/// reshaping callers.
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
        let observer = ByteObserver::new(counters.clone(), Arc::<str>::from("alice"), 4433);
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
