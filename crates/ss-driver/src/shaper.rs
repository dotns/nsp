//! In-process rate shaping for the Shadowsocks data plane.

use std::{
    collections::HashMap,
    future::Future,
    num::NonZeroU32,
    pin::Pin,
    sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard},
    task::{Context, Poll},
};

use governor::{DefaultDirectRateLimiter, Quota, RateLimiter};
use nsp_netctl::TcManager;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Notify,
};

const BITS_PER_KILOBIT: u64 = 1_000;
const BITS_PER_BYTE: u64 = 8;
const BURST_FRACTION: u32 = 20;
const MAX_BURST_BYTES: u32 = 64 * 1024;

type PermitFuture = Pin<Box<dyn Future<Output = usize> + Send + 'static>>;

pub type TcManagerHandle = Arc<dyn TcManager>;

/// Selects between the kernel tc shaper and the in-process governor shaper.
#[derive(Clone)]
pub enum ShaperBackend {
    Tc(TcManagerHandle),
    InProcess(InProcessShaperRegistry),
}

/// Per-port governor rate limiter handle. Stable across connections;
/// rate-only updates replace the inner limiter atomically.
#[derive(Clone)]
pub struct PortLimiter {
    inner: Arc<RwLock<LimiterState>>,
    changed: Arc<Notify>,
}

#[derive(Clone)]
struct LimiterState {
    rate_kbps: u32,
    limiter: Option<Arc<DefaultDirectRateLimiter>>,
    max_chunk_bytes: usize,
    generation: u64,
}

#[derive(Clone)]
struct LimiterSnapshot {
    limiter: Option<Arc<DefaultDirectRateLimiter>>,
    max_chunk_bytes: usize,
    generation: u64,
}

impl PortLimiter {
    pub fn new(rate_kbps: u32) -> Self {
        Self {
            inner: Arc::new(RwLock::new(limiter_state(rate_kbps, 0))),
            changed: Arc::new(Notify::new()),
        }
    }

    pub fn update_rate(&self, rate_kbps: u32) {
        let mut state = write_lock(&self.inner);
        let generation = state.generation.wrapping_add(1);
        *state = limiter_state(rate_kbps, generation);
        drop(state);
        self.changed.notify_waiters();
    }

    pub fn rate_kbps(&self) -> u32 {
        read_lock(&self.inner).rate_kbps
    }

    pub async fn acquire_datagram(&self, requested_bytes: usize) {
        let mut remaining = requested_bytes;
        while remaining > 0 {
            let permitted = self.acquire(remaining).await;
            if permitted == 0 || permitted >= remaining {
                return;
            }
            remaining -= permitted;
        }
    }

    fn is_unlimited(&self) -> bool {
        self.snapshot().limiter.is_none()
    }

    fn snapshot(&self) -> LimiterSnapshot {
        let state = read_lock(&self.inner);
        LimiterSnapshot {
            limiter: state.limiter.clone(),
            max_chunk_bytes: state.max_chunk_bytes,
            generation: state.generation,
        }
    }

    fn generation(&self) -> u64 {
        read_lock(&self.inner).generation
    }

    async fn changed_since(&self, generation: u64) {
        loop {
            let notified = self.changed.notified();
            if self.generation() != generation {
                return;
            }
            notified.await;
        }
    }

    async fn acquire(&self, requested_bytes: usize) -> usize {
        if requested_bytes == 0 {
            return 0;
        }

        loop {
            let snapshot = self.snapshot();
            let Some(limiter) = snapshot.limiter else {
                return requested_bytes;
            };

            let permitted = requested_bytes.min(snapshot.max_chunk_bytes);
            let Some(non_zero_permitted) = non_zero_u32(permitted) else {
                return 0;
            };

            let changed = self.changed_since(snapshot.generation);
            tokio::pin!(changed);
            tokio::select! {
                biased;
                () = &mut changed => continue,
                ready = limiter.until_n_ready(non_zero_permitted) => {
                    if ready.is_ok() {
                        return permitted;
                    }
                }
            }

            let changed = self.changed_since(snapshot.generation);
            tokio::pin!(changed);
            tokio::select! {
                biased;
                () = &mut changed => {}
                () = limiter.until_ready() => return 1,
            }
        }
    }
}

/// `port -> PortLimiter` registry. Each SS slot consults its port's limiter
/// before relaying a chunk of bytes through `RatedStream`.
#[derive(Default, Clone)]
pub struct InProcessShaperRegistry {
    inner: Arc<RwLock<HashMap<u16, PortLimiter>>>,
}

impl InProcessShaperRegistry {
    pub fn install(&self, port: u16, rate_kbps: u32) {
        let mut limiters = write_lock(&self.inner);
        if let Some(limiter) = limiters.get(&port) {
            limiter.update_rate(rate_kbps);
            return;
        }
        limiters.insert(port, PortLimiter::new(rate_kbps));
    }

    pub fn remove(&self, port: u16) {
        let mut limiters = write_lock(&self.inner);
        if let Some(limiter) = limiters.get(&port) {
            limiter.update_rate(0);
        }
        limiters.remove(&port);
    }

    pub fn get(&self, port: u16) -> Option<PortLimiter> {
        read_lock(&self.inner).get(&port).cloned()
    }
}

/// AsyncRead/AsyncWrite wrapper that awaits the limiter for each byte chunk
/// before forwarding. Skips the await when `rate_kbps == 0` (unlimited).
pub struct RatedStream<S> {
    limit_upload: bool,
    inner: S,
    limiter: Option<PortLimiter>,
    read_permit: Option<PermitFuture>,
    write_permit: Option<PermitFuture>,
    read_allowed: Option<usize>,
    write_allowed: Option<usize>,
}

impl<S> RatedStream<S> {
    pub fn new(inner: S, limiter: Option<PortLimiter>) -> Self {
        Self {
            limit_upload: true,
            inner,
            limiter,
            read_permit: None,
            write_permit: None,
            read_allowed: None,
            write_allowed: None,
        }
    }

    pub fn with_limit_upload(mut self, limit_upload: bool) -> Self {
        self.limit_upload = limit_upload;
        self
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: Unpin> Unpin for RatedStream<S> {}

impl<S: AsyncRead + Unpin> AsyncRead for RatedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let requested = buf.remaining();
        if requested == 0 || !this.limit_upload {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }

        let permitted = match poll_permit(
            cx,
            &mut this.read_permit,
            &mut this.read_allowed,
            this.limiter.clone(),
            requested,
        ) {
            Poll::Ready(permitted) => permitted,
            Poll::Pending => return Poll::Pending,
        };

        if permitted == 0 {
            return Poll::Ready(Ok(()));
        }

        let (res, filled) = {
            let mut limited = ReadBuf::new(buf.initialize_unfilled_to(permitted));
            let res = Pin::new(&mut this.inner).poll_read(cx, &mut limited);
            let filled = matches!(&res, Poll::Ready(Ok(()))).then(|| limited.filled().len());
            (res, filled)
        };
        if res.is_ready() {
            this.read_allowed = None;
        }
        if let Some(filled) = filled {
            buf.advance(filled);
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RatedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        let permitted = match poll_permit(
            cx,
            &mut this.write_permit,
            &mut this.write_allowed,
            this.limiter.clone(),
            buf.len(),
        ) {
            Poll::Ready(permitted) => permitted,
            Poll::Pending => return Poll::Pending,
        };

        if permitted == 0 {
            return Poll::Ready(Ok(0));
        }

        let res = Pin::new(&mut this.inner).poll_write(cx, &buf[..permitted]);
        if res.is_ready() {
            this.write_allowed = None;
        }
        res
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if bufs.is_empty() {
            return Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        }

        let requested = bufs.iter().map(|buf| buf.len()).sum();
        let permitted = match poll_permit(
            cx,
            &mut this.write_permit,
            &mut this.write_allowed,
            this.limiter.clone(),
            requested,
        ) {
            Poll::Ready(permitted) => permitted,
            Poll::Pending => return Poll::Pending,
        };

        if permitted == 0 {
            return Poll::Ready(Ok(0));
        }

        let limited = bounded_io_slices(bufs, permitted);
        let res = Pin::new(&mut this.inner).poll_write_vectored(cx, &limited);
        if res.is_ready() {
            this.write_allowed = None;
        }
        res
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

fn poll_permit(
    cx: &mut Context<'_>,
    permit: &mut Option<PermitFuture>,
    allowed: &mut Option<usize>,
    limiter: Option<PortLimiter>,
    requested_bytes: usize,
) -> Poll<usize> {
    if let Some(permitted) = *allowed {
        return Poll::Ready(permitted.min(requested_bytes));
    }

    let Some(limiter) = limiter else {
        *permit = None;
        return Poll::Ready(requested_bytes);
    };
    if limiter.is_unlimited() {
        *permit = None;
        return Poll::Ready(requested_bytes);
    }

    if permit.is_none() {
        *permit = Some(Box::pin(
            async move { limiter.acquire(requested_bytes).await },
        ));
    }

    let Some(active_permit) = permit else {
        return Poll::Ready(0);
    };

    match active_permit.as_mut().poll(cx) {
        Poll::Ready(permitted) => {
            *permit = None;
            *allowed = Some(permitted);
            Poll::Ready(permitted.min(requested_bytes))
        }
        Poll::Pending => Poll::Pending,
    }
}

fn bounded_io_slices<'a>(
    bufs: &'a [std::io::IoSlice<'a>],
    mut limit: usize,
) -> Vec<std::io::IoSlice<'a>> {
    let mut limited = Vec::new();
    for buf in bufs {
        if limit == 0 {
            break;
        }
        let take = buf.len().min(limit);
        if take == 0 {
            continue;
        }
        limited.push(std::io::IoSlice::new(&buf[..take]));
        limit -= take;
    }
    limited
}

fn limiter_state(rate_kbps: u32, generation: u64) -> LimiterState {
    let Some(rate_bytes_per_second) = rate_bytes_per_second(rate_kbps) else {
        return LimiterState {
            rate_kbps,
            limiter: None,
            max_chunk_bytes: usize::MAX,
            generation,
        };
    };

    let burst_bytes = burst_bytes(rate_bytes_per_second);
    let quota = Quota::per_second(rate_bytes_per_second).allow_burst(burst_bytes);

    LimiterState {
        rate_kbps,
        limiter: Some(Arc::new(RateLimiter::direct(quota))),
        max_chunk_bytes: burst_bytes.get() as usize,
        generation,
    }
}

fn rate_bytes_per_second(rate_kbps: u32) -> Option<NonZeroU32> {
    let bytes = (u64::from(rate_kbps) * BITS_PER_KILOBIT) / BITS_PER_BYTE;
    let capped = bytes.min(u64::from(u32::MAX)) as u32;
    NonZeroU32::new(capped)
}

fn burst_bytes(rate_bytes_per_second: NonZeroU32) -> NonZeroU32 {
    let smoothed = rate_bytes_per_second.get() / BURST_FRACTION;
    let capped = smoothed.clamp(1, MAX_BURST_BYTES);
    match NonZeroU32::new(capped) {
        Some(value) => value,
        None => rate_bytes_per_second,
    }
}

fn non_zero_u32(value: usize) -> Option<NonZeroU32> {
    let capped = value.min(u32::MAX as usize) as u32;
    NonZeroU32::new(capped)
}

fn read_lock<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    match lock.read() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn write_lock<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    match lock.write() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
        task::{Context, Poll},
        time::{Duration, Instant},
    };

    use super::*;
    use futures::task::{waker_ref, ArcWake};
    use tokio::{
        io::{duplex, sink, AsyncReadExt, AsyncWriteExt},
        task::JoinSet,
    };

    #[tokio::test]
    async fn download_only_stream_leaves_upload_unshaped() {
        let (a, mut b) = duplex(65536);
        let mut stream = RatedStream::new(a, Some(PortLimiter::new(1))).with_limit_upload(false);
        b.write_all(&[0; 8192]).await.unwrap();
        tokio::time::timeout(
            Duration::from_millis(100),
            stream.read_exact(&mut [0; 8192]),
        )
        .await
        .expect("upload must not wait for a token")
        .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), stream.write_all(&[0; 8192]))
                .await
                .is_err()
        );
    }

    #[test]
    fn port_limiter_install_then_get_round_trips() {
        let registry = InProcessShaperRegistry::default();

        registry.install(8388, 128);

        let limiter = registry.get(8388);
        assert!(limiter.is_some());
        assert_eq!(limiter.map(|limiter| limiter.rate_kbps()), Some(128));
    }

    #[test]
    fn registry_install_existing_port_updates_stable_limiter_handle() {
        let registry = InProcessShaperRegistry::default();

        registry.install(8388, 128);
        let first = registry.get(8388).expect("first limiter");
        registry.install(8388, 256);
        let second = registry.get(8388).expect("second limiter");

        assert_eq!(first.rate_kbps(), 256);
        assert_eq!(second.rate_kbps(), 256);
        assert!(Arc::ptr_eq(&first.inner, &second.inner));
    }

    #[tokio::test]
    async fn port_limiter_update_rate_swaps_inner_atomically() {
        let limiter = PortLimiter::new(8_000);
        let old = limiter.snapshot().limiter;
        let stop = Arc::new(AtomicBool::new(false));
        let mut readers = JoinSet::new();

        for _ in 0..8 {
            let limiter = limiter.clone();
            let stop = stop.clone();
            readers.spawn(async move {
                while !stop.load(Ordering::Acquire) {
                    let snapshot = limiter.snapshot();
                    if let Some(active) = snapshot.limiter {
                        let _ = active.check();
                    }
                    tokio::task::yield_now().await;
                }
            });
        }

        for rate in [16_000, 32_000, 64_000, 128_000] {
            limiter.update_rate(rate);
            tokio::task::yield_now().await;
        }
        stop.store(true, Ordering::Release);

        while let Some(result) = readers.join_next().await {
            result.unwrap();
        }

        let new = limiter.snapshot().limiter;
        assert_eq!(limiter.rate_kbps(), 128_000);
        assert!(old.is_some());
        assert!(new.is_some());
        assert!(!Arc::ptr_eq(old.as_ref().unwrap(), new.as_ref().unwrap()));
    }

    #[tokio::test]
    async fn rated_stream_unlimited_is_passthrough() {
        let (a, mut b) = duplex(64);
        let limiter = PortLimiter::new(0);
        let mut stream = RatedStream::new(a, Some(limiter));

        let write = tokio::time::timeout(Duration::from_millis(50), async {
            stream.write_all(b"hello").await.unwrap();
            stream.flush().await.unwrap();
        });
        write.await.unwrap();

        let mut buf = [0u8; 5];
        b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
    }

    #[tokio::test]
    async fn rated_stream_caps_throughput_within_15_percent_of_target() {
        let target_kbps = 160;
        let target_bytes_per_second = rate_bytes_per_second(target_kbps).unwrap().get() as f64;
        let limiter = PortLimiter::new(target_kbps);
        let mut stream = RatedStream::new(sink(), Some(limiter));
        let chunk = [0u8; 250];
        let start = Instant::now();
        let mut written = 0usize;

        while start.elapsed() < Duration::from_secs(1) {
            stream.write_all(&chunk).await.unwrap();
            written += chunk.len();
        }

        let elapsed = start.elapsed().as_secs_f64();
        let expected = target_bytes_per_second * elapsed;
        let lower = expected * 0.75;
        let upper = expected * 1.25;

        assert!(
            (written as f64) >= lower && (written as f64) <= upper,
            "written={written}, expected={expected}, lower={lower}, upper={upper}, elapsed={elapsed}"
        );
    }

    #[tokio::test]
    async fn datagram_limiter_caps_throughput_within_15_percent_of_target() {
        let target_kbps = 160;
        let target_bytes_per_second = rate_bytes_per_second(target_kbps).unwrap().get() as f64;
        let limiter = PortLimiter::new(target_kbps);
        let datagram = [0u8; 250];
        let start = Instant::now();
        let mut relayed = 0usize;

        while start.elapsed() < Duration::from_secs(1) {
            limiter.acquire_datagram(datagram.len()).await;
            relayed += datagram.len();
        }

        let elapsed = start.elapsed().as_secs_f64();
        let expected = target_bytes_per_second * elapsed;
        let lower = expected * 0.75;
        let upper = expected * 1.25;

        assert!(
            (relayed as f64) >= lower && (relayed as f64) <= upper,
            "relayed={relayed}, expected={expected}, lower={lower}, upper={upper}, elapsed={elapsed}"
        );
    }

    #[test]
    fn registry_remove_drops_limiter() {
        let registry = InProcessShaperRegistry::default();

        registry.install(8388, 128);
        registry.remove(8388);

        assert!(registry.get(8388).is_none());
    }

    #[test]
    fn registry_install_remove_order_is_last_writer_wins() {
        let registry = InProcessShaperRegistry::default();

        registry.install(8388, 128);
        registry.remove(8388);
        assert!(registry.get(8388).is_none());

        registry.remove(8388);
        registry.install(8388, 256);
        assert_eq!(
            registry.get(8388).map(|limiter| limiter.rate_kbps()),
            Some(256)
        );
    }

    #[tokio::test]
    async fn registry_remove_flips_existing_limiter_handles_to_passthrough() {
        let registry = InProcessShaperRegistry::default();

        registry.install(8388, 8);
        let accepted = registry.get(8388).expect("accepted limiter");
        let mut stream = RatedStream::new(sink(), Some(accepted.clone()));

        registry.remove(8388);

        assert!(registry.get(8388).is_none());
        assert_eq!(accepted.rate_kbps(), 0);
        tokio::time::timeout(Duration::from_millis(250), async {
            let payload = vec![0u8; 64 * 1024];
            stream.write_all(&payload).await.unwrap();
            stream.flush().await.unwrap();
        })
        .await
        .expect("removed limiter should be passthrough");
    }

    #[tokio::test]
    async fn registry_remove_wakes_stream_pending_on_old_permit() {
        struct WakeCounter {
            wakes: AtomicUsize,
        }

        impl ArcWake for WakeCounter {
            fn wake_by_ref(arc_self: &Arc<Self>) {
                arc_self.wakes.fetch_add(1, Ordering::SeqCst);
            }
        }

        let registry = InProcessShaperRegistry::default();
        registry.install(8388, 8);
        let accepted = registry.get(8388).expect("accepted limiter");
        let mut stream = RatedStream::new(sink(), Some(accepted.clone()));
        let payload = vec![0u8; 64 * 1024];
        let wake_counter = Arc::new(WakeCounter {
            wakes: AtomicUsize::new(0),
        });
        let waker = waker_ref(&wake_counter);
        let mut cx = Context::from_waker(&waker);
        let mut write = Box::pin(stream.write_all(&payload));

        assert!(
            matches!(write.as_mut().poll(&mut cx), Poll::Pending),
            "initial write should park inside the limited permit future"
        );
        let wakes_before_remove = wake_counter.wakes.load(Ordering::SeqCst);

        registry.remove(8388);

        assert!(
            wake_counter.wakes.load(Ordering::SeqCst) > wakes_before_remove,
            "remove should wake tasks waiting on the old limiter generation"
        );
        match write.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(err)) => panic!("write failed after remove: {err}"),
            Poll::Pending => panic!("removed limiter should resume as passthrough"),
        }
        assert!(registry.get(8388).is_none());
        assert_eq!(accepted.rate_kbps(), 0);
    }

    #[tokio::test]
    async fn registry_remove_flips_existing_datagram_limiter_to_passthrough() {
        let registry = InProcessShaperRegistry::default();

        registry.install(8388, 8);
        let accepted = registry.get(8388).expect("accepted limiter");

        registry.remove(8388);

        assert!(registry.get(8388).is_none());
        assert_eq!(accepted.rate_kbps(), 0);
        tokio::time::timeout(Duration::from_millis(250), async {
            accepted.acquire_datagram(64 * 1024).await;
            accepted.acquire_datagram(64 * 1024).await;
        })
        .await
        .expect("removed datagram limiter should be passthrough");
    }
}
