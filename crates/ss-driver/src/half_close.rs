//! Bound the half-closed phase of a TCP relay.
//!
//! A relay that sees EOF from one side shuts down its write half towards
//! the other and keeps reading from it until that side closes too. A
//! target that acknowledges the FIN but never closes keeps the relay, and
//! both sockets, forever: the kernel times out FIN-WAIT-2 only for
//! sockets no process holds. [`HalfCloseIdle`] ends the remaining
//! direction once it has carried nothing for a while.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use std::future::Future;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{sleep, Instant, Sleep};

/// How long the side still sending may stay silent after the relay shut
/// down its write half: Linux's default for orphaned FIN-WAIT-2 sockets.
pub(crate) const HALF_CLOSED_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// A relay endpoint whose reads fail with [`io::ErrorKind::TimedOut`]
/// once it has been shut down for writing and then delivers nothing for
/// `idle`. Before the shutdown it behaves exactly like `inner`.
pub(crate) struct HalfCloseIdle<S> {
    inner: S,
    idle: Duration,
    /// Armed by a completed shutdown; pushed back by every read that
    /// delivers data.
    deadline: Option<Pin<Box<Sleep>>>,
}

impl<S> HalfCloseIdle<S> {
    pub(crate) fn new(inner: S, idle: Duration) -> Self {
        Self {
            inner,
            idle,
            deadline: None,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HalfCloseIdle<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let filled = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(result) => {
                if let Some(deadline) = &mut this.deadline {
                    if buf.filled().len() > filled {
                        deadline.as_mut().reset(Instant::now() + this.idle);
                    }
                }
                Poll::Ready(result)
            }
            Poll::Pending => {
                let expired = match &mut this.deadline {
                    Some(deadline) => deadline.as_mut().poll(cx).is_ready(),
                    None => false,
                };
                if expired {
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "half-closed relay idle",
                    )))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HalfCloseIdle<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let result = Pin::new(&mut this.inner).poll_shutdown(cx);
        if let Poll::Ready(Ok(())) = result {
            if this.deadline.is_none() {
                this.deadline = Some(Box::pin(sleep(this.idle)));
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use shadowsocks_service::shadowsocks::crypto::CipherKind;
    use shadowsocks_service::shadowsocks::relay::tcprelay::utils::copy_encrypted_bidirectional;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    use super::*;

    const IDLE: Duration = Duration::from_secs(60);

    /// Relay a client and a target through `copy_encrypted_bidirectional`
    /// as `MarkedTcpServerClient::relay` does.
    fn relay(
        client: tokio::io::DuplexStream,
        target: tokio::io::DuplexStream,
    ) -> tokio::task::JoinHandle<io::Result<(u64, u64)>> {
        tokio::spawn(async move {
            let mut client = HalfCloseIdle::new(client, IDLE);
            let mut target = HalfCloseIdle::new(target, IDLE);
            copy_encrypted_bidirectional(CipherKind::NONE, &mut client, &mut target).await
        })
    }

    #[tokio::test(start_paused = true)]
    async fn a_target_that_never_closes_after_the_client_left_ends_the_relay() {
        let (mut client, relay_client) = duplex(1024);
        let (relay_target, mut target) = duplex(1024);
        let relay = relay(relay_client, relay_target);

        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        let mut request = [0u8; 7];
        target.read_exact(&mut request).await.unwrap();
        // The relay passed the client's FIN on; the target never answers it.
        assert_eq!(target.read(&mut [0u8; 1]).await.unwrap(), 0);

        tokio::time::sleep(IDLE + Duration::from_secs(1)).await;
        assert!(
            relay.is_finished(),
            "the relay outlived the half-closed idle timeout"
        );
        let err = relay.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test(start_paused = true)]
    async fn a_half_closed_relay_runs_while_the_target_keeps_sending() {
        let (mut client, relay_client) = duplex(1024);
        let (relay_target, mut target) = duplex(1024);
        let relay = relay(relay_client, relay_target);

        client.shutdown().await.unwrap();
        assert_eq!(target.read(&mut [0u8; 1]).await.unwrap(), 0);
        for _ in 0..5 {
            tokio::time::sleep(IDLE - Duration::from_secs(1)).await;
            target.write_all(b"chunk").await.unwrap();
            let mut chunk = [0u8; 5];
            client.read_exact(&mut chunk).await.unwrap();
        }
        assert!(!relay.is_finished());

        target.shutdown().await.unwrap();
        assert_eq!(client.read(&mut [0u8; 1]).await.unwrap(), 0);
        assert_eq!(relay.await.unwrap().unwrap(), (0, 25));
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_relay_with_both_halves_open_is_kept() {
        let (_client, relay_client) = duplex(1024);
        let (relay_target, _target) = duplex(1024);
        let relay = relay(relay_client, relay_target);

        tokio::time::sleep(Duration::from_secs(3600)).await;
        assert!(!relay.is_finished());
        relay.abort();
    }
}
