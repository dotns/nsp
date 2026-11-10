//! Plain HTTP/1.1 listeners that close idle connections.
//!
//! `axum::serve` gives hyper no timer, so a connection that never sends
//! a request stays open for good. On a listener published to the
//! internet those pile up until the process, or the whole host, runs
//! out of file descriptors.

use std::time::Duration;

use axum::extract::ConnectInfo;
use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tower::ServiceExt as _;

/// How long a connection may take to send a complete request head,
/// before its first request and between keep-alive requests.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Serve `app` on `listener` until the task is aborted. Handlers can
/// extract `ConnectInfo<SocketAddr>`.
pub(crate) async fn serve(listener: TcpListener, app: Router) {
    serve_with(listener, app, HEADER_READ_TIMEOUT).await;
}

async fn serve_with(listener: TcpListener, app: Router, header_read_timeout: Duration) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(err) => {
                // As `axum::serve`: an aborted handshake is the client's
                // problem; anything else (EMFILE) gets a pause.
                if !is_connection_error(&err) {
                    tracing::error!(%err, "accept failed");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                continue;
            }
        };
        let app = app
            .clone()
            .map_request(move |mut request: axum::extract::Request<_>| {
                request.extensions_mut().insert(ConnectInfo(peer));
                request
            });
        tokio::spawn(async move {
            let connection = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(header_read_timeout)
                .serve_connection(TokioIo::new(stream), TowerToHyperService::new(app));
            if let Err(err) = connection.await {
                tracing::debug!(%peer, %err, "http connection closed");
            }
        });
    }
}

fn is_connection_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
    )
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use axum::routing::get;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;

    const TIMEOUT: Duration = Duration::from_millis(300);

    async fn start() -> SocketAddr {
        let app = Router::new().route(
            "/peer",
            get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.to_string() }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_with(listener, app, TIMEOUT));
        addr
    }

    /// Read until the server closes the connection; panics when it is
    /// still open well after the timeout. Returns what was read.
    async fn read_until_closed(stream: &mut TcpStream) -> String {
        let mut received = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            match tokio::time::timeout(TIMEOUT * 10, stream.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => return String::from_utf8_lossy(&received).into_owned(),
                Ok(Ok(n)) => received.extend_from_slice(&buf[..n]),
                Err(_) => panic!("connection still open after {:?}", TIMEOUT * 10),
            }
        }
    }

    #[tokio::test]
    async fn a_connection_that_sends_nothing_is_closed() {
        let addr = start().await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        assert_eq!(read_until_closed(&mut stream).await, "");
    }

    #[tokio::test]
    async fn a_connection_idle_after_a_response_is_closed() {
        let addr = start().await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /peer HTTP/1.1\r\nhost: x\r\n\r\n")
            .await
            .unwrap();
        let received = read_until_closed(&mut stream).await;
        assert!(received.starts_with("HTTP/1.1 200"), "{received}");
        let local = stream.local_addr().unwrap().to_string();
        assert!(received.ends_with(&local), "{received}");
    }
}
