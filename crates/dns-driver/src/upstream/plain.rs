//! Plain (UDP / TCP) upstream transport.
//!
//! No retry, no truncation handling. One try per call, wrapped in
//! `tokio::time::timeout`. The forwarder decides retry / fall-back policy.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::error::DnsError;

/// UDP buffer cap. 4 KiB comfortably fits any EDNS0 payload an operator
/// would set on a forwarding resolver; anything larger should arrive over TCP.
const UDP_RECV_CAP: usize = 4096;

/// Send `query` to `addr` over UDP and return the raw response bytes.
///
/// `addr` is in socket form (`host:port` or `[v6]:port`) — already produced
/// by the URL parser.
pub async fn query_udp(addr: &str, query: &[u8], to: Duration) -> Result<Vec<u8>, DnsError> {
    let fut = async {
        // Resolve `addr` first so we can pick a local bind in the same
        // address family. Binding `0.0.0.0:0` unconditionally fails
        // with EAFNOSUPPORT when the upstream is IPv6, which used to
        // surface to operators as "all queries time out" rather than a
        // legible error. Prefer an IPv4 candidate when both families
        // resolve so behavior matches operators' historical expectation
        // for forwarding resolvers; fall back to whatever resolved.
        let candidates: Vec<std::net::SocketAddr> = tokio::net::lookup_host(addr).await?.collect();
        let resolved = candidates
            .iter()
            .find(|a| a.is_ipv4())
            .copied()
            .or_else(|| candidates.first().copied())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    format!("no addresses resolved for {addr}"),
                )
            })?;
        let local_bind = if resolved.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let sock = UdpSocket::bind(local_bind).await?;
        sock.connect(resolved).await?;
        sock.send(query).await?;
        let mut buf = vec![0u8; UDP_RECV_CAP];
        let n = sock.recv(&mut buf).await?;
        buf.truncate(n);
        Ok::<Vec<u8>, DnsError>(buf)
    };

    match tokio::time::timeout(to, fut).await {
        Ok(res) => res,
        Err(_) => Err(DnsError::Timeout),
    }
}

/// Send `query` to `addr` over TCP (length-prefixed, RFC 1035 §4.2.2) and
/// return the raw response bytes.
pub async fn query_tcp(addr: &str, query: &[u8], to: Duration) -> Result<Vec<u8>, DnsError> {
    let len: u16 = query
        .len()
        .try_into()
        .map_err(|_| DnsError::Unsupported("dns query exceeds 65535 bytes"))?;

    let fut = async {
        let mut stream = TcpStream::connect(addr).await?;
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(query).await?;
        stream.flush().await?;

        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await?;
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        let mut buf = vec![0u8; resp_len];
        stream.read_exact(&mut buf).await?;
        Ok::<Vec<u8>, DnsError>(buf)
    };

    match tokio::time::timeout(to, fut).await {
        Ok(res) => res,
        Err(_) => Err(DnsError::Timeout),
    }
}
