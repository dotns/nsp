//! CN CIDR source fetching and parsing for split-tunnel routing.

use std::{
    net::{Ipv4Addr, SocketAddr},
    os::fd::AsFd,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use http_body_util::{BodyExt, Empty};
use hyper::{body::Bytes, client::conn::http1, Request, Uri};
use hyper_util::rt::TokioIo;
use ipnetwork::Ipv4Network;
use tokio::{
    fs,
    io::AsyncWriteExt,
    net::TcpSocket,
    time::{timeout, timeout_at, Instant},
};
use tokio_rustls::{rustls, TlsConnector};

use crate::marker::{apply_so_mark, IpSetBackedMarker};

/// APNIC delegated-stats URL. Override for testing only.
pub const APNIC_DELEGATED_URL: &str = "https://ftp.apnic.net/stats/apnic/delegated-apnic-latest";
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// One resolved source snapshot. Returned by `SourceFetcher::fetch`.
#[derive(Debug, Clone)]
pub struct SourceSnapshot {
    /// Sorted, deduplicated /v4 CIDRs.
    pub cidrs: Vec<Ipv4Network>,
    /// 'blake3:<hex>' content hash over the canonical sort. Stable across
    /// fetches with identical input.
    pub content_hash: String,
    /// Wall-clock timestamp when the snapshot was completed (epoch seconds).
    pub fetched_at: i64,
}

#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    #[error("http request failed: {0}")]
    Http(String),
    #[error("file read failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("parse error at line {line}: {reason}")]
    Parse { line: usize, reason: String },
    #[error("no CN entries found in delegated stats")]
    EmptyResult,
}

/// Lazy source description. Built from `SplitTunnelSource` (config enum in P2).
#[derive(Debug, Clone)]
pub enum Source {
    /// Fetch APNIC delegated stats and parse cc=CN, type=ipv4.
    ApnicLatest,
    /// Read a local file. Format auto-detected: APNIC line format OR one-CIDR-per-line.
    File(PathBuf),
}

#[async_trait]
pub trait SourceFetcher: Send + Sync {
    async fn fetch(&self, source: &Source) -> Result<SourceSnapshot, SourceError>;
}

/// Production source fetcher backed by Hyper and tokio fs.
#[derive(Debug, Clone, Default)]
pub struct DefaultSourceFetcher {
    marker: Option<Arc<IpSetBackedMarker>>,
}

impl DefaultSourceFetcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn with_marker(marker: Arc<IpSetBackedMarker>) -> Self {
        Self {
            marker: Some(marker),
        }
    }

    fn socket_for(
        &self,
        addr: SocketAddr,
        hook: impl FnOnce(&TcpSocket, Option<u32>) -> std::io::Result<()>,
    ) -> std::io::Result<TcpSocket> {
        let socket = if addr.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        let mark = self
            .marker
            .as_ref()
            .and_then(|marker| marker.source_mark_for(addr.ip()));
        hook(&socket, mark)?;
        Ok(socket)
    }

    async fn fetch_url(&self, url: &str) -> Result<String, SourceError> {
        timeout(HTTP_REQUEST_TIMEOUT, async {
            let uri: Uri = url.parse().map_err(http_error)?;
            let host = uri.host().ok_or_else(|| http_error("missing URL host"))?;
            let tls = match uri.scheme_str() {
                Some("https") => true,
                Some("http") => false,
                _ => return Err(http_error("unsupported URL scheme")),
            };
            let deadline = Instant::now() + HTTP_CONNECT_TIMEOUT;
            let stream = timeout_at(deadline, async {
                let addresses = tokio::net::lookup_host((
                    host,
                    uri.port_u16().unwrap_or(if tls { 443 } else { 80 }),
                ))
                .await?;
                let mut last_error = std::io::Error::other("no addresses resolved");
                for addr in addresses {
                    let socket = self.socket_for(addr, |socket, mark| {
                        if let Some(mark) = mark {
                            apply_so_mark(socket.as_fd(), mark)?;
                        }
                        Ok(())
                    })?;
                    match socket.connect(addr).await {
                        Ok(stream) => return Ok(stream),
                        Err(err) => last_error = err,
                    }
                }
                Err(last_error)
            })
            .await
            .map_err(http_error)??;
            if tls {
                let mut roots = rustls::RootCertStore::empty();
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                let config = rustls::ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                let connector = TlsConnector::from(Arc::new(config));
                let name =
                    rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(http_error)?;
                let stream = timeout_at(deadline, connector.connect(name, stream))
                    .await
                    .map_err(http_error)??;
                request_body(stream, &uri).await
            } else {
                request_body(stream, &uri).await
            }
        })
        .await
        .map_err(http_error)?
    }
}

async fn request_body(
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    uri: &Uri,
) -> Result<String, SourceError> {
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(http_error)?;
    let request = Request::builder()
        .uri(uri.path_and_query().map_or("/", |path| path.as_str()))
        .header(
            "Host",
            uri.authority()
                .ok_or_else(|| http_error("missing authority"))?
                .as_str(),
        )
        .header("Connection", "close")
        .body(Empty::<Bytes>::new())
        .map_err(http_error)?;
    let response = async {
        let response = sender.send_request(request).await.map_err(http_error)?;
        // APNIC serves 200 directly; redirects are intentionally not followed.
        if !response.status().is_success() {
            return Err(http_error(format!("HTTP status {}", response.status())));
        }
        let body = response
            .into_body()
            .collect()
            .await
            .map_err(http_error)?
            .to_bytes();
        String::from_utf8(body.to_vec()).map_err(http_error)
    };
    tokio::pin!(response);
    tokio::select! {
        result = &mut response => result,
        result = connection => {
            result.map_err(http_error)?;
            response.await
        }
    }
}

#[async_trait]
impl SourceFetcher for DefaultSourceFetcher {
    async fn fetch(&self, source: &Source) -> Result<SourceSnapshot, SourceError> {
        let cidrs = match source {
            Source::ApnicLatest => {
                tracing::debug!(
                    target: "nsp::split::source",
                    url = APNIC_DELEGATED_URL,
                    "fetching APNIC delegated stats"
                );
                let body = self.fetch_url(APNIC_DELEGATED_URL).await?;
                parse_apnic_delegated(&body)?
            }
            Source::File(path) => {
                tracing::debug!(
                    target: "nsp::split::source",
                    path = %path.display(),
                    "reading split source file"
                );
                let body = read_file(path).await?;
                parse_file_source(&body)?
            }
        };

        snapshot_from_cidrs(cidrs)
    }
}

async fn read_file(path: &Path) -> Result<String, SourceError> {
    fs::read_to_string(path).await.map_err(SourceError::Io)
}

fn http_error(err: impl std::fmt::Display) -> SourceError {
    SourceError::Http(err.to_string())
}

fn parse_apnic_delegated(input: &str) -> Result<Vec<Ipv4Network>, SourceError> {
    let mut cidrs = Vec::new();
    for (idx, raw_line) in input.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if should_skip_apnic_line(line) {
            continue;
        }

        let fields: Vec<&str> = line.split('|').map(str::trim).collect();
        if fields.len() != 7 {
            return Err(parse_error(line_no, "expected 7 pipe-separated fields"));
        }

        if fields[0] != "apnic" || fields[1] != "CN" || fields[2] != "ipv4" {
            continue;
        }

        let start = fields[3].parse::<Ipv4Addr>().map_err(|err| {
            parse_error(
                line_no,
                format!("invalid IPv4 start address `{}`: {err}", fields[3]),
            )
        })?;
        let count = fields[4].parse::<u64>().map_err(|err| {
            parse_error(
                line_no,
                format!("invalid IPv4 address count `{}`: {err}", fields[4]),
            )
        })?;

        cidrs.extend(range_to_cidrs(start, count, line_no)?);
    }

    finalize_cidrs(cidrs)
}

fn parse_file_source(input: &str) -> Result<Vec<Ipv4Network>, SourceError> {
    if input
        .lines()
        .map(str::trim)
        .find(|line| !should_skip_apnic_line(line))
        .is_some_and(|line| line.starts_with("apnic|"))
    {
        return parse_apnic_delegated(input);
    }

    let mut cidrs = Vec::new();
    for (idx, raw_line) in input.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let cidr = line
            .parse::<Ipv4Network>()
            .map_err(|err| parse_error(line_no, format!("invalid IPv4 CIDR `{line}`: {err}")))?;
        cidrs.push(canonical_cidr(cidr)?);
    }

    finalize_cidrs(cidrs)
}

fn should_skip_apnic_line(line: &str) -> bool {
    // Comments, the version line (starts with the format version) and the
    // six-field summary lines (`registry|*|type|*|count|summary`).
    line.is_empty()
        || line.starts_with('#')
        || line.chars().next().is_some_and(|ch| ch.is_ascii_digit())
        || line.ends_with("|summary")
}

fn range_to_cidrs(
    start: Ipv4Addr,
    count: u64,
    line: usize,
) -> Result<Vec<Ipv4Network>, SourceError> {
    if count == 0 {
        return Err(parse_error(line, "IPv4 address count must be non-zero"));
    }

    let start = u32::from(start) as u64;
    let ipv4_space = 1u64 << 32;
    if start.checked_add(count).is_none_or(|end| end > ipv4_space) {
        return Err(parse_error(line, "IPv4 range exceeds address space"));
    }

    let mut cidrs = Vec::new();
    let mut current = start;
    let mut remaining = count;
    while remaining > 0 {
        let alignment_size = max_aligned_block_size(current);
        let remaining_size = highest_power_of_two(remaining);
        let block_size = alignment_size.min(remaining_size);
        let prefix = 32 - block_size.trailing_zeros() as u8;
        let network = Ipv4Addr::from(current as u32);
        let cidr = Ipv4Network::new(network, prefix)
            .map_err(|err| parse_error(line, format!("invalid IPv4 range block: {err}")))?;
        cidrs.push(cidr);
        current += block_size;
        remaining -= block_size;
    }

    Ok(cidrs)
}

fn max_aligned_block_size(current: u64) -> u64 {
    if current == 0 {
        1u64 << 32
    } else {
        1u64 << (current as u32).trailing_zeros()
    }
}

fn highest_power_of_two(value: u64) -> u64 {
    1u64 << (u64::BITS - 1 - value.leading_zeros())
}

fn finalize_cidrs(mut cidrs: Vec<Ipv4Network>) -> Result<Vec<Ipv4Network>, SourceError> {
    for cidr in &mut cidrs {
        *cidr = canonical_cidr(*cidr)?;
    }
    cidrs.sort_by_key(|cidr| cidr_sort_key(*cidr));
    cidrs.dedup_by_key(|cidr| (cidr.network(), cidr.prefix()));

    if cidrs.is_empty() {
        return Err(SourceError::EmptyResult);
    }

    Ok(cidrs)
}

fn canonical_cidr(cidr: Ipv4Network) -> Result<Ipv4Network, SourceError> {
    Ipv4Network::new(cidr.network(), cidr.prefix()).map_err(|err| SourceError::Parse {
        line: 0,
        reason: format!("invalid IPv4 CIDR `{cidr}`: {err}"),
    })
}

fn cidr_sort_key(cidr: Ipv4Network) -> (u32, u8) {
    (u32::from(cidr.network()), cidr.prefix())
}

fn snapshot_from_cidrs(cidrs: Vec<Ipv4Network>) -> Result<SourceSnapshot, SourceError> {
    let cidrs = finalize_cidrs(cidrs)?;
    let serialized = serialize_cidrs(&cidrs);
    let content_hash = format!("blake3:{}", blake3::hash(serialized.as_bytes()).to_hex());
    Ok(SourceSnapshot {
        cidrs,
        content_hash,
        fetched_at: epoch_seconds(),
    })
}

fn serialize_cidrs(cidrs: &[Ipv4Network]) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    for cidr in cidrs {
        let _ = writeln!(out, "{}/{}", cidr.network(), cidr.prefix());
    }
    out
}

pub(crate) async fn write_cache(path: &Path, snapshot: &SourceSnapshot) -> Result<(), SourceError> {
    let parent = path
        .parent()
        .ok_or_else(|| parse_error(0, "cache path has no parent"))?;
    fs::create_dir_all(parent).await?;
    let temporary = path.with_extension("tmp");
    let mut file = fs::File::create(&temporary).await?;
    let body = format!(
        "# fetched_at={} content_hash={}\n{}",
        snapshot.fetched_at,
        snapshot.content_hash,
        serialize_cidrs(&snapshot.cidrs)
    );
    file.write_all(body.as_bytes()).await?;
    file.flush().await?;
    file.sync_all().await?;
    fs::rename(&temporary, path).await?;
    fs::File::open(parent).await?.sync_all().await?;
    Ok(())
}

pub(crate) async fn read_cache(path: &Path) -> Result<SourceSnapshot, SourceError> {
    let body = read_file(path).await?;
    let (header, cidrs) = body
        .split_once('\n')
        .ok_or_else(|| parse_error(1, "missing cache header"))?;
    let (fetched_at, hash) = header
        .strip_prefix("# fetched_at=")
        .and_then(|header| header.split_once(" content_hash="))
        .ok_or_else(|| parse_error(1, "invalid cache header"))?;
    let fetched_at = fetched_at
        .parse::<i64>()
        .ok()
        .filter(|value| *value >= 0)
        .ok_or_else(|| parse_error(1, "invalid fetched_at"))?;
    let mut snapshot = snapshot_from_cidrs(parse_file_source(cidrs)?)?;
    if snapshot.content_hash != hash {
        return Err(parse_error(1, "cache content_hash mismatch"));
    }
    snapshot.fetched_at = fetched_at;
    Ok(snapshot)
}

fn epoch_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn parse_error(line: usize, reason: impl Into<String>) -> SourceError {
    SourceError::Parse {
        line,
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Write, sync::Once};

    static RUSTLS_PROVIDER: Once = Once::new();

    #[derive(Debug, Clone)]
    struct MockSourceFetcher {
        snapshot: SourceSnapshot,
    }

    #[async_trait]
    impl SourceFetcher for MockSourceFetcher {
        async fn fetch(&self, source: &Source) -> Result<SourceSnapshot, SourceError> {
            match source {
                Source::File(_) => Ok(self.snapshot.clone()),
                Source::ApnicLatest => Err(SourceError::Http("unexpected APNIC fetch".to_owned())),
            }
        }
    }

    fn cidr(value: &str) -> Ipv4Network {
        value.parse().expect("valid cidr")
    }

    fn address_count(cidrs: &[Ipv4Network]) -> u64 {
        cidrs
            .iter()
            .map(|cidr| {
                if cidr.prefix() == 0 {
                    1u64 << 32
                } else {
                    1u64 << (32 - cidr.prefix())
                }
            })
            .sum()
    }

    fn install_test_crypto_provider() {
        RUSTLS_PROVIDER.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
    }

    #[tokio::test]
    async fn source_socket_marks_destination_before_connect() {
        use crate::marker::IpSetBackedMarker;
        let (marker, state) = IpSetBackedMarker::new_with_probe(0x100, 0x101, |_| Ok(()));
        let fetcher = DefaultSourceFetcher::with_marker(marker);
        for (enabled, cidrs, destination, expected) in [
            (true, vec![], "1.0.1.1:443", Some(0x101)),
            (true, vec![cidr("1.0.1.0/24")], "1.0.1.1:443", Some(0x100)),
            (true, vec![cidr("1.0.1.0/24")], "8.8.8.8:443", Some(0x101)),
            (true, vec![], "[::1]:443", Some(0x101)),
            (false, vec![cidr("1.0.1.0/24")], "1.0.1.1:443", None),
        ] {
            IpSetBackedMarker::reload_configured(
                &state, &cidrs, 0x100, 0x101, 0x102, enabled, false,
            )
            .unwrap();
            let mut called = false;
            fetcher
                .socket_for(destination.parse().unwrap(), |socket, mark| {
                    let stream = std::net::TcpStream::from(socket.as_fd().try_clone_to_owned()?);
                    assert!(stream.peer_addr().is_err(), "mark must precede connect");
                    assert_eq!(mark, expected);
                    called = true;
                    Ok(())
                })
                .unwrap();
            assert!(called);
        }
    }

    #[tokio::test]
    async fn http_body_and_non_success_status() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for status in ["200 OK", "302 Found", "503 Unavailable"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0; 1];
                    stream.read_exact(&mut byte).await.unwrap();
                    request.push(byte[0]);
                }
                let request = String::from_utf8_lossy(&request);
                assert!(request.starts_with("GET /stats HTTP/1.1\r\n"));
                assert!(request.to_lowercase().contains(&format!("host: {addr}")));
                stream.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 11\r\nConnection: close\r\n\r\n1.0.1.0/24\n").as_bytes()).await.unwrap();
            });
            let result = DefaultSourceFetcher::new()
                .fetch_url(&format!("http://{addr}/stats"))
                .await;
            if status.starts_with("200") {
                assert_eq!(result.unwrap(), "1.0.1.0/24\n");
            } else {
                assert!(result.is_err());
            }
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn cache_round_trip_rejects_corrupt_metadata_and_content() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("split/cn-ipv4.cidr");
        let snapshot = snapshot_from_cidrs(vec![cidr("1.0.1.0/24")]).unwrap();
        write_cache(&path, &snapshot).await.unwrap();
        let loaded = read_cache(&path).await.unwrap();
        assert_eq!(loaded.cidrs, snapshot.cidrs);
        assert_eq!(loaded.fetched_at, snapshot.fetched_at);
        assert_eq!(loaded.content_hash, snapshot.content_hash);
        let original = fs::read_to_string(&path).await.unwrap();
        for body in [
            original.replace("1.0.1.0/24", "2.0.0.0/24"),
            original.replace("fetched_at=", "invalid="),
            "1.0.1.0/24\n".to_owned(),
        ] {
            fs::write(&path, body).await.unwrap();
            assert!(read_cache(&path).await.is_err());
        }
    }

    #[test]
    fn parse_apnic_extracts_cn_ipv4() {
        let input = "\
apnic|CN|ipv4|1.0.1.0|256|20110414|allocated
apnic|JP|ipv4|1.0.2.0|256|20110414|allocated
# comment
";

        let cidrs = parse_apnic_delegated(input).expect("APNIC input parses");

        assert_eq!(cidrs, vec![cidr("1.0.1.0/24")]);
    }

    #[test]
    fn parse_apnic_skips_version_and_summary_lines() {
        // Header of the live delegated-apnic-latest file: the version line and
        // the six-field summary lines precede the records.
        let input = "\
2|apnic|20261025|89584|19830613|20261024|+1000
apnic|*|asn|*|13978|summary
apnic|*|ipv4|*|58324|summary
apnic|*|ipv6|*|17282|summary
apnic|CN|ipv4|1.0.1.0|256|20110414|allocated
";

        let cidrs = parse_apnic_delegated(input).expect("APNIC input parses");

        assert_eq!(cidrs, vec![cidr("1.0.1.0/24")]);
    }

    #[test]
    fn parse_apnic_range_summarises_into_minimum_set_of_cidrs() {
        let input = "apnic|CN|ipv4|10.0.0.0|512|20110414|allocated\n";

        let cidrs = parse_apnic_delegated(input).expect("APNIC input parses");

        assert_eq!(cidrs, vec![cidr("10.0.0.0/23")]);
    }

    #[test]
    fn parse_apnic_dedupes_overlapping_entries() {
        let input = "\
apnic|CN|ipv4|10.0.0.0|256|20110414|allocated
apnic|CN|ipv4|10.0.0.0|256|20110415|allocated
";

        let cidrs = parse_apnic_delegated(input).expect("duplicate APNIC ranges parse");

        assert_eq!(cidrs, vec![cidr("10.0.0.0/24")]);
    }

    #[test]
    fn parse_apnic_skips_non_powers_of_two() {
        let input = "apnic|CN|ipv4|1.0.0.0|300|20110414|allocated\n";

        let cidrs = parse_apnic_delegated(input).expect("non-power-of-two range parses");

        assert_eq!(address_count(&cidrs), 300);
        assert_eq!(cidrs[0], cidr("1.0.0.0/24"));
        assert!(cidrs.iter().all(|cidr| cidr.network() == cidr.ip()));
    }

    #[test]
    fn parse_apnic_skips_other_registries() {
        let input = "ripe|CN|ipv4|1.0.1.0|256|20110414|allocated\n";

        let err = parse_apnic_delegated(input).expect_err("non-APNIC input is empty");

        assert!(matches!(err, SourceError::EmptyResult));
    }

    #[test]
    fn parse_apnic_returns_empty_result_when_no_cn() {
        let input = "apnic|JP|ipv4|1.0.1.0|256|20110414|allocated\n";

        let err = parse_apnic_delegated(input).expect_err("no CN rows is empty");

        assert!(matches!(err, SourceError::EmptyResult));
    }

    #[test]
    fn parse_file_bare_cidrs() {
        let input = "\
10.0.1.0/24
# comment
1.2.3.0/24
10.0.0.0/24
";

        let cidrs = parse_file_source(input).expect("bare CIDR file parses");

        assert_eq!(
            cidrs,
            vec![cidr("1.2.3.0/24"), cidr("10.0.0.0/24"), cidr("10.0.1.0/24")]
        );
    }

    #[test]
    fn parse_file_auto_detects_apnic_format() {
        let input = "\n# comment\napnic|CN|ipv4|1.0.1.0|256|20110414|allocated\n";

        let cidrs = parse_file_source(input).expect("APNIC file format parses");

        assert_eq!(cidrs, vec![cidr("1.0.1.0/24")]);
    }

    #[test]
    fn parse_file_detects_delegated_header_before_non_cn_records() {
        let input = "# delegated stats\n\n2|apnic|20261025|89584|19830613|20261024|+1000\napnic|*|ipv4|*|58324|summary\napnic|JP|ipv4|1.0.0.0|256|20110414|allocated\napnic|CN|ipv4|1.0.1.0|256|20110414|allocated\n";
        assert_eq!(parse_file_source(input).unwrap(), vec![cidr("1.0.1.0/24")]);
    }

    #[test]
    fn parse_file_rejects_malformed_cidr() {
        let err = parse_file_source("1.2.3.0/40\n").expect_err("invalid prefix is rejected");

        assert!(matches!(err, SourceError::Parse { line: 1, .. }));
    }

    #[test]
    fn content_hash_is_stable_under_input_permutation() {
        let first = parse_file_source("10.0.0.0/24\n1.2.3.0/24\n")
            .and_then(snapshot_from_cidrs)
            .expect("first snapshot parses");
        let second = parse_file_source("1.2.3.0/24\n10.0.0.0/24\n")
            .and_then(snapshot_from_cidrs)
            .expect("second snapshot parses");

        assert_eq!(first.content_hash, second.content_hash);
    }

    #[test]
    fn content_hash_includes_trailing_newline_in_canonical_form() {
        let cidrs = vec![cidr("1.2.3.0/24")];
        let serialized = serialize_cidrs(&cidrs);
        let snapshot = snapshot_from_cidrs(cidrs).expect("snapshot builds");
        let expected_hash = format!("blake3:{}", blake3::hash(serialized.as_bytes()).to_hex());

        assert_eq!(serialized, "1.2.3.0/24\n");
        assert_eq!(snapshot.content_hash, expected_hash);
    }

    #[tokio::test]
    async fn parse_file_round_trip_apnic_via_temp_file() {
        install_test_crypto_provider();
        let mut file = tempfile::NamedTempFile::new().expect("temp file opens");
        writeln!(file, "apnic|CN|ipv4|10.0.0.0|512|20110414|allocated").expect("temp file writes");
        file.flush().expect("temp file flushes");

        let snapshot = DefaultSourceFetcher::new()
            .fetch(&Source::File(file.path().to_path_buf()))
            .await
            .expect("file source fetches");

        assert_eq!(snapshot.cidrs, vec![cidr("10.0.0.0/23")]);
    }

    #[tokio::test]
    async fn mock_source_fetcher_returns_file_snapshot() {
        let snapshot = snapshot_from_cidrs(vec![cidr("1.2.3.0/24")]).expect("snapshot builds");
        let fetcher = MockSourceFetcher {
            snapshot: snapshot.clone(),
        };

        let loaded_snapshot = fetcher
            .fetch(&Source::File(PathBuf::from("/tmp/cn.list")))
            .await
            .expect("mock fetch succeeds");

        assert_eq!(loaded_snapshot.cidrs, snapshot.cidrs);
        assert_eq!(loaded_snapshot.content_hash, snapshot.content_hash);
    }
}
