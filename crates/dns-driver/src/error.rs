//! Error types for the DNS driver.

#[derive(Debug, thiserror::Error)]
pub enum DnsError {
    #[error("invalid upstream url: {0}")]
    InvalidUrl(String),
    #[error("unsupported scheme: {0}")]
    UnsupportedScheme(String),
    #[error("upstream timeout")]
    Timeout,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("unsupported: {0}")]
    Unsupported(&'static str),
}
