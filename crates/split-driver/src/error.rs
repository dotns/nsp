//! Error types for the split driver.

/// Result alias for split-driver operations.
pub type Result<T> = std::result::Result<T, SplitError>;

/// Typed error boundary for the split driver.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SplitError {
    #[error("split tunnel is disabled")]
    Disabled,
    #[error("invalid split tunnel config: {0}")]
    InvalidConfig(String),
    #[error("ipset: {0}")]
    IpSet(#[from] crate::ipset::IpSetError),
    #[error("policy: {0}")]
    Policy(#[from] crate::policy::PolicyError),
    #[error("source: {0}")]
    Source(#[from] crate::source::SourceError),
    #[error("iptables: {0}")]
    Iptables(#[from] nsp_netctl::NetctlError),
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}
