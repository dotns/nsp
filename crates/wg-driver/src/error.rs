//! Error type surfaced by the WireGuard driver.
//!
//! These variants are mapped to HTTP problem+json by the API layer.

use thiserror::Error;

use crate::ipam::IpamError;

#[derive(Debug, Error)]
pub enum WgError {
    #[error("db error: {0}")]
    Db(#[from] nsp_db::DbError),

    #[error("core error: {0}")]
    Core(#[from] nsp_core::CoreError),

    #[error("ipam: {0}")]
    Ipam(#[from] IpamError),

    #[error("userspace wireguard: {0}")]
    Userspace(String),

    #[error("peer not found: {0}")]
    NotFound(String),

    #[error("invalid config: {0}")]
    Invalid(String),

    #[error("max peers per user exceeded: cap {cap}")]
    MaxPeersExceeded { cap: u32 },

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("unsupported operation: {0}")]
    Unsupported(String),

    #[error("driver not started")]
    NotStarted,
}

pub type Result<T> = std::result::Result<T, WgError>;
