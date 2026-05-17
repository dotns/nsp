//! SOCKS5 + HTTP CONNECT proxy driver for nsp.
//!
//! A single driver hosts two listener tasks (SOCKS5 and HTTP CONNECT)
//! sharing the same in-memory auth map. Credentials are persisted to
//! `proxy_credentials` (encrypted with the master data-key) and synced
//! into the in-memory map by the reconciler.
//!
//! Password format: 24-byte alphanumeric. The bytes are compared in
//! constant time on every accepted connection — Argon2 is intentionally
//! avoided because the password flows through the auth check on every
//! new TCP connection, not on a once-per-login bcrypt-style boundary.
//! The master-key seal on the stored blob provides confidentiality at
//! rest; constant-time compare protects against timing leaks at runtime.

#![forbid(unsafe_code)]

pub mod counting;
pub mod driver;
pub mod error;
mod http;
mod socks5;

pub use counting::{ByteObserver, CountingStream, ProxyKind, TrafficCounters};
pub use driver::{
    ProxyClientMaterial, ProxyDriver, ProxyDriverConfig, ProxySnapshot, ProxyUserListing,
    DEFAULT_APPLY_DEBOUNCE_MS, PASSWORD_LEN, USERNAME_LEN,
};
pub use error::ProxyError;

// Re-exported so the api crate can render proxy traffic responses
// without importing nsp-db directly.
pub use nsp_db::{ProxyTrafficSample, ProxyTrafficSummary};

/// Prometheus counter — total bytes the proxy returned to clients,
/// labelled by `user` (the user's display name, matching WG's `name`
/// label) and `kind` (`socks5` / `connect`).
pub const METRIC_PROXY_RX_BYTES: &str = "nsp_proxy_rx_bytes_total";

/// Prometheus counter — total bytes the proxy received from clients,
/// labelled by `user` and `kind`.
pub const METRIC_PROXY_TX_BYTES: &str = "nsp_proxy_tx_bytes_total";
