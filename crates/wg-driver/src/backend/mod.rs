//! WireGuard data-plane backends.
//!
//! Two implementations live behind the [`WgBackend`] trait:
//!
//! - [`userspace::UserspaceBackend`] — the original `gotatun` driver.
//!   Creates a TUN device and runs WireGuard crypto in-process.
//! - [`kernel::KernelBackend`] — drives the in-kernel `wireguard`
//!   module by shelling out to `ip` and `wg` (the standard
//!   `wireguard-tools` package).
//!
//! `WgDriver` keeps all DB / IPAM / iptables / lifecycle bookkeeping
//! and delegates only the data-plane primitives (interface up/down,
//! peer CRUD, stats) to the active backend. Switching backends is a
//! matter of swapping the boxed trait object at construction time.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ipnetwork::Ipv4Network;

use crate::error::Result;

pub mod kernel;
pub mod lazy;
mod uapi;
pub mod userspace;

pub use kernel::KernelBackend;
pub use lazy::{LazyContext, LazyPeerUdpFactory, LazyPeerUdpRecv, PeerResolver, NEGATIVE_TTL};
pub use userspace::UserspaceBackend;

/// Selector for which data-plane implementation to construct.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendKind {
    /// In-process WireGuard via `gotatun` + a `tun` device.
    Userspace,
    /// In-kernel `wireguard` module driven via `ip` / `wg`.
    Kernel,
    /// Pick `Kernel` when its preconditions are met, otherwise
    /// `Userspace`.
    Auto,
}

impl BackendKind {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            // Blank string -> kernel (the runtime default). Allows
            // operators to omit the field from older toml files and
            // still pick up the new behaviour.
            "" | "kernel" | "kmod" => Ok(Self::Kernel),
            "userspace" | "gotatun" | "user" => Ok(Self::Userspace),
            "auto" => Ok(Self::Auto),
            other => Err(crate::error::WgError::Invalid(format!(
                "unknown wireguard backend `{other}` (expected kernel|userspace|auto)"
            ))),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Userspace => "userspace",
            Self::Kernel => "kernel",
            Self::Auto => "auto",
        }
    }
}

/// Resolution of [`BackendKind::Auto`] — the kind the operator asked
/// for paired with the kind the driver actually intends to bring up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedBackend {
    pub requested: BackendKind,
    pub effective: BackendKind,
}

/// Parameters handed to the backend on bring-up. Mirrors the subset
/// of `WgConfig` that the data plane actually needs.
#[derive(Debug, Clone)]
pub struct BackendBringUp {
    pub interface: String,
    pub listen_port: u16,
    pub server_private_key: [u8; 32],
    /// Subnet whose gateway address the backend assigns to the
    /// interface at bring-up. `None` leaves the interface unaddressed.
    pub subnet: Option<Ipv4Network>,
    pub initial_peers: Vec<BackendPeer>,
}

/// Decoded peer ready to be installed on the live interface.
#[derive(Debug, Clone)]
pub struct BackendPeer {
    pub public_key: [u8; 32],
    pub allowed_ip: Ipv4Addr,
    pub endpoint: Option<SocketAddr>,
    pub keepalive: Option<u16>,
    pub preshared_key: Option<[u8; 32]>,
}

/// Live traffic counters fetched from the data plane.
#[derive(Debug, Clone, Default)]
pub struct BackendPeerStats {
    pub public_key: [u8; 32],
    pub allowed_ip: Option<Ipv4Addr>,
    pub preshared_key: Option<[u8; 32]>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub last_handshake: Option<Duration>,
}

/// Precondition probe shared by all backends.
#[derive(Debug, Clone)]
pub struct BackendAvailability {
    pub available: bool,
    pub reason: Option<String>,
}

impl BackendAvailability {
    pub fn ok() -> Self {
        Self {
            available: true,
            reason: None,
        }
    }

    pub fn missing(reason: impl Into<String>) -> Self {
        Self {
            available: false,
            reason: Some(reason.into()),
        }
    }
}

/// Data-plane operations every backend must implement. The trait
/// stays small on purpose — DB persistence, IPAM, iptables baseline
/// rules and reconcile bookkeeping live in [`crate::WgDriver`].
#[async_trait]
pub trait WgBackend: Send + Sync + std::fmt::Debug {
    fn kind(&self) -> BackendKind;

    /// Bring the interface up with `params.initial_peers` already
    /// installed. Idempotent — calling `up` on a running backend
    /// must succeed without recreating the device.
    async fn up(&self, params: BackendBringUp) -> Result<()>;

    /// Tear the interface down. Idempotent.
    async fn down(&self) -> Result<()>;

    /// Give the interface up at process exit. Idempotent. Deleting a
    /// kernel device frees its peers one RCU grace period at a time in a
    /// call SIGKILL cannot interrupt, so the kernel backend only sets the
    /// link down and leaves the device to the network namespace teardown,
    /// or to the next `up`, which removes a leftover device.
    async fn release(&self) -> Result<()> {
        self.down().await
    }

    async fn is_running(&self) -> bool;

    /// Install or replace a peer. Backends must accept calls before
    /// `up` only when the implementation supports it; the driver
    /// guards this with its own state check.
    async fn add_or_update_peer(&self, peer: BackendPeer) -> Result<()>;

    async fn remove_peer(&self, public_key: &[u8; 32]) -> Result<()>;

    /// Whether this backend can ever add a secondary IPv4 address on the
    /// WireGuard interface. Used before deferring a stopped-driver DNS
    /// secondary reservation for restoration on the next start.
    fn supports_secondary_address(&self) -> bool {
        false
    }

    /// Add `addr/prefix` as a secondary IPv4 address on the WireGuard
    /// interface. Used by the DNS forwarder to bind on a second IP without
    /// stealing the gateway address. Kernel backend implements via `ip addr
    /// add`; userspace backend returns Unsupported (set `[dns] primary_bind`
    /// / `secondary_bind` explicitly when running userspace).
    ///
    /// Idempotent on the underlying `ip addr add` call: errors with EEXIST
    /// (or equivalent) are mapped to Ok.
    async fn add_secondary_address(&self, addr: Ipv4Addr, _prefix: u8) -> Result<()> {
        Err(crate::error::WgError::Unsupported(format!(
            "{} WireGuard backend cannot add secondary address {addr}",
            self.kind().label()
        )))
    }

    /// Remove a secondary address previously added to the live interface.
    async fn remove_secondary_address(&self, addr: Ipv4Addr, _prefix: u8) -> Result<()> {
        Err(crate::error::WgError::Unsupported(format!(
            "{} WireGuard backend cannot remove secondary address {addr}",
            self.kind().label()
        )))
    }

    /// Move the interface gateway address from `old` to `new` after a
    /// subnet change on a running interface. Backends that do not own
    /// interface addressing keep the default, which does nothing.
    async fn set_interface_subnet(
        &self,
        _old: Option<Ipv4Network>,
        _new: Option<Ipv4Network>,
    ) -> Result<()> {
        Ok(())
    }

    /// Snapshot of every live peer's traffic counters. Backends
    /// return an empty list when no peer is installed.
    async fn list_peer_stats(&self) -> Result<Vec<BackendPeerStats>>;

    /// Probe whether the backend can run on this host. Used by
    /// `/api/wg/status` and by `BackendKind::Auto` resolution.
    fn availability(&self) -> BackendAvailability;

    /// Whether the driver should load every persisted peer into
    /// [`BackendBringUp::initial_peers`] before calling `up`. Defaults
    /// to `true` (kernel + eager userspace). The lazy userspace
    /// backend returns `false` so spawn_real skips the up-front DB
    /// scan and Vec construction; peers come in on demand instead.
    fn eager_seed_peers(&self) -> bool {
        true
    }
}

/// Construct the right backend for `kind`. `Auto` falls back to
/// userspace when the kernel probe fails. The returned [`ResolvedBackend`]
/// records both the requested and the effective kind so callers can
/// surface that distinction in logs / status views.
///
/// `resolver`:
/// - `Some(_)` activates lazy peer mode for the userspace backend —
///   peers are looked up on the fly via the resolver when their
///   handshake init arrives. Ignored for the kernel backend, which
///   always eager-loads every peer.
/// - `None` keeps the legacy eager userspace behaviour. Useful in
///   tests that don't care about persistence.
pub fn build(
    kind: BackendKind,
    resolver: Option<Arc<dyn PeerResolver>>,
) -> (Arc<dyn WgBackend>, ResolvedBackend) {
    let make_userspace = || -> Arc<dyn WgBackend> {
        match resolver.clone() {
            Some(r) => Arc::new(UserspaceBackend::lazy(r)),
            None => Arc::new(UserspaceBackend::new()),
        }
    };
    match kind {
        BackendKind::Userspace => (
            make_userspace(),
            ResolvedBackend {
                requested: kind,
                effective: BackendKind::Userspace,
            },
        ),
        BackendKind::Kernel => (
            Arc::new(KernelBackend::new()),
            ResolvedBackend {
                requested: kind,
                effective: BackendKind::Kernel,
            },
        ),
        BackendKind::Auto => {
            let kernel = KernelBackend::new();
            if kernel.availability().available {
                (
                    Arc::new(kernel),
                    ResolvedBackend {
                        requested: kind,
                        effective: BackendKind::Kernel,
                    },
                )
            } else {
                (
                    make_userspace(),
                    ResolvedBackend {
                        requested: kind,
                        effective: BackendKind::Userspace,
                    },
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_kind_accepts_known_aliases() {
        // Blank / unset defaults to kernel.
        assert_eq!(BackendKind::parse("").unwrap(), BackendKind::Kernel);
        assert_eq!(BackendKind::parse("KERNEL").unwrap(), BackendKind::Kernel);
        assert_eq!(BackendKind::parse("kmod").unwrap(), BackendKind::Kernel);
        assert_eq!(
            BackendKind::parse("userspace").unwrap(),
            BackendKind::Userspace
        );
        assert_eq!(
            BackendKind::parse("USERSPACE").unwrap(),
            BackendKind::Userspace
        );
        assert_eq!(BackendKind::parse("auto").unwrap(), BackendKind::Auto);
        assert!(BackendKind::parse("xdp").is_err());
    }
}
