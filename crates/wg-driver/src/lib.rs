//! WireGuard driver.
//!
//! Wraps a pluggable data-plane backend (see [`backend::WgBackend`])
//! with:
//!
//! - A server keypair persisted (encrypted) in `server_config`.
//! - A per-`/24` IPAM allocator ([`ipam::Ipam`]).
//! - A `wg_peers` repository bridge ([`nsp_db::WgRepo`]) storing only
//!   each peer's public material.
//!
//! Two backends ship in-tree:
//!
//! - [`backend::UserspaceBackend`] — the nsplane engine. Creates a TUN
//!   device and runs WireGuard crypto inside the process.
//! - [`backend::KernelBackend`] — drives the in-kernel `wireguard`
//!   module via `wg` and `ip` (the `wireguard-tools` package).
//!
//! The [`WgDriver`] value is a cheap handle (`Arc` internally). On
//! [`spawn_real`] it loads the persisted server key, reseeds IPAM
//! from the DB, and asks the backend to bring the interface up. The
//! backend is kept alive for the lifetime of the driver and never
//! reconstructed; peer CRUD goes through the live data plane.
//!
//! The driver does not persist a client peer's private key. Callers may
//! supply a public key on enable / rotate, in which case the server
//! registers it verbatim; otherwise the server generates a fresh keypair,
//! returns the private half once in [`PeerSecrets::private_key`], and
//! discards it.

#![forbid(unsafe_code)]

pub mod backend;
pub mod error;
pub mod ipam;
pub mod model;
pub mod quic_psk;
pub mod tc_desired;
pub mod traffic;
pub mod upstream;

pub(crate) mod serde_base64_pubkey_opt {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    use serde::{Deserialize, Deserializer};

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 32]>, D::Error> {
        let raw = Option::<String>::deserialize(d)?;
        let Some(s) = raw else { return Ok(None) };
        let bytes = B64
            .decode(s.trim())
            .map_err(|e| serde::de::Error::custom(format!("public_key base64: {e}")))?;
        <[u8; 32]>::try_from(bytes.as_slice())
            .map(Some)
            .map_err(|_| serde::de::Error::custom("public_key must decode to exactly 32 bytes"))
    }
}

use std::collections::{BTreeMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ipnetwork::Ipv4Network;
use nsp_core::crypto::{DataKey, MasterKey};
use nsp_core::driver::{Driver, DriverStatus, ProtocolKind};
use nsp_core::reconciler::ReconcileTarget;
use nsp_db::{Pool, ServerConfigRepo, WgPeerInsert, WgPeerRow, WgRepo, WgTrafficRepo};
pub use nsp_db::{WgTrafficSample, WgTrafficSummary};
use nsp_netctl::{
    DesiredClass, Direction, FilterSpec, IptablesManager, RuleSpec, Source, TcManager, TcOwner,
};
use nsp_quic_tun::{BridgeReap, BridgeReapReason, BridgeSlotKey};
use rand::RngCore as _;
use tokio::sync::{mpsc, Mutex, Notify, RwLock};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::tc_desired::WgClassIdAllocator;

pub use backend::{
    BackendBringUp, BackendKind, BackendPeer, BackendPeerStats, KernelBackend, PeerResolver,
    ResolvedBackend, UserspaceBackend, WgBackend,
};
pub use error::{Result, WgError};
pub use ipam::{Ipam, IpamError};
pub use model::{
    PeerCreate, PeerSecrets, PeerView, TunnelSecrets, TunnelStatus, UserPeerCreate, WgStatus,
};
pub use quic_psk::SqlitePskResolver;

const SERVER_PRIVATE_KEY: &str = "wg_server_private_key";
/// A peer with a handshake this recent counts as active and is shaped.
const RATE_ACTIVE_SECS: u64 = 180;
/// How often the shaped set is checked against peer activity.
const RATE_REFRESH_INTERVAL: Duration = Duration::from_secs(10);
const SERVER_PUBLIC_KEY: &str = "wg_server_public_key";
pub const DEFAULT_MAX_PEERS_PER_USER: u32 = 5;

/// Static configuration for the driver. Only the bits that cannot change
/// at runtime live here (interface name, UDP port, WAN override). The
/// mutable settings — `subnet` and `endpoint_host` — are kept inside the
/// driver and reachable through [`WgDriver::set_subnet`] /
/// [`WgDriver::set_endpoint_host`] for hot reload.
#[derive(Debug, Clone)]
pub struct WgConfig {
    pub interface: String,
    pub listen_port: u16,
    /// Initial subnet seed. `None` means hybrid mode (explicit per-peer IPs).
    pub subnet: Option<Ipv4Network>,
    /// Initial public host for client exports. `None` falls back to
    /// `0.0.0.0:<listen_port>`.
    pub endpoint_host: Option<String>,
    /// Egress interface for the baseline MASQUERADE rule. When `None` the
    /// driver falls back to `/proc/net/route` autodetection, and finally to
    /// `eth0`.
    pub wan_interface: Option<String>,
    /// Which data-plane to bring up: in-process userspace
    /// (nsplane), in-kernel `wireguard` module, or auto-detect.
    pub backend: BackendKind,
}

impl WgConfig {
    /// Parse a `WgConfig` from [`nsp_core::config::WireguardConfig`]
    /// plus the configured domain. Treats a blank `subnet` string as
    /// `None` so operators can opt into the explicit-IP mode purely via
    /// config.
    pub fn from_core(
        config: &nsp_core::config::WireguardConfig,
        domain: Option<String>,
    ) -> Result<Self> {
        let subnet = if config.subnet.trim().is_empty() {
            None
        } else {
            let parsed: Ipv4Network = config
                .subnet
                .parse()
                .map_err(|e| WgError::Invalid(format!("subnet `{}`: {e}", config.subnet)))?;
            Some(parsed)
        };
        Ok(Self {
            interface: config.interface.clone(),
            listen_port: config.port,
            subnet,
            endpoint_host: domain,
            wan_interface: config.wan_interface.clone(),
            backend: BackendKind::parse(&config.backend)?,
        })
    }
}

/// Handle used by API routes and the controller. Cheap to clone.
#[derive(Clone)]
pub struct WgDriver {
    inner: Arc<WgDriverInner>,
}

struct WgDriverInner {
    cfg: WgConfig,
    db: Pool,
    master_key: Arc<MasterKey>,
    backend: Arc<dyn WgBackend>,
    /// Records what the operator asked for vs what was actually
    /// brought up. Set once at construction time.
    resolved_backend: ResolvedBackend,
    /// Tracks whether the driver has issued a successful `up` to the
    /// backend. The backend's own `is_running` mirrors this for its
    /// own bookkeeping; the driver-level flag is the source of truth
    /// for everything else (status views, reconciler triggers).
    started: RwLock<bool>,
    /// Live subnet. Seeded from `cfg.subnet`; mutated via
    /// [`WgDriver::set_subnet`] at hot-reload time.
    subnet: RwLock<Option<Ipv4Network>>,
    /// Live endpoint host. Seeded from `cfg.endpoint_host`; mutated via
    /// [`WgDriver::set_endpoint_host`].
    endpoint_host: RwLock<Option<String>>,
    tunnel_cert: RwLock<TunnelCertMetadata>,
    /// Serializes peer DB rows, live backend peer mutations, and IPAM
    /// mutations.
    ///
    /// Invariant: An IP is in the IPAM pool iff there is no `wg_peers`
    /// row with that `allowed_ip` AND no live backend peer with that
    /// `allowed_ip`.
    ///
    /// Lock ordering is `peer_state` first, then `ipam` when needed.
    /// No path may acquire `ipam` and then wait on `peer_state`.
    peer_state: Arc<Mutex<()>>,
    ipam: Mutex<Option<Ipam>>,
    /// DNS secondary address that should be restored on the next backend
    /// start. It is set after a successful live backend add, or after a
    /// stopped-driver reservation that intentionally defers the backend add.
    /// Failed live backend adds do not update this marker.
    restorable_dns_secondary: StdMutex<Option<Ipv4Addr>>,
    availability_cache: RwLock<Option<(Instant, Availability)>>,
    /// When set, baseline MASQUERADE / FORWARD rules are registered through
    /// the manager on `spawn_real` and removed on `stop`. `None` in tests or
    /// in environments without iptables.
    iptables: RwLock<Option<Arc<dyn IptablesManager>>>,
    /// When set, WireGuard baseline tc scaffolding is probed through this
    /// manager on `spawn_real` and reused by peer-level shaping paths.
    tc_manager: Option<Arc<dyn TcManager>>,
    /// Server key from the configuration; overrides the stored one.
    configured_server_key: Option<Zeroizing<[u8; 32]>>,
    /// MSS that tunnelled TCP SYNs are clamped to.
    tcp_mss: Option<u16>,
    /// Target of client DNS addressed to anything but the node.
    dns_redirect: Option<Ipv4Addr>,
    /// Rated active peers (address -> kbit/s) in the last successful tc
    /// apply; `None` before the first.
    shaped: Mutex<Option<BTreeMap<Ipv4Addr, u32>>>,
    /// Periodic check that reapplies tc when peers go active or idle.
    rate_refresher: Mutex<Option<TrafficSampler>>,
    /// True only after both the WG interface and its IFB root qdiscs were
    /// successfully provisioned through `tc_manager`.
    wg_tc_available: RwLock<bool>,
    /// True after a tc desired-state apply failed while baseline tc remains
    /// available. The next reconciler tick retries the desired-state apply.
    wg_tc_apply_degraded: RwLock<bool>,
    /// Stable per-peer class ids for WireGuard tc shaping.
    wg_class_ids: Mutex<WgClassIdAllocator>,
    /// Reconciler wake handle. Populated once at bootstrap so the driver
    /// can wake the background task after `spawn_real` completes.
    reconcile_notify: RwLock<Option<Arc<Notify>>>,
    /// Background traffic sampler. Spawned in `spawn_real`, cancelled
    /// in `stop`. The cancel token and join handle are kept together
    /// so a stop can both signal and await the loop.
    traffic_sampler: Mutex<Option<TrafficSampler>>,
    max_peers_per_user: u32,
    tunnel_reap_tx: Option<mpsc::Sender<BridgeReap>>,
}

struct TrafficSampler {
    cancel: CancellationToken,
    handle: JoinHandle<()>,
}

#[derive(Debug, Clone)]
struct TunnelCertMetadata {
    cert_source: String,
    pin: Option<String>,
}

/// Preflight precondition report. `available == false` means at least one
/// dependency is missing; `reason` holds a short human-readable message.
#[derive(Debug, Clone)]
pub struct Availability {
    pub available: bool,
    pub reason: Option<String>,
}

const AVAILABILITY_TTL: Duration = Duration::from_secs(10);

impl std::fmt::Debug for WgDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgDriver")
            .field("interface", &self.inner.cfg.interface)
            .field("listen_port", &self.inner.cfg.listen_port)
            .field("backend", &self.inner.resolved_backend.effective.label())
            .finish()
    }
}

impl WgDriver {
    /// Build a driver handle. Does not touch the network or the DB; call
    /// [`WgDriver::spawn_real`] before issuing CRUD.
    ///
    /// The userspace backend is constructed in **lazy peer** mode: at
    /// `spawn_real` time the userspace engine starts with no peers, and
    /// inbound handshake inits trigger an indexed `wg_peers` lookup
    /// to install the peer on the fly. This keeps memory bounded
    /// even with hundreds of thousands of registered users — only the
    /// actively-handshaking subset stays resident on the device.
    pub fn new(
        cfg: WgConfig,
        db: Pool,
        master_key: Arc<MasterKey>,
        tunnel_reap_tx: Option<mpsc::Sender<BridgeReap>>,
    ) -> Self {
        Self::new_with_max_peers_per_user(
            cfg,
            db,
            master_key,
            DEFAULT_MAX_PEERS_PER_USER,
            tunnel_reap_tx,
        )
    }

    /// Build a driver handle with an explicit per-user peer cap.
    pub fn new_with_max_peers_per_user(
        cfg: WgConfig,
        db: Pool,
        master_key: Arc<MasterKey>,
        max_peers_per_user: u32,
        tunnel_reap_tx: Option<mpsc::Sender<BridgeReap>>,
    ) -> Self {
        let peer_state = Arc::new(Mutex::new(()));
        let resolver: Arc<dyn PeerResolver> = Arc::new(DbPeerResolver::new(
            db.clone(),
            Arc::clone(&master_key),
            Arc::clone(&peer_state),
        ));
        let (backend, picked) = backend::build(cfg.backend, Some(resolver));
        Self::with_backend_and_peer_state(
            cfg,
            db,
            master_key,
            backend,
            picked,
            peer_state,
            max_peers_per_user,
            tunnel_reap_tx,
        )
    }

    /// Construct with an explicit backend instance. Mostly useful in tests
    /// where a mocked-out [`WgBackend`] is preferable to the real one.
    pub fn with_backend(
        cfg: WgConfig,
        db: Pool,
        master_key: Arc<MasterKey>,
        backend: Arc<dyn WgBackend>,
        resolved: ResolvedBackend,
    ) -> Self {
        Self::with_backend_and_peer_state(
            cfg,
            db,
            master_key,
            backend,
            resolved,
            Arc::new(Mutex::new(())),
            DEFAULT_MAX_PEERS_PER_USER,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_backend_and_peer_state(
        cfg: WgConfig,
        db: Pool,
        master_key: Arc<MasterKey>,
        backend: Arc<dyn WgBackend>,
        resolved: ResolvedBackend,
        peer_state: Arc<Mutex<()>>,
        max_peers_per_user: u32,
        tunnel_reap_tx: Option<mpsc::Sender<BridgeReap>>,
    ) -> Self {
        let subnet = cfg.subnet;
        let endpoint_host = cfg.endpoint_host.clone();
        Self {
            inner: Arc::new(WgDriverInner {
                cfg,
                db,
                master_key,
                backend,
                resolved_backend: resolved,
                started: RwLock::new(false),
                subnet: RwLock::new(subnet),
                endpoint_host: RwLock::new(endpoint_host),
                tunnel_cert: RwLock::new(TunnelCertMetadata {
                    cert_source: "disabled".to_owned(),
                    pin: None,
                }),
                peer_state,
                ipam: Mutex::new(None),
                restorable_dns_secondary: StdMutex::new(None),
                availability_cache: RwLock::new(None),
                iptables: RwLock::new(None),
                tc_manager: None,
                configured_server_key: None,
                tcp_mss: None,
                dns_redirect: None,
                shaped: Mutex::new(None),
                rate_refresher: Mutex::new(None),
                wg_tc_available: RwLock::new(false),
                wg_tc_apply_degraded: RwLock::new(false),
                wg_class_ids: Mutex::new(WgClassIdAllocator::default()),
                reconcile_notify: RwLock::new(None),
                traffic_sampler: Mutex::new(None),
                max_peers_per_user,
                tunnel_reap_tx,
            }),
        }
    }

    #[doc(hidden)]
    pub fn peer_state_lock_for_test(&self) -> Arc<Mutex<()>> {
        Arc::clone(&self.inner.peer_state)
    }

    /// Current live subnet, if set.
    pub async fn subnet(&self) -> Option<Ipv4Network> {
        *self.inner.subnet.read().await
    }

    /// Current DNS secondary address reserved in IPAM, if any.
    pub async fn current_dns_secondary(&self) -> Option<Ipv4Addr> {
        self.inner
            .ipam
            .lock()
            .await
            .as_ref()
            .and_then(Ipam::dns_secondary)
    }

    fn restorable_dns_secondary(&self) -> Option<Ipv4Addr> {
        let guard = self
            .inner
            .restorable_dns_secondary
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard
    }

    fn set_restorable_dns_secondary(&self, addr: Option<Ipv4Addr>) {
        let mut guard = self
            .inner
            .restorable_dns_secondary
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = addr;
    }

    /// Current public endpoint host used in client config exports.
    pub async fn endpoint_host(&self) -> Option<String> {
        self.inner.endpoint_host.read().await.clone()
    }

    pub async fn tunnel_status(&self) -> TunnelStatus {
        let cert = self.inner.tunnel_cert.read().await.clone();
        TunnelStatus {
            obfuscation_endpoint_host: self.endpoint_host().await,
            cert_source: cert.cert_source,
            pin: cert.pin,
        }
    }

    pub async fn set_tunnel_cert_metadata(
        &self,
        cert_source: impl Into<String>,
        pin: Option<String>,
    ) {
        *self.inner.tunnel_cert.write().await = TunnelCertMetadata {
            cert_source: cert_source.into(),
            pin,
        };
    }

    /// Update the live public endpoint host. Subsequent client-config
    /// exports use the new value.
    pub async fn set_endpoint_host(&self, host: Option<String>) {
        let trimmed = host.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
        *self.inner.endpoint_host.write().await = trimmed;
    }

    #[tracing::instrument(skip(self))]
    pub async fn enable_peer_tunnel(&self, peer_id: &str) -> Result<TunnelSecrets> {
        #[cfg(debug_assertions)]
        nsp_db::UsersRepo::new(&self.inner.db).standalone_issuance_count(true);
        let _guard = self.inner.peer_state.lock().await;
        let repo = WgRepo::with_data_key(&self.inner.db, self.data_key());
        let mut psk = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut psk);
        let old_hash = repo.enable_tunnel(peer_id, &psk).await?;
        if let Some(hash) = old_hash {
            self.try_notify_tunnel_reap(hash, BridgeReapReason::Rotated);
        }
        Ok(TunnelSecrets { psk })
    }

    #[tracing::instrument(skip(self))]
    pub async fn disable_peer_tunnel(&self, peer_id: &str) -> Result<()> {
        let _guard = self.inner.peer_state.lock().await;
        let repo = WgRepo::with_data_key(&self.inner.db, self.data_key());
        let old_hash = repo.tunnel_lookup_hash_for_peer(peer_id).await?;
        repo.disable_tunnel(peer_id).await?;
        if let Some(hash) = old_hash {
            self.try_notify_tunnel_reap(hash, BridgeReapReason::Disabled);
        }
        Ok(())
    }

    #[tracing::instrument(skip(self))]
    pub async fn rotate_peer_tunnel(&self, peer_id: &str) -> Result<TunnelSecrets> {
        #[cfg(debug_assertions)]
        nsp_db::UsersRepo::new(&self.inner.db).standalone_issuance_count(true);
        let _guard = self.inner.peer_state.lock().await;
        let repo = WgRepo::with_data_key(&self.inner.db, self.data_key());
        let mut psk = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut psk);
        let old_hash = repo.enable_tunnel(peer_id, &psk).await?;
        if let Some(hash) = old_hash {
            self.try_notify_tunnel_reap(hash, BridgeReapReason::Rotated);
        }
        Ok(TunnelSecrets { psk })
    }

    /// Confirm removal through the same channel used by the production gateway.
    /// The deadline includes channel capacity and the consumer's acknowledgment.
    pub async fn confirm_managed_tunnel_reap(&self, hash: [u8; 32]) -> Result<()> {
        let Some(tx) = self.inner.tunnel_reap_tx.as_ref() else {
            // With no gateway there is no live QUIC session to remove.
            return Ok(());
        };
        let (acknowledged, answer) = tokio::sync::oneshot::channel();
        let reap = BridgeReap {
            bridge_slot_key: BridgeSlotKey(hash),
            reason: BridgeReapReason::Disabled,
            acknowledged: Some(acknowledged),
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tx.send(reap)
                .await
                .map_err(|_| WgError::Invalid("tunnel reap channel closed".into()))?;
            answer
                .await
                .map_err(|_| WgError::Invalid("tunnel reap acknowledgment dropped".into()))
        })
        .await
        .map_err(|_| WgError::Invalid("tunnel reap acknowledgment timed out".into()))?
    }

    fn try_notify_tunnel_reap(&self, bridge_slot_key: [u8; 32], reason: BridgeReapReason) {
        let Some(tx) = self.inner.tunnel_reap_tx.as_ref() else {
            return;
        };
        let reap = BridgeReap {
            bridge_slot_key: BridgeSlotKey(bridge_slot_key),
            reason,
            acknowledged: None,
        };
        match tx.try_send(reap) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                tracing::warn!(target: "nsp::wg", ?reason, "tunnel bridge reap channel full; dropping notification");
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                tracing::warn!(target: "nsp::wg", ?reason, "tunnel bridge reap channel closed; dropping notification");
            }
        }
    }

    /// Update the live subnet and rebuild IPAM from the current DB
    /// rows. Callers (the settings API) are expected to have verified
    /// that no peers conflict with the new subnet via
    /// [`WgDriver::peers_outside_subnet`] before calling; this method
    /// applies the change unconditionally.
    pub async fn set_subnet(&self, subnet: Option<Ipv4Network>) -> Result<()> {
        let _guard = self.inner.peer_state.lock().await;
        let prior_dns_secondary = self.restorable_dns_secondary();
        let prior_subnet = *self.inner.subnet.read().await;
        if *self.inner.started.read().await && prior_subnet != subnet {
            if let (Some(address), Some(old_subnet)) = (prior_dns_secondary, prior_subnet) {
                self.inner
                    .backend
                    .remove_secondary_address(address, old_subnet.prefix())
                    .await?;
            }
            // Move the gateway address before the new subnet is recorded, so a
            // failure leaves the previous subnet in place for the caller.
            self.inner
                .backend
                .set_interface_subnet(prior_subnet, subnet)
                .await?;
        }
        *self.inner.subnet.write().await = subnet;
        // Rebuild IPAM from DB peers so pre-existing in-subnet leases
        // stay marked. Peers whose allowed_ip is outside the new range
        // (callers should have rejected this already) are dropped from
        // the allocator with a warning.
        self.seed_ipam().await?;
        let mut retained_dns_secondary = None;
        if let Some(addr) = prior_dns_secondary {
            if let Some(new_subnet) = subnet {
                if new_subnet.contains(addr) {
                    let mut ipam_guard = self.inner.ipam.lock().await;
                    let ipam = ipam_guard.as_mut().ok_or_else(|| {
                        WgError::Invalid(
                            "wg_subnet is unset; cannot reserve DNS secondary address".into(),
                        )
                    })?;
                    ipam.reserve_dns_secondary(addr)?;
                    retained_dns_secondary = Some(addr);
                } else {
                    tracing::warn!(
                        target: "nsp::wg",
                        dns_secondary = %addr,
                        subnet = %new_subnet,
                        "dropping DNS secondary reservation outside new subnet"
                    );
                }
            } else {
                tracing::warn!(
                    target: "nsp::wg",
                    dns_secondary = %addr,
                    "dropping DNS secondary reservation because wg_subnet is unset"
                );
            }
        }
        if *self.inner.started.read().await && prior_subnet != subnet {
            if let (Some(address), Some(subnet)) = (retained_dns_secondary, subnet) {
                self.inner
                    .backend
                    .add_secondary_address(address, subnet.prefix())
                    .await?;
            }
        }
        self.set_restorable_dns_secondary(retained_dns_secondary);
        // Refresh baseline iptables so the MASQUERADE source network
        // matches the new subnet. Best-effort: failures are logged but
        // do not abort the reload.
        if *self.inner.started.read().await {
            self.install_baseline_rules().await;
        }
        Ok(())
    }

    /// List ids of peers whose `allowed_ip` does not fit within
    /// `target`. When `target` is `None` every persisted peer is
    /// reported. Used by the settings API to surface 409 bodies.
    pub async fn peers_outside_subnet(&self, target: Option<Ipv4Network>) -> Result<Vec<String>> {
        let rows = WgRepo::new(&self.inner.db).list().await?;
        let mut out = Vec::new();
        for row in rows {
            let Ok(ip) = row.allowed_ip.parse::<Ipv4Addr>() else {
                out.push(row.id);
                continue;
            };
            let fits = match target {
                Some(net) => net.contains(ip),
                None => false,
            };
            if !fits {
                out.push(row.id);
            }
        }
        Ok(out)
    }

    /// Configured interface name (`wg0`).
    pub fn interface(&self) -> &str {
        &self.inner.cfg.interface
    }

    /// Effective backend kind (after `auto` resolution).
    pub fn backend_kind(&self) -> BackendKind {
        self.inner.resolved_backend.effective
    }

    /// Backend kind originally requested by the operator — useful in
    /// logs to flag `auto -> kernel` vs `auto -> userspace` paths.
    pub fn requested_backend_kind(&self) -> BackendKind {
        self.inner.resolved_backend.requested
    }

    /// Attach an iptables manager. When set, `spawn_real` registers the
    /// baseline MASQUERADE + FORWARD rules under `Source::WgDriver`, and
    /// `stop` removes every rule owned by that source. Must be called before
    /// `spawn_real` for the rules to be installed.
    pub async fn set_iptables(&self, mgr: Arc<dyn IptablesManager>) {
        *self.inner.iptables.write().await = Some(mgr);
    }

    /// Use `private` as the server key instead of the stored or generated
    /// one; it replaces a different stored key at the next load. Must be
    /// called before cloning or spawning the driver.
    pub fn with_server_private_key(mut self, private: [u8; 32]) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("server key must be set before cloning WgDriver")
            .configured_server_key = Some(Zeroizing::new(private));
        self
    }

    /// Clamp the MSS of TCP SYNs entering and leaving the interface. Must
    /// be called before cloning or spawning the driver.
    pub fn with_tcp_mss(mut self, mss: u16) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("tcp mss must be set before cloning WgDriver")
            .tcp_mss = Some(mss);
        self
    }

    /// Send client UDP DNS addressed to anything but the node itself to
    /// `target`. Must be called before cloning or spawning the driver.
    pub fn with_dns_redirect(mut self, target: Ipv4Addr) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("dns redirect must be set before cloning WgDriver")
            .dns_redirect = Some(target);
        self
    }

    /// Attach the tc manager used for WireGuard rate-cap scaffolding.
    /// Must be called before cloning or spawning the driver.
    pub fn with_tc_manager(mut self, mgr: Arc<dyn TcManager>) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("tc manager must be attached before cloning WgDriver")
            .tc_manager = Some(mgr);
        self
    }

    /// Register the reconciler wake handle. Called once at wiring time
    /// by `nsp::main`. After a successful `spawn_real` the driver
    /// pokes this notifier so the reconciler re-scans the DB.
    pub async fn set_reconcile_notify(&self, notify: Arc<Notify>) {
        *self.inner.reconcile_notify.write().await = Some(notify);
    }

    async fn notify_reconciler(&self) {
        if let Some(n) = self.inner.reconcile_notify.read().await.as_ref() {
            n.notify_one();
        }
    }

    /// Reserve `addr` in IPAM and, when the data plane is running and
    /// supported by the backend, add it as a secondary address to the
    /// WireGuard interface. Idempotent for the same address.
    ///
    /// # Errors
    ///
    /// Returns an error when `addr` is outside the current subnet, is the
    /// server gateway, is currently leased to a peer, differs from a previously
    /// reserved DNS secondary, the backend does not support secondary
    /// addresses, or the backend address-add operation fails while the data
    /// plane is running.
    pub async fn reserve_dns_secondary(&self, addr: Ipv4Addr) -> Result<()> {
        let _guard = self.inner.peer_state.lock().await;
        let started = *self.inner.started.read().await;
        if !started && !self.inner.backend.supports_secondary_address() {
            return Err(WgError::Unsupported(format!(
                "{} WireGuard backend cannot add secondary address {addr}",
                self.backend_kind().label()
            )));
        }
        let prefix = {
            let mut ipam_guard = self.inner.ipam.lock().await;
            let ipam = ipam_guard.as_mut().ok_or_else(|| {
                WgError::Invalid("wg_subnet is unset; cannot reserve DNS secondary address".into())
            })?;
            ipam.reserve_dns_secondary(addr)?;
            ipam.subnet().prefix()
        };

        if !started {
            self.set_restorable_dns_secondary(Some(addr));
            return Ok(());
        }

        // Do not roll back the IPAM reservation if the backend side effect
        // fails. Keeping the address excluded from peer allocation makes a
        // retry with the same address idempotent and prevents a peer from
        // racing into the DNS bind address while operators retry. Lifecycle
        // restore is driven by `restorable_dns_secondary`, which is updated
        // only after the backend accepts a live add, or when the data plane is
        // intentionally stopped and the backend add is deferred.
        self.inner
            .backend
            .add_secondary_address(addr, prefix)
            .await?;
        self.set_restorable_dns_secondary(Some(addr));
        Ok(())
    }

    /// Restore DNS address ownership and the live secondary interface address.
    pub async fn restore_dns_secondary(&self, prior: Option<Ipv4Addr>) -> Result<()> {
        let _guard = self.inner.peer_state.lock().await;
        let current = self
            .inner
            .ipam
            .lock()
            .await
            .as_ref()
            .and_then(Ipam::dns_secondary);
        if current == prior && self.restorable_dns_secondary() == prior {
            return Ok(());
        }
        let subnet = *self.inner.subnet.read().await;
        let mut restored = match subnet {
            Some(subnet) => Some(Ipam::new(subnet)?),
            None => None,
        };
        if let Some(ipam) = &mut restored {
            for row in WgRepo::new(&self.inner.db).list().await? {
                if let Ok(address) = row.allowed_ip.parse() {
                    ipam.mark_used(address)?;
                }
            }
            if let Some(address) = prior {
                ipam.reserve_dns_secondary(address)?;
            }
        } else if prior.is_some() {
            return Err(WgError::Invalid(
                "cannot restore DNS reservation without subnet".into(),
            ));
        }
        if *self.inner.started.read().await {
            let prefix = subnet
                .ok_or_else(|| {
                    WgError::Invalid("cannot restore DNS address without subnet".into())
                })?
                .prefix();
            if let Some(address) = current {
                self.inner
                    .backend
                    .remove_secondary_address(address, prefix)
                    .await?;
            }
            if let Some(address) = prior {
                self.inner
                    .backend
                    .add_secondary_address(address, prefix)
                    .await?;
            }
        }
        *self.inner.ipam.lock().await = restored;
        self.set_restorable_dns_secondary(prior);
        Ok(())
    }

    /// Load/generate the server keypair and bring up the device. Idempotent
    /// — calling `spawn_real` after a successful spawn is a no-op.
    #[tracing::instrument(skip(self), fields(iface = %self.inner.cfg.interface, port = self.inner.cfg.listen_port, backend = %self.backend_kind().label()))]
    pub async fn spawn_real(&self) -> Result<()> {
        let _guard = self.inner.peer_state.lock().await;
        if *self.inner.started.read().await {
            return Ok(());
        }
        let prior_dns_secondary = self.restorable_dns_secondary();

        let (private_key_bytes, _public_key) = self.load_or_generate_server_keys().await?;

        // Initialise IPAM from persisted peers before touching the device:
        // if the device build fails we still have a consistent in-memory view.
        self.seed_ipam().await?;
        let dns_secondary = self
            .restore_dns_secondary_in_ipam(prior_dns_secondary)
            .await?;

        // Lazy backends pull peers on demand; skip the up-front DB
        // scan + Vec build entirely so the driver doesn't churn 100k+
        // rows through memory on a 100k-user deployment.
        let eager_seed = self.inner.backend.eager_seed_peers();
        let initial_peers = if eager_seed {
            let repo = WgRepo::new(&self.inner.db);
            let persisted = repo.list().await?;
            let mut v = Vec::with_capacity(persisted.len());
            for row in &persisted {
                v.push(peer_row_to_backend(row, self.data_key())?);
            }
            v
        } else {
            Vec::new()
        };
        let initial_count = initial_peers.len();

        let bringup = BackendBringUp {
            interface: self.inner.cfg.interface.clone(),
            listen_port: self.inner.cfg.listen_port,
            server_private_key: *private_key_bytes,
            subnet: *self.inner.subnet.read().await,
            initial_peers,
        };
        self.inner.backend.up(bringup).await?;
        if let Some((addr, prefix)) = dns_secondary {
            if let Err(err) = self.inner.backend.add_secondary_address(addr, prefix).await {
                if let Err(down_err) = self.inner.backend.down().await {
                    tracing::warn!(
                        target: "nsp::wg",
                        %down_err,
                        "failed to tear down WireGuard backend after DNS secondary restore failed"
                    );
                }
                return Err(err);
            }
            self.set_restorable_dns_secondary(Some(addr));
        } else {
            self.set_restorable_dns_secondary(None);
        }

        *self.inner.started.write().await = true;

        // Install baseline iptables rules after the device is live so routes
        // return sensible 503s during the brief window between TUN up and
        // rules present. Failures here are logged but not fatal: the device
        // still forwards; only NAT / FORWARD policy is missing.
        self.install_baseline_rules().await;
        if let Err(err) = self.apply_wg_tc_desired_locked().await {
            tracing::warn!(
                target: "nsp::wg",
                %err,
                "WG rate caps degraded: failed to apply persisted tc state"
            );
        }
        self.start_traffic_sampler().await;
        self.start_rate_refresher().await;

        tracing::info!(
            target: "nsp::wg",
            seeded_peers = initial_count,
            eager_seed,
            backend = %self.backend_kind().label(),
            "WireGuard device up"
        );
        // Wake the reconciler so any enablements queued while the
        // device was down get applied through the normal sync path.
        self.notify_reconciler().await;
        Ok(())
    }

    async fn install_baseline_rules(&self) {
        self.install_baseline_tc().await;

        let Some(mgr) = self.inner.iptables.read().await.clone() else {
            return;
        };
        let wan = resolve_wan_interface(self.inner.cfg.wan_interface.as_deref());
        let iface = &self.inner.cfg.interface;
        let mut rules = Vec::with_capacity(3);
        if let Some(subnet) = *self.inner.subnet.read().await {
            rules.push(
                RuleSpec::new(
                    "nat",
                    "POSTROUTING",
                    format!("-s {subnet} -o {wan} -j MASQUERADE"),
                )
                .with_comment(format!("wg-driver {iface} masquerade")),
            );
        }
        rules.push(
            RuleSpec::new(
                "filter",
                "FORWARD",
                format!("-i {iface} -o {wan} -j ACCEPT"),
            )
            .with_comment(format!("wg-driver {iface} forward out")),
        );
        rules.push(
            RuleSpec::new(
                "filter",
                "FORWARD",
                format!("-i {wan} -o {iface} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"),
            )
            .with_comment(format!("wg-driver {iface} forward in")),
        );
        if let Some(mss) = self.inner.tcp_mss {
            for dir in ["-i", "-o"] {
                rules.push(
                    RuleSpec::new(
                        "mangle",
                        "FORWARD",
                        format!("{dir} {iface} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss {mss}"),
                    )
                    .with_comment(format!("wg-driver {iface} mss {dir}")),
                );
            }
        }
        if let Some(target) = self.inner.dns_redirect {
            rules.push(
                RuleSpec::new(
                    "nat",
                    "PREROUTING",
                    format!(
                        "-i {iface} -p udp --dport 53 -m addrtype ! --dst-type LOCAL -j DNAT --to-destination {target}"
                    ),
                )
                .with_comment(format!("wg-driver {iface} dns redirect")),
            );
        }
        // Replace, not add: a run that exited without `stop` left its rows,
        // which startup's reconcile has just reinstalled.
        if let Err(err) = mgr.remove_by_source(Source::WgDriver).await {
            tracing::warn!(target: "nsp::wg", %err, "remove old baseline iptables rules");
        }
        if let Err(err) = mgr
            .register(Source::WgDriver, rules, Default::default())
            .await
        {
            tracing::warn!(target: "nsp::wg", %err, "register baseline iptables rules failed");
        }
    }

    async fn install_baseline_tc(&self) {
        let Some(tc_manager) = self.inner.tc_manager.clone() else {
            *self.inner.wg_tc_available.write().await = false;
            return;
        };

        let iface = self.inner.cfg.interface.as_str();
        if !self
            .ensure_baseline_tc_dev(tc_manager.as_ref(), iface)
            .await
        {
            *self.inner.wg_tc_available.write().await = false;
            return;
        }

        *self.inner.wg_tc_available.write().await = true;
    }

    async fn ensure_baseline_tc_dev(&self, tc_manager: &dyn TcManager, dev: &str) -> bool {
        match tc_manager.ensure_dev_root(dev).await {
            Ok(true) => true,
            Ok(false) => {
                tracing::warn!(
                    target: "nsp::wg",
                    dev,
                    "tc shaper unavailable for WireGuard device"
                );
                false
            }
            Err(err) => {
                tracing::warn!(
                    target: "nsp::wg",
                    dev,
                    error = %err,
                    "tc shaper probe failed for WireGuard device"
                );
                false
            }
        }
    }

    /// Prepare in-memory state (IPAM + keys) without touching the
    /// data plane. Used by tests and by `GET /api/wg/status` smoke
    /// paths so that the server can report sensible values even when
    /// the kernel module / TUN device is unavailable.
    #[tracing::instrument(skip(self), fields(iface = %self.inner.cfg.interface))]
    pub async fn prepare(&self) -> Result<()> {
        let _guard = self.inner.peer_state.lock().await;
        self.load_or_generate_server_keys().await?;
        self.seed_ipam().await?;
        Ok(())
    }

    /// Whether the data plane is currently live. The config `enabled`
    /// flag only controls the initial boot; after that the state
    /// reflects the most recent `spawn_real` / `stop` pair.
    pub async fn is_running(&self) -> bool {
        *self.inner.started.read().await
    }

    /// Whether WireGuard tc scaffolding was successfully installed.
    pub async fn wg_tc_available(&self) -> bool {
        *self.inner.wg_tc_available.read().await
    }

    /// Whether the last WG tc desired-state apply failed after baseline tc
    /// scaffolding was available.
    pub async fn wg_tc_apply_degraded(&self) -> bool {
        *self.inner.wg_tc_apply_degraded.read().await
    }

    /// Bring the data plane down and release any kernel resources.
    /// Idempotent: repeated calls on an already-stopped driver are a
    /// no-op.
    ///
    /// The runtime lifecycle is decoupled from boot-time config. Once
    /// the API has called `stop`, the driver stays stopped
    /// (`is_running` returns false) until an explicit `spawn_real`
    /// restarts it, regardless of what `config.wireguard.enabled`
    /// said at startup.
    #[tracing::instrument(skip(self))]
    pub async fn stop(&self) -> Result<()> {
        self.halt(false).await
    }

    /// Stop as [`Self::stop`]; with `release_device` the backend gives the
    /// device up ([`WgBackend::release`]) instead of deleting it, for
    /// process exit.
    async fn halt(&self, release_device: bool) -> Result<()> {
        let _guard = self.inner.peer_state.lock().await;
        let was_started = {
            let mut guard = self.inner.started.write().await;
            let prev = *guard;
            *guard = false;
            prev
        };
        if !was_started {
            return Ok(());
        }
        self.stop_traffic_sampler().await;
        self.stop_rate_refresher().await;
        if let Some(tc_manager) = self.inner.tc_manager.as_ref() {
            if let Err(err) = tc_manager.remove_owner(TcOwner::WgDriver).await {
                tracing::warn!(
                    target: "nsp::wg",
                    error = %err,
                    "failed to clear wg tc rules during stop"
                );
            }
        }
        *self.inner.wg_tc_available.write().await = false;
        *self.inner.wg_tc_apply_degraded.write().await = false;
        if release_device {
            self.inner.backend.release().await?;
        } else {
            self.inner.backend.down().await?;
        }

        if let Some(mgr) = self.inner.iptables.read().await.clone() {
            if let Err(err) = mgr.remove_by_source(Source::WgDriver).await {
                tracing::warn!(target: "nsp::wg", %err, "remove baseline iptables rules failed");
            }
        }

        tracing::info!(target: "nsp::wg", "WireGuard device stopped");
        Ok(())
    }

    async fn start_traffic_sampler(&self) {
        let mut slot = self.inner.traffic_sampler.lock().await;
        if slot.is_some() {
            return;
        }
        let cancel = CancellationToken::new();
        let handle = traffic::spawn_loop(
            self.inner.db.clone(),
            self.inner.backend.clone(),
            cancel.clone(),
        );
        *slot = Some(TrafficSampler { cancel, handle });
    }

    async fn stop_traffic_sampler(&self) {
        let sampler = self.inner.traffic_sampler.lock().await.take();
        if let Some(s) = sampler {
            s.cancel.cancel();
            let _ = s.handle.await;
        }
    }

    /// Take one traffic sample synchronously, bypassing the periodic
    /// loop. Used by tests and by callers that want to force a refresh
    /// before reading the persisted totals.
    pub async fn sample_traffic_now(&self) -> Result<usize> {
        traffic::sample_once(&self.inner.db, self.inner.backend.as_ref()).await
    }

    /// Cumulative traffic summary for one peer. Returns `None` when
    /// the peer exists but has never been sampled.
    pub async fn traffic_summary(&self, peer_id: &str) -> Result<Option<WgTrafficSummary>> {
        Ok(WgTrafficRepo::new(&self.inner.db).get(peer_id).await?)
    }

    /// Hour-bucketed traffic samples for one peer. `since_ts = 0`
    /// returns the full retained history. `limit <= 0` falls back to
    /// 168 hours (one week).
    pub async fn traffic_samples(
        &self,
        peer_id: &str,
        since_ts: i64,
        limit: i64,
    ) -> Result<Vec<WgTrafficSample>> {
        Ok(WgTrafficRepo::new(&self.inner.db)
            .list_samples(peer_id, since_ts, limit)
            .await?)
    }

    /// Current status snapshot for `/api/wg/status`.
    #[tracing::instrument(skip(self))]
    pub async fn status_view(&self) -> Result<WgStatus> {
        let (_priv, public) = self.load_or_generate_server_keys().await?;
        let running = *self.inner.started.read().await;
        let total_peers = WgRepo::new(&self.inner.db).list().await?.len() as u64;
        let availability = self.availability().await;
        let subnet = self
            .inner
            .subnet
            .read()
            .await
            .map(|n| n.to_string())
            .unwrap_or_default();
        let endpoint_host = self.inner.endpoint_host.read().await.clone();
        Ok(WgStatus {
            running,
            interface: self.inner.cfg.interface.clone(),
            listen_port: self.inner.cfg.listen_port,
            subnet,
            server_public_key: B64.encode(public.as_bytes()),
            total_peers,
            endpoint_host,
            available: availability.available,
            reason: availability.reason,
            backend: self.backend_kind().label().to_owned(),
        })
    }

    /// Cached precondition probe. Forwards to the active backend's
    /// availability check (TUN + CAP_NET_ADMIN for userspace; kernel
    /// module + `wg`/`ip` + CAP_NET_ADMIN for kernel). Result is
    /// cached for a short TTL to avoid spamming syscalls on
    /// status-polling endpoints.
    pub async fn availability(&self) -> Availability {
        {
            let cache = self.inner.availability_cache.read().await;
            if let Some((at, cached)) = cache.as_ref() {
                if at.elapsed() < AVAILABILITY_TTL {
                    return cached.clone();
                }
            }
        }
        // Running implies the probe already succeeded at spawn, so we can
        // report available without re-syscalling.
        let fresh = if *self.inner.started.read().await {
            Availability {
                available: true,
                reason: None,
            }
        } else {
            let probe = self.inner.backend.availability();
            Availability {
                available: probe.available,
                reason: probe.reason,
            }
        };
        *self.inner.availability_cache.write().await = Some((Instant::now(), fresh.clone()));
        fresh
    }

    /// List all peers. Live traffic stats are filled in from the device when
    /// the driver is running; otherwise the stats fields are zero.
    #[tracing::instrument(skip(self))]
    pub async fn list_peers(&self) -> Result<Vec<PeerView>> {
        let rows = WgRepo::new(&self.inner.db).list().await?;
        let stats = self.peer_stats_map().await;
        let totals = self.traffic_totals_map().await;
        rows.into_iter()
            .map(|row| row_into_view(row, &stats, &totals))
            .collect()
    }

    /// Fetch a single peer by id.
    #[tracing::instrument(skip(self))]
    pub async fn get_peer(&self, id: &str) -> Result<PeerView> {
        let row = WgRepo::new(&self.inner.db)
            .get(id)
            .await?
            .ok_or_else(|| WgError::NotFound(id.to_owned()))?;
        let stats = self.peer_stats_map().await;
        let totals = self.traffic_totals_map().await;
        row_into_view(row, &stats, &totals)
    }

    /// List peers attached to one user in creation order.
    #[tracing::instrument(skip(self))]
    pub async fn list_user_peers(&self, user_id: &str) -> Result<Vec<PeerView>> {
        Ok(self
            .list_peers()
            .await?
            .into_iter()
            .filter(|peer| peer.user_id.as_deref() == Some(user_id))
            .collect())
    }

    /// Fetch one user-owned peer, returning `NotFound` for cross-user ids.
    #[tracing::instrument(skip(self))]
    pub async fn get_user_peer(&self, user_id: &str, peer_id: &str) -> Result<PeerView> {
        let peer = self.get_peer(peer_id).await?;
        if peer.user_id.as_deref() != Some(user_id) {
            return Err(WgError::NotFound(peer_id.to_owned()));
        }
        Ok(peer)
    }

    /// Update a user-owned peer label. `None` or a blank value clears it.
    #[tracing::instrument(skip(self))]
    pub async fn update_user_peer_label(
        &self,
        user_id: &str,
        peer_id: &str,
        label: Option<String>,
    ) -> Result<()> {
        let label = normalize_user_peer_label(label)?;
        let _guard = self.inner.peer_state.lock().await;
        let repo = WgRepo::new(&self.inner.db);
        let Some(row) = repo.get(peer_id).await? else {
            return Err(WgError::NotFound(peer_id.to_owned()));
        };
        if row.user_id.as_deref() != Some(user_id) {
            return Err(WgError::NotFound(peer_id.to_owned()));
        }
        if !repo.update_label(peer_id, label.as_deref()).await? {
            return Err(WgError::NotFound(peer_id.to_owned()));
        }
        Ok(())
    }

    /// Create a new peer — generate keypair, allocate (or accept) an IP,
    /// persist, and (if the device is live) install it.
    ///
    /// Hybrid IPAM:
    /// * `req.ip = Some(ip)` -> validate RFC1918, reject DB collisions,
    ///   and mark the address in IPAM when the subnet is set.
    /// * `req.ip = None` + subnet set -> auto-allocate from IPAM.
    /// * `req.ip = None` + subnet unset -> [`WgError::Invalid`] (the
    ///   caller must provide an explicit IP).
    #[tracing::instrument(skip(self, req), fields(name = ?req.name))]
    pub async fn add_peer(&self, req: PeerCreate) -> Result<(PeerView, PeerSecrets)> {
        #[cfg(debug_assertions)]
        nsp_db::UsersRepo::new(&self.inner.db).standalone_issuance_count(true);
        let _guard = self.inner.peer_state.lock().await;
        let (ip, reserved_in_ipam) = self.acquire_peer_ip(req.ip).await?;

        self.add_peer_after_ip(req, ip, reserved_in_ipam).await
    }

    /// Resolve the target IP for a new peer. Returns the address plus a
    /// flag marking whether the address is reserved in IPAM on behalf of
    /// this call (so the caller knows to `release` it on downstream
    /// rollback). True for both auto-allocated addresses and explicit
    /// IPs that fall inside a configured subnet.
    async fn acquire_peer_ip(&self, requested: Option<Ipv4Addr>) -> Result<(Ipv4Addr, bool)> {
        match requested {
            Some(ip) => {
                if !is_rfc1918(ip) {
                    return Err(WgError::Invalid(format!(
                        "peer ip `{ip}` is not in RFC1918 space"
                    )));
                }
                // Collision check against persisted peers.
                if peer_ip_in_use(&self.inner.db, ip).await? {
                    return Err(WgError::Invalid(format!("peer ip `{ip}` already in use")));
                }
                // If a subnet exists and the IP fits, reserve it in
                // IPAM so auto-allocation cannot race to it later.
                let mut reserved = false;
                let mut ipam_guard = self.inner.ipam.lock().await;
                if let Some(ipam) = ipam_guard.as_mut() {
                    if ipam.subnet().contains(ip) {
                        ipam.mark_used(ip)?;
                        reserved = true;
                    }
                }
                Ok((ip, reserved))
            }
            None => {
                let mut ipam_guard = self.inner.ipam.lock().await;
                let ipam = ipam_guard.as_mut().ok_or_else(|| {
                    WgError::Invalid("explicit peer ip required when wg_subnet is unset".into())
                })?;
                let ip = ipam.allocate()?;
                Ok((ip, true))
            }
        }
    }

    async fn add_peer_after_ip(
        &self,
        req: PeerCreate,
        ip: Ipv4Addr,
        reserved_in_ipam: bool,
    ) -> Result<(PeerView, PeerSecrets)> {
        let (public_key_bytes, client_private) = match resolve_client_keypair(req.public_key) {
            Ok(keypair) => keypair,
            Err(err) => {
                if reserved_in_ipam {
                    self.release_ip_locked(ip).await;
                }
                return Err(err);
            }
        };

        let preshared = if req.preshared {
            let mut buf = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut buf);
            Some(buf)
        } else {
            None
        };

        let key = self.data_key();
        let preshared_key_enc = match preshared.as_ref() {
            Some(psk) => match key.seal(psk) {
                Ok(sealed) => Some(sealed),
                Err(err) => {
                    if reserved_in_ipam {
                        self.release_ip_locked(ip).await;
                    }
                    return Err(err.into());
                }
            },
            None => None,
        };

        let insert = WgPeerInsert {
            id: Uuid::now_v7().to_string(),
            user_id: None,
            name: req.name.clone(),
            label: None,
            public_key: public_key_bytes,
            preshared_key_enc,
            allowed_ip: ip.to_string(),
            endpoint: req.endpoint.map(|a| a.to_string()),
            keepalive: req.keepalive.map(i64::from),
        };
        if let Err(err) = self.apply_wg_tc_desired_locked().await {
            if reserved_in_ipam {
                self.release_ip_locked(ip).await;
            }
            return Err(err);
        }
        let row = match WgRepo::new(&self.inner.db).insert(insert).await {
            Ok(row) => row,
            Err(err) => {
                if reserved_in_ipam {
                    self.release_ip_locked(ip).await;
                }
                return Err(err.into());
            }
        };

        if *self.inner.started.read().await {
            let peer = peer_row_to_backend(&row, self.data_key())?;
            if let Err(err) = self.inner.backend.add_or_update_peer(peer).await {
                match WgRepo::new(&self.inner.db).delete(&row.id).await {
                    Ok(_) => {
                        if reserved_in_ipam {
                            self.release_ip_locked(ip).await;
                        }
                    }
                    Err(delete_err) => {
                        tracing::warn!(
                            target: "nsp::wg",
                            %delete_err,
                            peer_id = %row.id,
                            "add_peer: rollback DB peer delete failed; keeping IPAM reservation"
                        );
                    }
                }
                return Err(err);
            }
        }

        let stats = self.peer_stats_map().await;
        let totals = self.traffic_totals_map().await;
        let view = row_into_view(row, &stats, &totals)?;
        Ok((
            view,
            PeerSecrets {
                private_key: client_private,
                preshared_key: preshared,
            },
        ))
    }

    /// Add a WG peer for `user_id`: allocate a fresh `/32`, persist it
    /// under the user, and (if the device is live) install it. Returns
    /// the new peer view + one-shot secrets.
    ///
    /// `req.public_key`:
    /// * `Some(pk)` — the caller supplies their own public key; the
    ///   server stores it verbatim and returns `private_key: None`.
    /// * `None` — the server generates a fresh keypair and returns the
    ///   private half exactly once. The private half is never persisted.
    ///
    /// Requires `wg_subnet` to be set; when the driver is in hybrid
    /// (explicit-IP) mode this call returns [`WgError::Invalid`].
    #[tracing::instrument(skip(self, req), fields(label = ?req.label))]
    pub async fn add_user_peer(
        &self,
        user_id: &str,
        req: UserPeerCreate,
    ) -> Result<(PeerView, PeerSecrets)> {
        #[cfg(debug_assertions)]
        nsp_db::UsersRepo::new(&self.inner.db).standalone_issuance_count(true);
        let _guard = self.inner.peer_state.lock().await;
        let user_name = self.validate_user_peer_add_locked(user_id).await?;
        let req = UserPeerCreate {
            label: normalize_user_peer_label(req.label)?,
            ..req
        };
        let ip = self.allocate_user_peer_ip_locked(req.allowed_ip).await?;
        self.add_user_peer_after_ip_locked(user_id, user_name, ip, req)
            .await
    }

    /// Enable WG for `user_id`: ensure the user has at least one peer.
    ///
    /// Idempotent against repeated enablement: if a peer already exists
    /// for the user the first peer is returned unchanged with empty
    /// secrets. Call [`WgDriver::add_user_peer`] to add another peer or
    /// [`WgDriver::rotate_peer`] to mint fresh material for a specific
    /// peer.
    ///
    /// Requires `wg_subnet` to be set; when the driver is in hybrid
    /// (explicit-IP) mode this call returns [`WgError::Invalid`].
    /// Operators in that mode must provision peers via
    /// [`WgDriver::add_peer`] with an explicit `ip`.
    #[tracing::instrument(skip(self, client_public_key))]
    pub async fn enable_user_wg(
        &self,
        user_id: &str,
        client_public_key: Option<[u8; 32]>,
    ) -> Result<(PeerView, Option<PeerSecrets>)> {
        #[cfg(debug_assertions)]
        nsp_db::UsersRepo::new(&self.inner.db).standalone_issuance_count(true);
        let _guard = self.inner.peer_state.lock().await;
        let repo = WgRepo::new(&self.inner.db);
        let user = nsp_db::UsersRepo::new(&self.inner.db)
            .get(user_id)
            .await?
            .ok_or_else(|| WgError::NotFound(user_id.to_owned()))?;
        let count = repo.count_by_user(user_id).await?;
        if count > 0 {
            let row = repo
                .get_by_user(user_id)
                .await?
                .ok_or_else(|| WgError::NotFound(user_id.to_owned()))?;
            let stats = self.peer_stats_map().await;
            let totals = self.traffic_totals_map().await;
            let view = row_into_view(row, &stats, &totals)?;
            return Ok((view, None));
        }

        let ip = self.allocate_user_peer_ip_locked(None).await?;

        self.add_user_peer_after_ip_locked(
            user_id,
            user.name,
            ip,
            UserPeerCreate {
                public_key: client_public_key,
                ..UserPeerCreate::default()
            },
        )
        .await
        .map(|(v, s)| (v, Some(s)))
    }

    async fn validate_user_peer_add_locked(&self, user_id: &str) -> Result<String> {
        let user = nsp_db::UsersRepo::new(&self.inner.db)
            .get(user_id)
            .await?
            .ok_or_else(|| WgError::NotFound(user_id.to_owned()))?;
        let count = WgRepo::new(&self.inner.db).count_by_user(user_id).await?;
        if count >= i64::from(self.inner.max_peers_per_user) {
            return Err(WgError::MaxPeersExceeded {
                cap: self.inner.max_peers_per_user,
            });
        }
        Ok(user.name)
    }

    async fn allocate_user_peer_ip_locked(&self, requested: Option<Ipv4Addr>) -> Result<Ipv4Addr> {
        match self.lease_user_peer_ip_locked(requested).await {
            // IPAM caches the addresses of DB rows and live peers. Rows
            // deleted outside the driver (expiry) keep their address
            // until the next reconcile: converge now and ask again.
            Err(WgError::Ipam(IpamError::AlreadyLeasedToPeer(_))) => {
                if let Err(err) = self.sync_managed_from_db_locked().await {
                    tracing::warn!(target: "nsp::wg", %err, "add_user_peer: reconcile before retrying a leased address");
                }
                self.lease_user_peer_ip_locked(requested).await
            }
            other => other,
        }
    }

    async fn lease_user_peer_ip_locked(&self, requested: Option<Ipv4Addr>) -> Result<Ipv4Addr> {
        let mut ipam = self.inner.ipam.lock().await;
        let ipam = ipam.as_mut().ok_or_else(|| {
            WgError::Invalid("wg_subnet is unset; set a subnet before enabling WG for users".into())
        })?;
        match requested {
            Some(ip) => {
                ipam.reserve(ip)?;
                Ok(ip)
            }
            None => Ok(ipam.allocate()?),
        }
    }

    async fn add_user_peer_after_ip_locked(
        &self,
        user_id: &str,
        user_name: String,
        ip: Ipv4Addr,
        req: UserPeerCreate,
    ) -> Result<(PeerView, PeerSecrets)> {
        let (public_key_bytes, client_private) = match resolve_client_keypair(req.public_key) {
            Ok(keypair) => keypair,
            Err(err) => {
                self.release_ip_locked(ip).await;
                return Err(err);
            }
        };

        let preshared = (!req.without_preshared_key).then(|| {
            let mut buf = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut buf);
            buf
        });

        let key = self.data_key();
        let preshared_key_enc = match preshared.as_ref().map(|psk| key.seal(psk)).transpose() {
            Ok(sealed) => sealed,
            Err(err) => {
                self.release_ip_locked(ip).await;
                return Err(err.into());
            }
        };

        let insert = WgPeerInsert {
            id: Uuid::now_v7().to_string(),
            user_id: Some(user_id.to_owned()),
            name: Some(user_name),
            label: req.label,
            public_key: public_key_bytes,
            preshared_key_enc,
            allowed_ip: ip.to_string(),
            endpoint: None,
            keepalive: None,
        };

        if let Err(err) = self.apply_wg_tc_desired_locked().await {
            self.release_ip_locked(ip).await;
            return Err(err);
        }

        let live_installed = if *self.inner.started.read().await {
            let peer = BackendPeer {
                public_key: public_key_bytes,
                allowed_ip: ip,
                endpoint: None,
                keepalive: None,
                preshared_key: preshared,
            };
            if let Err(err) = self.inner.backend.add_or_update_peer(peer).await {
                self.release_ip_locked(ip).await;
                return Err(err);
            }
            true
        } else {
            false
        };

        let row = match WgRepo::new(&self.inner.db)
            .add_peer_for_user(user_id, insert)
            .await
        {
            Ok(row) => row,
            Err(err) => {
                if live_installed {
                    match self.inner.backend.remove_peer(&public_key_bytes).await {
                        Ok(()) => self.release_ip_locked(ip).await,
                        Err(remove_err) => {
                            tracing::warn!(
                                target: "nsp::wg",
                                %remove_err,
                                "add_user_peer: rollback live peer remove failed; keeping IPAM reservation"
                            );
                        }
                    }
                } else {
                    self.release_ip_locked(ip).await;
                }
                return Err(err.into());
            }
        };

        if !live_installed && *self.inner.started.read().await {
            let peer = peer_row_to_backend(&row, self.data_key())?;
            if let Err(err) = self.inner.backend.add_or_update_peer(peer).await {
                match WgRepo::new(&self.inner.db)
                    .delete_for_user(user_id, &row.id)
                    .await
                {
                    Ok(_) => self.release_ip_locked(ip).await,
                    Err(delete_err) => {
                        tracing::warn!(
                            target: "nsp::wg",
                            %delete_err,
                            "add_user_peer: rollback DB peer delete failed; keeping IPAM reservation"
                        );
                    }
                }
                return Err(err);
            }
        }

        let stats = self.peer_stats_map().await;
        // The peer id was just minted: it has no persisted traffic.
        let view = row_into_view(row, &stats, &Default::default())?;
        Ok((
            view,
            PeerSecrets {
                private_key: client_private,
                preshared_key: preshared,
            },
        ))
    }

    async fn remove_peer_and_release_ip_locked<F, Fut>(
        &self,
        row: &WgPeerRow,
        remove_db: F,
    ) -> Result<()>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = nsp_db::Result<bool>>,
    {
        if *self.inner.started.read().await {
            self.inner.backend.remove_peer(&row.public_key).await?;
        }
        if !remove_db().await? {
            return Err(WgError::NotFound(row.id.clone()));
        }
        self.release_peer_ip_locked(&row.allowed_ip).await;
        self.release_wg_tc_class_id_locked(&row.allowed_ip).await;
        self.apply_wg_tc_desired_locked().await?;
        Ok(())
    }

    async fn remove_live_peer_and_release_ip_locked(
        &self,
        public_key: &[u8; 32],
        allowed_ip: Ipv4Addr,
    ) -> Result<()> {
        self.inner.backend.remove_peer(public_key).await?;
        self.release_ip_locked(allowed_ip).await;
        self.inner.wg_class_ids.lock().await.release(allowed_ip);
        Ok(())
    }

    async fn release_peer_ip_locked(&self, raw: &str) {
        let Ok(ip) = raw.parse::<Ipv4Addr>() else {
            tracing::debug!(target: "nsp::wg", %raw, "skip IPAM release for unparseable peer IP");
            return;
        };
        self.release_ip_locked(ip).await;
    }

    async fn release_ip_locked(&self, ip: Ipv4Addr) {
        let mut ipam = self.inner.ipam.lock().await;
        if let Some(ipam) = ipam.as_mut() {
            if let Err(err) = ipam.release(ip) {
                tracing::debug!(target: "nsp::wg", %ip, %err, "skip IPAM release");
            }
        }
    }

    async fn release_orphaned_ipam_slots_locked(
        &self,
        desired_ips: &std::collections::HashSet<Ipv4Addr>,
        live_ips: &std::collections::HashSet<Ipv4Addr>,
    ) {
        let mut ipam = self.inner.ipam.lock().await;
        let Some(ipam) = ipam.as_mut() else {
            return;
        };
        for ip in ipam.allocated_ips() {
            if desired_ips.contains(&ip) || live_ips.contains(&ip) {
                continue;
            }
            if let Err(err) = ipam.release(ip) {
                tracing::debug!(target: "nsp::wg", %ip, %err, "skip orphan IPAM release");
                continue;
            }
            self.inner.wg_class_ids.lock().await.release(ip);
            tracing::debug!(target: "nsp::wg", %ip, "released orphan IPAM slot");
        }
    }

    async fn release_wg_tc_class_id_locked(&self, raw: &str) {
        let Ok(ip) = raw.parse::<Ipv4Addr>() else {
            tracing::debug!(target: "nsp::wg", %raw, "skip WG tc class-id release for unparseable peer IP");
            return;
        };
        self.inner.wg_class_ids.lock().await.release(ip);
    }

    /// Reapply tc when the rated peers that are active differ from those
    /// shaped by the last apply. Run every [`RATE_REFRESH_INTERVAL`].
    pub async fn refresh_rate_caps(&self) -> Result<()> {
        if !*self.inner.wg_tc_available.read().await || self.inner.tc_manager.is_none() {
            return Ok(());
        }
        let rows = WgRepo::new(&self.inner.db).list_rated().await?;
        let rated = self.rated_active_peers(&rows).await?;
        if self.inner.shaped.lock().await.as_ref() == Some(&rated) {
            return Ok(());
        }
        let _guard = self.inner.peer_state.lock().await;
        self.apply_wg_tc_desired_locked().await
    }

    async fn start_rate_refresher(&self) {
        let mut slot = self.inner.rate_refresher.lock().await;
        if slot.is_some() {
            return;
        }
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let inner = Arc::downgrade(&self.inner);
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = token.cancelled() => return,
                    () = tokio::time::sleep(RATE_REFRESH_INTERVAL) => {}
                }
                let Some(inner) = inner.upgrade() else { return };
                let driver = WgDriver { inner };
                if let Err(err) = driver.refresh_rate_caps().await {
                    tracing::warn!(target: "nsp::wg", %err, "rate caps refresh failed");
                }
            }
        });
        *slot = Some(TrafficSampler { cancel, handle });
    }

    async fn stop_rate_refresher(&self) {
        let refresher = self.inner.rate_refresher.lock().await.take();
        if let Some(r) = refresher {
            r.cancel.cancel();
            let _ = r.handle.await;
        }
    }

    /// Apply the peers' stored rates to tc, after a rate changed in the
    /// database. Unlike [`WgDriver::sync_from_db`] it leaves peers alone.
    pub async fn apply_rate_caps(&self) -> Result<()> {
        let _guard = self.inner.peer_state.lock().await;
        self.apply_wg_tc_desired_locked().await
    }

    async fn apply_wg_tc_desired_locked(&self) -> Result<()> {
        if !*self.inner.wg_tc_available.read().await {
            *self.inner.wg_tc_apply_degraded.write().await = false;
            return Ok(());
        }
        let Some(tc_manager) = self.inner.tc_manager.clone() else {
            *self.inner.wg_tc_apply_degraded.write().await = false;
            return Ok(());
        };

        let rows = WgRepo::new(&self.inner.db).list_rated().await?;
        let rated = self.rated_active_peers(&rows).await?;
        let desired = self.build_wg_tc_desired_set_locked(&rated).await?;
        match tc_manager.apply(TcOwner::WgDriver, desired).await {
            Ok(()) => {
                *self.inner.wg_tc_apply_degraded.write().await = false;
                *self.inner.shaped.lock().await = Some(rated);
                Ok(())
            }
            Err(e) => {
                *self.inner.wg_tc_apply_degraded.write().await = true;
                Err(WgError::Invalid(format!("apply wg tc desired set: {e}")))
            }
        }
    }

    /// Rated peers to shape: those with a handshake in the last
    /// [`RATE_ACTIVE_SECS`]. When the device is not started or its stats
    /// cannot be read every rated peer is kept, as before peers were
    /// filtered by activity.
    async fn rated_active_peers(&self, rows: &[WgPeerRow]) -> Result<BTreeMap<Ipv4Addr, u32>> {
        let started = *self.inner.started.read().await;
        let stats = if started {
            self.inner.backend.list_peer_stats().await
        } else {
            Err(WgError::Invalid("device not started".into()))
        };
        let active: Option<HashSet<[u8; 32]>> = match stats {
            Ok(stats) => Some(
                stats
                    .into_iter()
                    .filter(|stat| {
                        stat.last_handshake
                            .is_some_and(|age| age.as_secs() < RATE_ACTIVE_SECS)
                    })
                    .map(|stat| stat.public_key)
                    .collect(),
            ),
            Err(err) => {
                if started {
                    tracing::warn!(target: "nsp::wg", %err, "peer stats unavailable; shaping every rated peer");
                }
                None
            }
        };
        rows.iter()
            .filter(|row| row.rate_kbps > 0)
            .filter(|row| {
                active
                    .as_ref()
                    .is_none_or(|keys| keys.contains(&row.public_key))
            })
            .map(|row| {
                let allowed_ip = row.allowed_ip.parse::<Ipv4Addr>().map_err(|e| {
                    WgError::Invalid(format!(
                        "peer {} allowed_ip `{}`: {e}",
                        row.id, row.allowed_ip
                    ))
                })?;
                Ok((allowed_ip, row.rate_kbps))
            })
            .collect()
    }

    async fn build_wg_tc_desired_set_locked(
        &self,
        rated: &BTreeMap<Ipv4Addr, u32>,
    ) -> Result<Vec<DesiredClass>> {
        let wg_iface = self.inner.cfg.interface.as_str();
        let mut class_ids = self.inner.wg_class_ids.lock().await;
        class_ids.release_unreferenced(rated.keys().copied());
        let mut desired = Vec::with_capacity(rated.len() * 2);
        for (&allowed_ip, &rate_kbps) in rated {
            let class_id = class_ids.allocate(allowed_ip).map_err(|e| {
                WgError::Invalid(format!("allocate wg tc class for {allowed_ip}: {e}"))
            })?;
            desired.extend(build_wg_tc_desired_for_peer(
                class_id, allowed_ip, rate_kbps, wg_iface,
            ));
        }
        Ok(desired)
    }

    /// Disable WG for `user_id`: remove every peer row, pull live peers
    /// from the device, release their IPs, and clear `users.wg_enabled`.
    /// Idempotent when no peer is attached.
    #[tracing::instrument(skip(self))]
    pub async fn disable_user_wg(&self, user_id: &str) -> Result<()> {
        let _guard = self.inner.peer_state.lock().await;
        let repo = WgRepo::new(&self.inner.db);
        let rows = repo.list_by_user(user_id).await?;
        repo.disable_user(user_id).await?;

        let started = *self.inner.started.read().await;
        let mut first_error: Option<WgError> = None;
        for row in &rows {
            if started {
                if let Err(err) = self.inner.backend.remove_peer(&row.public_key).await {
                    tracing::warn!(
                        target: "nsp::wg",
                        peer_id = %row.id,
                        %err,
                        "disable_user_wg: backend remove failed"
                    );
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
            }
            if let Ok(ip) = row.allowed_ip.parse::<Ipv4Addr>() {
                self.release_ip_locked(ip).await;
                self.inner.wg_class_ids.lock().await.release(ip);
            }
        }
        if let Err(err) = self.apply_wg_tc_desired_locked().await {
            if first_error.is_none() {
                first_error = Some(err);
            }
        }
        if let Some(err) = first_error {
            return Err(err);
        }
        Ok(())
    }

    /// Converge the driver state toward the `wg_peers` table. Adds any
    /// missing live peers while started, removes live peers without a
    /// matching DB row, and releases IPAM slots that have neither a DB
    /// row nor a live backend peer.
    #[tracing::instrument(skip(self))]
    pub async fn lock_managed_mutation(&self) -> tokio::sync::OwnedMutexGuard<()> {
        self.inner.peer_state.clone().lock_owned().await
    }

    pub async fn sync_from_db(&self) -> Result<()> {
        let _guard = self.inner.peer_state.lock().await;
        self.sync_managed_from_db_locked().await
    }

    /// The caller holds the peer-state guard through persistence and live apply.
    pub async fn sync_managed_from_db_locked(&self) -> Result<()> {
        let rows = WgRepo::new(&self.inner.db).list().await?;
        let desired: std::collections::HashMap<[u8; 32], WgPeerRow> =
            rows.into_iter().map(|r| (r.public_key, r)).collect();
        let desired_ips: std::collections::HashSet<Ipv4Addr> = desired
            .values()
            .filter_map(|row| row.allowed_ip.parse::<Ipv4Addr>().ok())
            .collect();

        let started = *self.inner.started.read().await;
        let mut live_keys = std::collections::HashSet::<[u8; 32]>::new();
        let mut live_remaining = std::collections::HashMap::<[u8; 32], Option<Ipv4Addr>>::new();
        let mut first_error: Option<WgError> = None;
        let mut live_state_complete = true;

        if started {
            let live_stats = self.inner.backend.list_peer_stats().await?;
            live_keys = live_stats.iter().map(|s| s.public_key).collect();
            live_remaining = live_stats
                .iter()
                .map(|s| (s.public_key, s.allowed_ip))
                .collect();

            for stat in &live_stats {
                let exact_match = desired
                    .get(&stat.public_key)
                    .map(|row| row_matches_live_peer(row, self.data_key(), stat))
                    .transpose()?
                    .unwrap_or(false);
                if exact_match {
                    continue;
                }
                let Some(ip) = stat.allowed_ip else {
                    live_state_complete = false;
                    let err =
                        WgError::Invalid("live peer missing allowed_ip in backend stats".into());
                    tracing::warn!(target: "nsp::wg", public_key = %B64.encode(stat.public_key), %err, "reconcile: cannot remove orphan peer");
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                    continue;
                };
                let result = if desired_ips.contains(&ip) {
                    self.inner.backend.remove_peer(&stat.public_key).await
                } else {
                    self.remove_live_peer_and_release_ip_locked(&stat.public_key, ip)
                        .await
                };
                if let Err(err) = result {
                    tracing::warn!(target: "nsp::wg", %err, "reconcile: remove orphan peer");
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                    continue;
                }
                live_keys.remove(&stat.public_key);
                live_remaining.remove(&stat.public_key);
            }
        }

        let live_ips: std::collections::HashSet<Ipv4Addr> =
            live_remaining.values().filter_map(|ip| *ip).collect();
        if !started || live_state_complete {
            self.release_orphaned_ipam_slots_locked(&desired_ips, &live_ips)
                .await;
        }

        if started {
            for (pk_bytes, row) in &desired {
                if live_keys.contains(pk_bytes) {
                    continue;
                }
                match peer_row_to_backend(row, self.data_key()) {
                    Ok(peer) => {
                        if let Err(err) = self.inner.backend.add_or_update_peer(peer).await {
                            tracing::warn!(target: "nsp::wg", peer_id = %row.id, %err, "reconcile: install peer");
                            if first_error.is_none() {
                                first_error = Some(err);
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(target: "nsp::wg", peer_id = %row.id, %err, "reconcile: decode peer row");
                        if first_error.is_none() {
                            first_error = Some(err);
                        }
                    }
                }
            }
        }
        if let Some(err) = first_error {
            return Err(err);
        }
        self.apply_wg_tc_desired_locked().await?;
        Ok(())
    }

    /// Remove a peer by id. Releases its IP back to IPAM.
    #[tracing::instrument(skip(self))]
    pub async fn remove_peer(&self, id: &str) -> Result<()> {
        let _guard = self.inner.peer_state.lock().await;
        let repo = WgRepo::new(&self.inner.db);
        let Some(row) = repo.get(id).await? else {
            return Err(WgError::NotFound(id.to_owned()));
        };
        self.remove_peer_and_release_ip_locked(&row, || repo.delete(id))
            .await?;
        Ok(())
    }

    /// Remove one user-owned peer. The peer must belong to `user_id`.
    #[tracing::instrument(skip(self))]
    pub async fn delete_user_peer(&self, user_id: &str, peer_id: &str) -> Result<()> {
        let _guard = self.inner.peer_state.lock().await;
        let repo = WgRepo::new(&self.inner.db);
        let Some(row) = repo.get(peer_id).await? else {
            return Err(WgError::NotFound(peer_id.to_owned()));
        };
        if row.user_id.as_deref() != Some(user_id) {
            return Err(WgError::NotFound(peer_id.to_owned()));
        }
        self.remove_peer_and_release_ip_locked(&row, || repo.delete_for_user(user_id, peer_id))
            .await?;
        Ok(())
    }

    /// Rotate the keypair of the peer attached to `user_id`. IP and
    /// metadata stay the same. Back-compat only: when a user has more
    /// than one peer, callers must use [`WgDriver::rotate_peer`].
    #[tracing::instrument(skip(self, client_public_key))]
    pub async fn rotate_user_wg(
        &self,
        user_id: &str,
        client_public_key: Option<[u8; 32]>,
    ) -> Result<(PeerView, PeerSecrets)> {
        let _guard = self.inner.peer_state.lock().await;
        let repo = WgRepo::new(&self.inner.db);
        let count = repo.count_by_user(user_id).await?;
        if count > 1 {
            return Err(WgError::Invalid(
                "user has multiple peers; specify peer_id".into(),
            ));
        }
        let Some(old) = repo.get_by_user(user_id).await? else {
            return Err(WgError::NotFound(user_id.to_owned()));
        };
        self.rotate_peer_locked(old, client_public_key).await
    }

    /// Rotate the keypair of a single peer by id.
    #[tracing::instrument(skip(self, client_public_key))]
    pub async fn rotate_peer(
        &self,
        peer_id: &str,
        client_public_key: Option<[u8; 32]>,
    ) -> Result<(PeerView, PeerSecrets)> {
        #[cfg(debug_assertions)]
        nsp_db::UsersRepo::new(&self.inner.db).standalone_issuance_count(true);
        let _guard = self.inner.peer_state.lock().await;
        let repo = WgRepo::new(&self.inner.db);
        let old = repo
            .get(peer_id)
            .await?
            .ok_or_else(|| WgError::NotFound(peer_id.to_owned()))?;
        self.rotate_peer_locked(old, client_public_key).await
    }

    async fn rotate_peer_locked(
        &self,
        old: WgPeerRow,
        client_public_key: Option<[u8; 32]>,
    ) -> Result<(PeerView, PeerSecrets)> {
        let repo = WgRepo::new(&self.inner.db);
        let (public_key_bytes, client_private) = resolve_client_keypair(client_public_key)?;

        let key = self.data_key();
        let new_preshared = old.preshared_key_enc.as_ref().map(|_| {
            let mut buf = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut buf);
            buf
        });
        let new_psk_enc = match new_preshared.as_ref() {
            Some(psk) => Some(key.seal(psk)?),
            None => None,
        };

        let row = repo
            .rotate_keys(&old.id, public_key_bytes, new_psk_enc)
            .await?
            .ok_or_else(|| WgError::NotFound(old.id.clone()))?;

        if *self.inner.started.read().await {
            let _ = self.inner.backend.remove_peer(&old.public_key).await;
            let peer = peer_row_to_backend(&row, self.data_key())?;
            self.inner.backend.add_or_update_peer(peer).await?;
        }

        let stats = self.peer_stats_map().await;
        let totals = self.traffic_totals_map().await;
        let view = row_into_view(row, &stats, &totals)?;
        Ok((
            view,
            PeerSecrets {
                private_key: client_private,
                preshared_key: new_preshared,
            },
        ))
    }

    async fn load_or_generate_server_keys(&self) -> Result<(Zeroizing<[u8; 32]>, PublicKey)> {
        let repo = ServerConfigRepo::new(&self.inner.db);
        let key = self.data_key();
        let stored = match repo.get(SERVER_PRIVATE_KEY).await? {
            Some(enc) => Some(Zeroizing::new(key.open(&enc)?)),
            None => None,
        };

        if let Some(configured) = &self.inner.configured_server_key {
            let public = PublicKey::from(&StaticSecret::from(**configured));
            if stored.as_deref().map(Vec::as_slice) != Some(configured.as_slice()) {
                repo.set(SERVER_PRIVATE_KEY, &key.seal(configured.as_slice())?)
                    .await?;
                repo.set(SERVER_PUBLIC_KEY, public.as_bytes()).await?;
                tracing::info!(
                    target: "nsp::wg",
                    public_key = %B64.encode(public.as_bytes()),
                    "stored the configured WG server key"
                );
            }
            return Ok((configured.clone(), public));
        }

        if let Some(plain) = stored {
            let arr = <[u8; 32]>::try_from(plain.as_slice())
                .map_err(|_| WgError::Invalid("stored server key length != 32".into()))?;
            let public = PublicKey::from(&StaticSecret::from(arr));
            return Ok((Zeroizing::new(arr), public));
        }

        let secret = new_static_secret();
        let private_bytes = secret.to_bytes();
        let public = PublicKey::from(&secret);
        let enc = key.seal(&private_bytes)?;
        repo.set(SERVER_PRIVATE_KEY, &enc).await?;
        repo.set(SERVER_PUBLIC_KEY, public.as_bytes()).await?;
        tracing::info!(
            target: "nsp::wg",
            public_key = %B64.encode(public.as_bytes()),
            "generated WG server keypair"
        );
        Ok((Zeroizing::new(private_bytes), public))
    }

    async fn seed_ipam(&self) -> Result<()> {
        let Some(subnet) = *self.inner.subnet.read().await else {
            // Hybrid mode: no auto-allocator, callers must provide IPs.
            *self.inner.ipam.lock().await = None;
            return Ok(());
        };
        let rows = WgRepo::new(&self.inner.db).list().await?;
        let mut ipam = Ipam::new(subnet)?;
        for row in &rows {
            if let Ok(ip) = row.allowed_ip.parse::<Ipv4Addr>() {
                // Skip out-of-subnet entries (stale config) with a warning.
                match ipam.mark_used(ip) {
                    Ok(()) => {}
                    Err(e) => {
                        tracing::warn!(target: "nsp::wg", peer_id = %row.id, %ip, %e, "skipping stale peer ip")
                    }
                }
            }
        }
        *self.inner.ipam.lock().await = Some(ipam);
        Ok(())
    }

    async fn restore_dns_secondary_in_ipam(
        &self,
        addr: Option<Ipv4Addr>,
    ) -> Result<Option<(Ipv4Addr, u8)>> {
        let Some(addr) = addr else {
            return Ok(None);
        };
        let mut ipam_guard = self.inner.ipam.lock().await;
        let Some(ipam) = ipam_guard.as_mut() else {
            tracing::warn!(
                target: "nsp::wg",
                dns_secondary = %addr,
                "dropping DNS secondary reservation because wg_subnet is unset"
            );
            return Ok(None);
        };
        if !ipam.subnet().contains(addr) {
            tracing::warn!(
                target: "nsp::wg",
                dns_secondary = %addr,
                subnet = %ipam.subnet(),
                "dropping DNS secondary reservation outside current subnet"
            );
            return Ok(None);
        }
        ipam.reserve_dns_secondary(addr)?;
        Ok(Some((addr, ipam.subnet().prefix())))
    }

    async fn peer_stats_map(&self) -> std::collections::HashMap<[u8; 32], BackendPeerStats> {
        if !*self.inner.started.read().await {
            return Default::default();
        }
        match self.inner.backend.list_peer_stats().await {
            Ok(stats) => stats.into_iter().map(|s| (s.public_key, s)).collect(),
            Err(err) => {
                tracing::warn!(target: "nsp::wg", %err, "fetch peer stats");
                Default::default()
            }
        }
    }

    async fn traffic_totals_map(&self) -> std::collections::HashMap<String, WgTrafficSummary> {
        match WgTrafficRepo::new(&self.inner.db).list_summary().await {
            Ok(rows) => rows.into_iter().map(|s| (s.peer_id.clone(), s)).collect(),
            Err(err) => {
                tracing::warn!(target: "nsp::wg", %err, "load persisted traffic totals");
                Default::default()
            }
        }
    }

    fn data_key(&self) -> DataKey {
        self.inner.master_key.data_key()
    }
}

#[async_trait]
impl ReconcileTarget for WgDriver {
    fn name(&self) -> &'static str {
        "wg"
    }

    async fn sync_from_db(&self) -> std::result::Result<(), String> {
        WgDriver::sync_from_db(self)
            .await
            .map_err(|e| e.to_string())
    }
}

#[async_trait]
impl Driver for WgDriver {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::WireGuard
    }

    async fn spawn(&self) -> nsp_core::Result<()> {
        // The `Driver` trait is a lightweight lifecycle hook shared with
        // `ss-driver`; we preload keys + IPAM so the API reports sensible
        // status, but leave the data-plane bring-up to the caller via
        // `WgDriver::spawn_real`. Startup may want to degrade gracefully
        // if the kernel module / TUN isn't available (e.g. unprivileged
        // CI); the caller makes that call.
        self.prepare()
            .await
            .map_err(|e| nsp_core::CoreError::Internal(format!("wg prepare: {e}")))
    }

    async fn status(&self) -> nsp_core::Result<DriverStatus> {
        let running = *self.inner.started.read().await;
        let active = WgRepo::new(&self.inner.db)
            .list()
            .await
            .map_err(|e| nsp_core::CoreError::Internal(format!("wg list: {e}")))?
            .len() as u64;
        Ok(DriverStatus {
            protocol: ProtocolKind::WireGuard,
            running,
            listen_port: Some(self.inner.cfg.listen_port),
            active_clients: active,
        })
    }

    /// Process exit: as `stop`, but the device is left to the network
    /// namespace instead of deleted (see [`WgBackend::release`]).
    async fn shutdown(&self) -> nsp_core::Result<()> {
        self.halt(true)
            .await
            .map_err(|e| nsp_core::CoreError::Internal(format!("wg down: {e}")))
    }
}

fn build_wg_tc_desired_for_peer(
    class_id: u32,
    allowed_ip: Ipv4Addr,
    rate_kbps: u32,
    wg_iface: &str,
) -> [DesiredClass; 2] {
    [
        DesiredClass {
            class_dev: wg_iface.to_owned(),
            redirect_from: None,
            direction: Direction::Egress,
            class_id,
            rate_kbps: u64::from(rate_kbps),
            filter: FilterSpec::DstIp(allowed_ip),
        },
        DesiredClass {
            class_dev: format!("nsp-ifb-{wg_iface}"),
            redirect_from: Some(wg_iface.to_owned()),
            direction: Direction::Ingress,
            class_id,
            rate_kbps: u64::from(rate_kbps),
            filter: FilterSpec::SrcIp(allowed_ip),
        },
    ]
}

fn row_into_view(
    row: WgPeerRow,
    stats: &std::collections::HashMap<[u8; 32], BackendPeerStats>,
    totals: &std::collections::HashMap<String, WgTrafficSummary>,
) -> Result<PeerView> {
    let ip = row
        .allowed_ip
        .parse::<Ipv4Addr>()
        .map_err(|e| WgError::Invalid(format!("allowed_ip `{}`: {e}", row.allowed_ip)))?;
    let endpoint = row
        .endpoint
        .as_ref()
        .and_then(|s| s.parse::<SocketAddr>().ok());
    let keepalive = row.keepalive.map(|k| k.clamp(0, u16::MAX as i64) as u16);

    let (rx_bytes, tx_bytes, last_handshake_secs) = match stats.get(&row.public_key) {
        Some(s) => (
            s.rx_bytes,
            s.tx_bytes,
            s.last_handshake.map(|d| d.as_secs()),
        ),
        None => (0, 0, None),
    };
    let (total_rx, total_tx) = match totals.get(&row.id) {
        Some(t) => (t.total_rx_bytes, t.total_tx_bytes),
        None => (0, 0),
    };

    Ok(PeerView {
        id: row.id,
        user_id: row.user_id,
        name: row.name,
        label: row.label,
        public_key: PublicKey::from(row.public_key),
        allowed_ip: ip,
        endpoint,
        keepalive,
        has_psk: row.preshared_key_enc.is_some(),
        created_at: row.created_at,
        updated_at: row.updated_at,
        rx_bytes,
        tx_bytes,
        last_handshake_secs,
        total_rx_bytes: total_rx,
        total_tx_bytes: total_tx,
    })
}

fn normalize_user_peer_label(label: Option<String>) -> Result<Option<String>> {
    let Some(label) = label else {
        return Ok(None);
    };
    let label = label.trim();
    if label.is_empty() {
        return Ok(None);
    }
    if label.chars().count() > 64 {
        return Err(WgError::Invalid("wg-invalid-label".to_owned()));
    }
    Ok(Some(label.to_owned()))
}

/// SQLite-backed [`PeerResolver`] that the userspace backend uses to
/// fetch peers on demand. Holds an `Arc<MasterKey>` so the cached
/// `DataKey` stays bound to the live key rotation, and a clone of the
/// SQLite pool so resolves can run on the runtime without holding the
/// driver handle.
#[derive(Debug)]
struct DbPeerResolver {
    pool: Pool,
    master_key: Arc<MasterKey>,
    install_guard: Arc<Mutex<()>>,
}

impl DbPeerResolver {
    fn new(pool: Pool, master_key: Arc<MasterKey>, install_guard: Arc<Mutex<()>>) -> Self {
        Self {
            pool,
            master_key,
            install_guard,
        }
    }
}

#[async_trait]
impl PeerResolver for DbPeerResolver {
    async fn resolve(&self, public_key: [u8; 32]) -> Result<Option<BackendPeer>> {
        let row = WgRepo::new(&self.pool)
            .find_by_public_key(&public_key)
            .await?;
        match row {
            Some(row) => Ok(Some(peer_row_to_backend(&row, self.master_key.data_key())?)),
            None => Ok(None),
        }
    }

    async fn is_current(&self, peer: &BackendPeer) -> Result<bool> {
        let row = WgRepo::new(&self.pool)
            .find_by_public_key(&peer.public_key)
            .await?;
        match row {
            Some(row) => row_matches_backend_peer(&row, self.master_key.data_key(), peer),
            None => Ok(false),
        }
    }

    fn install_guard(&self) -> Option<Arc<Mutex<()>>> {
        Some(Arc::clone(&self.install_guard))
    }
}

fn peer_row_to_backend(row: &WgPeerRow, key: DataKey) -> Result<BackendPeer> {
    let allowed_ip: Ipv4Addr = row
        .allowed_ip
        .parse()
        .map_err(|e| WgError::Invalid(format!("peer allowed_ip: {e}")))?;
    let endpoint = row
        .endpoint
        .as_ref()
        .and_then(|s| s.parse::<SocketAddr>().ok());
    let preshared_key = row_preshared_key(row, key)?;
    let keepalive = row.keepalive.map(|k| k.clamp(0, u16::MAX as i64) as u16);
    Ok(BackendPeer {
        public_key: row.public_key,
        allowed_ip,
        endpoint,
        keepalive,
        preshared_key,
    })
}

fn row_preshared_key(row: &WgPeerRow, key: DataKey) -> Result<Option<[u8; 32]>> {
    let Some(enc) = row.preshared_key_enc.as_ref() else {
        return Ok(None);
    };
    let bytes = key.open(enc)?;
    let arr = <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| WgError::Invalid("PSK length != 32".into()))?;
    Ok(Some(arr))
}

fn row_matches_backend_peer(row: &WgPeerRow, key: DataKey, peer: &BackendPeer) -> Result<bool> {
    let allowed_ip: Ipv4Addr = row
        .allowed_ip
        .parse()
        .map_err(|e| WgError::Invalid(format!("peer allowed_ip: {e}")))?;
    Ok(row.public_key == peer.public_key
        && allowed_ip == peer.allowed_ip
        && row_preshared_key(row, key)? == peer.preshared_key)
}

fn row_matches_live_peer(row: &WgPeerRow, key: DataKey, stat: &BackendPeerStats) -> Result<bool> {
    let allowed_ip: Ipv4Addr = row
        .allowed_ip
        .parse()
        .map_err(|e| WgError::Invalid(format!("peer allowed_ip: {e}")))?;
    Ok(row.public_key == stat.public_key
        && stat.allowed_ip == Some(allowed_ip)
        && row_preshared_key(row, key)? == stat.preshared_key)
}

fn new_static_secret() -> StaticSecret {
    StaticSecret::random_from_rng(rand::thread_rng())
}

/// Settle on the client keypair based on caller intent. If the caller
/// supplied a public key, use it verbatim; otherwise generate a fresh
/// keypair and return the private half for one-shot delivery.
fn resolve_client_keypair(
    caller_public_key: Option<[u8; 32]>,
) -> Result<([u8; 32], Option<[u8; 32]>)> {
    match caller_public_key {
        Some(pk) => Ok((pk, None)),
        None => {
            let secret = new_static_secret();
            let public = PublicKey::from(&secret);
            Ok((public.to_bytes(), Some(secret.to_bytes())))
        }
    }
}

/// Resolve the egress interface name. Priority:
///   1. `override` — value from config.
///   2. `/proc/net/route` — first entry with a default route (`Destination` =
///      `00000000`).
///   3. Static fallback `eth0` so tests / containers without `/proc/net/route`
///      still end up with a usable rule.
fn resolve_wan_interface(override_name: Option<&str>) -> String {
    if let Some(name) = override_name {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    detect_default_route_interface().unwrap_or_else(|| "eth0".to_owned())
}

fn detect_default_route_interface() -> Option<String> {
    let text = std::fs::read_to_string("/proc/net/route").ok()?;
    for line in text.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let iface = cols.next()?;
        let dest = cols.next()?;
        if dest == "00000000" {
            return Some(iface.to_owned());
        }
    }
    None
}

/// Whether `ip` falls in one of the RFC1918 private ranges.
fn is_rfc1918(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}

/// Check whether any persisted peer already owns `ip`.
async fn peer_ip_in_use(db: &Pool, ip: Ipv4Addr) -> Result<bool> {
    let s = ip.to_string();
    let row: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM wg_peers WHERE allowed_ip = ? LIMIT 1")
        .bind(&s)
        .fetch_optional(db)
        .await
        .map_err(|e| WgError::Db(nsp_db::DbError::Sqlx(e)))?;
    Ok(row.is_some())
}

#[cfg(test)]
mod tests {
    //! P11 coverage audit: this section covers WG tc class-id lifecycle
    //! during peer reconciliation. Stop cleanup is already covered by
    //! `wg_driver_stop_clears_tc_owner_rules`.

    use super::*;
    use crate::tc_desired::WgClassIdAllocator;
    use nsp_netctl::{
        DesiredClass, Direction, FilterSpec, NetctlError, OwnerRanges, ReconcileReport,
        Result as NetctlResult, TcManager, TcOwner,
    };
    use secrecy::SecretString;

    fn master_key() -> Arc<MasterKey> {
        let gen = MasterKey::generate();
        let b64 = SecretString::from(gen.to_base64());
        Arc::new(MasterKey::from_base64(&b64).unwrap())
    }

    async fn pool() -> (tempfile::TempDir, Pool) {
        let dir = tempfile::Builder::new()
            .prefix("nsp-wg-test-")
            .tempdir()
            .expect("temp dir");
        let pool = nsp_db::open(&dir.path().join("t.db"))
            .await
            .expect("open db");
        (dir, pool)
    }

    fn cfg() -> WgConfig {
        WgConfig {
            interface: "wg-test".into(),
            listen_port: 51820,
            subnet: Some("10.66.66.0/24".parse().unwrap()),
            endpoint_host: Some("vpn.example.com".into()),
            wan_interface: None,
            backend: BackendKind::Userspace,
        }
    }

    fn cfg_no_subnet() -> WgConfig {
        WgConfig {
            interface: "wg-test".into(),
            listen_port: 51820,
            subnet: None,
            endpoint_host: Some("vpn.example.com".into()),
            wan_interface: None,
            backend: BackendKind::Userspace,
        }
    }

    fn cfg_for_backend(backend: BackendKind) -> WgConfig {
        WgConfig { backend, ..cfg() }
    }

    fn resolved_backend(kind: BackendKind) -> ResolvedBackend {
        ResolvedBackend {
            requested: kind,
            effective: kind,
        }
    }

    async fn seed_tunnel_peer(driver: &WgDriver, user_id: &str) -> PeerView {
        nsp_db::UsersRepo::new(&driver.inner.db)
            .create(user_id, user_id, None, None)
            .await
            .expect("create user");
        driver
            .add_user_peer(user_id, UserPeerCreate::default())
            .await
            .expect("add peer")
            .0
    }

    #[tokio::test]
    async fn managed_revocation_reap_confirms_through_the_configured_channel() {
        let (_dir, pool) = pool().await;
        let (tx, mut rx) = mpsc::channel(1);
        let driver = WgDriver::new(cfg(), pool, master_key(), Some(tx));
        let consumer = tokio::spawn(async move {
            let reap = rx.recv().await.unwrap();
            assert_eq!(reap.bridge_slot_key, BridgeSlotKey([7; 32]));
            reap.acknowledged.unwrap().send(()).unwrap();
        });
        driver.confirm_managed_tunnel_reap([7; 32]).await.unwrap();
        consumer.await.unwrap();
    }

    #[tokio::test]
    async fn managed_revocation_reap_closed_channel_fails() {
        let (_dir, pool) = pool().await;
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let driver = WgDriver::new(cfg(), pool, master_key(), Some(tx));
        assert!(driver.confirm_managed_tunnel_reap([7; 32]).await.is_err());
    }

    #[tokio::test]
    async fn managed_revocation_reap_dropped_acknowledgment_fails() {
        let (_dir, pool) = pool().await;
        let (tx, mut rx) = mpsc::channel(1);
        let driver = WgDriver::new(cfg(), pool, master_key(), Some(tx));
        let consumer = tokio::spawn(async move {
            drop(rx.recv().await.unwrap());
        });
        assert!(driver.confirm_managed_tunnel_reap([7; 32]).await.is_err());
        consumer.await.unwrap();
    }

    #[tokio::test]
    async fn managed_revocation_reap_timeout_fails() {
        let (_dir, pool) = pool().await;
        let (tx, mut rx) = mpsc::channel(1);
        let driver = WgDriver::new(cfg(), pool, master_key(), Some(tx));
        let revoke = driver.confirm_managed_tunnel_reap([7; 32]);
        let hold = async {
            let _reap = rx.recv().await.unwrap();
            std::future::pending::<()>().await;
        };
        tokio::pin!(revoke, hold);
        tokio::select! {
            result = &mut revoke => assert!(result.is_err()),
            _ = &mut hold => panic!("consumer must retain the unanswered acknowledgment"),
        }
    }

    #[tokio::test]
    async fn managed_revocation_reap_without_a_gateway_is_confirmed() {
        let (_dir, pool) = pool().await;
        let driver = WgDriver::new(cfg(), pool, master_key(), None);
        driver.confirm_managed_tunnel_reap([7; 32]).await.unwrap();
    }

    #[tokio::test]
    async fn disable_peer_tunnel_sends_reap_before_clearing_hash() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let (tx, mut rx) = mpsc::channel(64);
        let driver = WgDriver::new(cfg(), pool.clone(), mk, Some(tx));
        driver.prepare().await.unwrap();
        let peer = seed_tunnel_peer(&driver, "u-tunnel-disable").await;

        driver
            .enable_peer_tunnel(&peer.id)
            .await
            .expect("enable tunnel");
        let old_hash = WgRepo::new(&pool)
            .tunnel_lookup_hash_for_peer(&peer.id)
            .await
            .expect("read hash")
            .expect("hash");
        driver
            .disable_peer_tunnel(&peer.id)
            .await
            .expect("disable tunnel");

        let reap = rx.recv().await.expect("reap notification");
        assert_eq!(reap.bridge_slot_key, BridgeSlotKey(old_hash));
        assert_eq!(reap.reason, BridgeReapReason::Disabled);
        assert!(WgRepo::new(&pool)
            .tunnel_lookup_hash_for_peer(&peer.id)
            .await
            .expect("read cleared hash")
            .is_none());
    }

    #[tokio::test]
    async fn enable_peer_tunnel_reaps_prior_bridge_when_already_enabled() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let (tx, mut rx) = mpsc::channel(64);
        let driver = WgDriver::new(cfg(), pool.clone(), mk, Some(tx));
        driver.prepare().await.unwrap();
        let peer = seed_tunnel_peer(&driver, "u-tunnel-enable-again").await;

        driver
            .enable_peer_tunnel(&peer.id)
            .await
            .expect("enable tunnel");
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        let old_hash = WgRepo::new(&pool)
            .tunnel_lookup_hash_for_peer(&peer.id)
            .await
            .expect("read old hash")
            .expect("old hash");

        let refreshed = driver
            .enable_peer_tunnel(&peer.id)
            .await
            .expect("re-enable tunnel");
        assert_ne!(refreshed.psk, [0; 32]);

        let reap = rx.recv().await.expect("reap notification");
        assert_eq!(reap.bridge_slot_key, BridgeSlotKey(old_hash));
        assert_eq!(reap.reason, BridgeReapReason::Rotated);
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn rotate_peer_tunnel_drops_reap_when_channel_is_full() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let (tx, mut rx) = mpsc::channel(1);
        tx.try_send(BridgeReap {
            bridge_slot_key: BridgeSlotKey([9; 32]),
            reason: BridgeReapReason::AdminClose,
            acknowledged: None,
        })
        .expect("fill channel");
        let driver = WgDriver::new(cfg(), pool, mk, Some(tx));
        driver.prepare().await.unwrap();
        let peer = seed_tunnel_peer(&driver, "u-tunnel-rotate").await;
        driver
            .enable_peer_tunnel(&peer.id)
            .await
            .expect("enable tunnel");

        let rotated = driver
            .rotate_peer_tunnel(&peer.id)
            .await
            .expect("rotate tunnel");
        assert_ne!(rotated.psk, [0; 32]);
        let only = rx.try_recv().expect("pre-filled reap remains");
        assert_eq!(only.bridge_slot_key, BridgeSlotKey([9; 32]));
        assert!(rx.try_recv().is_err());
    }

    #[derive(Default)]
    struct MockTcManager {
        applies: tokio::sync::Mutex<Vec<(TcOwner, Vec<DesiredClass>)>>,
        remove_owners: tokio::sync::Mutex<Vec<TcOwner>>,
        apply_error: StdMutex<Option<String>>,
        dev_root_available: StdMutex<std::collections::BTreeMap<String, bool>>,
        dev_root_probes: StdMutex<Vec<String>>,
    }

    impl MockTcManager {
        fn set_dev_root_available(&self, dev: &str, available: bool) {
            self.dev_root_available
                .lock()
                .unwrap()
                .insert(dev.to_owned(), available);
        }

        fn dev_root_probes(&self) -> Vec<String> {
            self.dev_root_probes.lock().unwrap().clone()
        }

        async fn applies(&self) -> Vec<(TcOwner, Vec<DesiredClass>)> {
            self.applies.lock().await.clone()
        }

        async fn remove_owners(&self) -> Vec<TcOwner> {
            self.remove_owners.lock().await.clone()
        }

        fn set_apply_error(&self, error: &str) {
            *self.apply_error.lock().unwrap() = Some(error.to_owned());
        }
    }

    #[async_trait]
    impl TcManager for MockTcManager {
        fn owner_ranges(owner: TcOwner) -> OwnerRanges
        where
            Self: Sized,
        {
            owner.ranges()
        }

        async fn apply(&self, owner: TcOwner, desired: Vec<DesiredClass>) -> NetctlResult<()> {
            self.applies.lock().await.push((owner, desired));
            if let Some(error) = self.apply_error.lock().unwrap().clone() {
                return Err(NetctlError::Rejected(error));
            }
            Ok(())
        }

        async fn ensure_dev_root(&self, dev: &str) -> NetctlResult<bool> {
            self.dev_root_probes.lock().unwrap().push(dev.to_owned());
            Ok(self
                .dev_root_available
                .lock()
                .unwrap()
                .get(dev)
                .copied()
                .unwrap_or(true))
        }

        async fn reconcile(&self) -> NetctlResult<ReconcileReport> {
            Ok(ReconcileReport::default())
        }

        async fn remove_owner(&self, owner: TcOwner) -> NetctlResult<()> {
            self.remove_owners.lock().await.push(owner);
            Ok(())
        }
    }

    #[tokio::test]
    async fn wg_driver_can_call_tc_manager_with_wg_owner() {
        let tc = MockTcManager::default();
        let ranges = MockTcManager::owner_ranges(TcOwner::WgDriver);
        assert_eq!((ranges.class_min, ranges.class_max), (0x2000, 0x2fff));

        tc.apply(TcOwner::WgDriver, Vec::new()).await.unwrap();

        let applies = tc.applies().await;
        assert_eq!(applies, vec![(TcOwner::WgDriver, Vec::new())]);
    }

    #[tokio::test]
    async fn install_baseline_tc_probes_wg_interface_not_nsp_ifb_prefix() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let tc = Arc::new(MockTcManager::default());
        let driver = WgDriver::new(cfg_for_backend(BackendKind::Kernel), pool, mk, None)
            .with_tc_manager(tc.clone());

        driver.install_baseline_tc().await;

        assert_eq!(tc.dev_root_probes(), vec!["wg-test".to_owned()]);
        assert!(driver.wg_tc_available().await);
    }

    /// Records the rule specs the driver registers, as the persisted rule
    /// set of its one source: `remove_by_source` drops them.
    #[derive(Default)]
    struct RecordingIptables {
        rules: tokio::sync::Mutex<Vec<nsp_netctl::RuleSpec>>,
    }

    #[async_trait::async_trait]
    impl nsp_netctl::IptablesManager for RecordingIptables {
        async fn register(
            &self,
            _source: nsp_netctl::Source,
            rules: Vec<nsp_netctl::RuleSpec>,
            _opts: nsp_netctl::RegisterOptions,
        ) -> NetctlResult<Vec<nsp_netctl::StoredRule>> {
            self.rules.lock().await.extend(rules);
            Ok(Vec::new())
        }
        async fn remove_by_source(&self, _source: nsp_netctl::Source) -> NetctlResult<usize> {
            let mut rules = self.rules.lock().await;
            let removed = rules.len();
            rules.clear();
            Ok(removed)
        }
        async fn remove_user_rule(&self, _id: &str) -> NetctlResult<()> {
            Ok(())
        }
        async fn remove_control_rule(&self, _id: &str) -> NetctlResult<()> {
            Ok(())
        }
        async fn list(
            &self,
            _filter: nsp_netctl::ListFilter,
        ) -> NetctlResult<Vec<nsp_netctl::StoredRule>> {
            Ok(Vec::new())
        }
        async fn verify(
            &self,
            _spec: &nsp_netctl::RuleSpec,
            _opts: nsp_netctl::RegisterOptions,
        ) -> NetctlResult<()> {
            Ok(())
        }
        async fn reconcile(&self) -> NetctlResult<ReconcileReport> {
            Ok(ReconcileReport::default())
        }
    }

    async fn baseline_specs(driver: &WgDriver) -> Vec<(String, String, String)> {
        let recorder = Arc::new(RecordingIptables::default());
        driver.set_iptables(recorder.clone()).await;
        driver.install_baseline_rules().await;
        let rules = recorder.rules.lock().await;
        rules
            .iter()
            .map(|r| (r.table.clone(), r.chain.clone(), r.spec.clone()))
            .collect()
    }

    #[tokio::test]
    async fn baseline_rules_clamp_mss_and_redirect_dns_when_configured() {
        let (_dir, pool) = pool().await;
        let driver = WgDriver::new(cfg(), pool, master_key(), None)
            .with_tcp_mss(1300)
            .with_dns_redirect(Ipv4Addr::new(10, 66, 66, 1));

        let specs = baseline_specs(&driver).await;

        for dir in ["-i", "-o"] {
            let spec =
                format!("{dir} wg-test -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1300");
            assert!(
                specs.contains(&("mangle".into(), "FORWARD".into(), spec.clone())),
                "{spec} missing from {specs:?}"
            );
        }
        let dnat = "-i wg-test -p udp --dport 53 -m addrtype ! --dst-type LOCAL -j DNAT --to-destination 10.66.66.1";
        assert!(
            specs.contains(&("nat".into(), "PREROUTING".into(), dnat.into())),
            "{specs:?}"
        );
    }

    #[tokio::test]
    async fn baseline_rules_replace_those_a_previous_run_left() {
        let (_dir, pool) = pool().await;
        let driver = WgDriver::new(cfg(), pool, master_key(), None).with_tcp_mss(1300);
        let recorder = Arc::new(RecordingIptables::default());
        driver.set_iptables(recorder.clone()).await;

        // A run that exited without `stop` leaves its persisted rules,
        // which the next start finds before installing its own.
        driver.install_baseline_rules().await;
        let one_copy = recorder.rules.lock().await.len();
        driver.install_baseline_rules().await;

        assert_eq!(recorder.rules.lock().await.len(), one_copy);
    }

    #[tokio::test]
    async fn baseline_rules_without_settings_stay_as_before() {
        let (_dir, pool) = pool().await;
        let driver = WgDriver::new(cfg(), pool, master_key(), None);

        let specs = baseline_specs(&driver).await;

        assert_eq!(specs.len(), 3, "{specs:?}");
        assert!(specs
            .iter()
            .all(|(table, _, _)| table == "nat" || table == "filter"));
        assert!(!specs
            .iter()
            .any(|(_, _, spec)| spec.contains("TCPMSS") || spec.contains("DNAT")));
    }

    #[tokio::test]
    async fn install_baseline_rules_sets_wg_tc_available_false_when_probe_fails() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let tc = Arc::new(MockTcManager::default());
        tc.set_dev_root_available("wg-test", false);
        let driver = WgDriver::new(cfg_for_backend(BackendKind::Kernel), pool, mk, None)
            .with_tc_manager(tc.clone());
        *driver.inner.wg_tc_available.write().await = true;

        driver.install_baseline_rules().await;

        assert!(!*driver.inner.wg_tc_available.read().await);
        assert_eq!(tc.dev_root_probes(), vec!["wg-test".to_owned()]);
    }

    #[tokio::test]
    async fn install_baseline_rules_sets_wg_tc_available_true_when_wg_probe_succeeds() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let tc = Arc::new(MockTcManager::default());
        tc.set_dev_root_available("nsp-ifb-wg-test", false);
        let driver = WgDriver::new(cfg_for_backend(BackendKind::Kernel), pool, mk, None)
            .with_tc_manager(tc.clone());
        *driver.inner.wg_tc_available.write().await = true;

        driver.install_baseline_rules().await;

        assert!(*driver.inner.wg_tc_available.read().await);
        assert_eq!(tc.dev_root_probes(), vec!["wg-test".to_owned()]);
    }

    #[tokio::test]
    async fn spawn_real_runs_tc_probe_on_userspace_backend() {
        // tc shapes on the userspace TUN device as on the kernel device.
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let backend = Arc::new(CannedBackend::new());
        let tc = Arc::new(MockTcManager::default());
        let driver = WgDriver::with_backend(
            cfg(),
            pool,
            mk,
            backend as Arc<dyn WgBackend>,
            resolved_backend(BackendKind::Userspace),
        )
        .with_tc_manager(tc.clone());

        driver.spawn_real().await.expect("spawn");

        assert!(driver.wg_tc_available().await);
        assert_eq!(tc.dev_root_probes(), vec!["wg-test".to_owned()]);
    }

    #[tokio::test]
    async fn spawn_real_runs_tc_probe_on_kernel_backend() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let backend = Arc::new(CannedBackend::with_kind(BackendKind::Kernel));
        let tc = Arc::new(MockTcManager::default());
        let driver = WgDriver::with_backend(
            cfg_for_backend(BackendKind::Kernel),
            pool,
            mk,
            backend as Arc<dyn WgBackend>,
            resolved_backend(BackendKind::Kernel),
        )
        .with_tc_manager(tc.clone());

        driver.spawn_real().await.expect("spawn");

        assert!(driver.wg_tc_available().await);
        assert_eq!(tc.dev_root_probes(), vec!["wg-test".to_owned()]);
    }

    #[tokio::test]
    async fn spawn_real_applies_persisted_rates_synchronously_before_returning() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let seed_driver = WgDriver::new(cfg(), pool.clone(), Arc::clone(&mk), None);
        seed_driver.prepare().await.unwrap();
        let (peer, _) = seed_driver.add_peer(PeerCreate::default()).await.unwrap();
        WgRepo::new(&pool).set_rate(&peer.id, 1_500).await.unwrap();

        let backend = Arc::new(CannedBackend::with_kind(BackendKind::Kernel));
        // The peer is active: only active peers are shaped.
        backend.set_stats(vec![stat(&peer, Some(5))]).await;
        let tc = Arc::new(MockTcManager::default());
        let driver = WgDriver::with_backend(
            cfg_for_backend(BackendKind::Kernel),
            pool,
            mk,
            backend as Arc<dyn WgBackend>,
            resolved_backend(BackendKind::Kernel),
        )
        .with_tc_manager(tc.clone());

        driver.spawn_real().await.expect("spawn");

        let applies = tc.applies().await;
        let (owner, desired) = applies.last().expect("tc apply recorded");
        assert_eq!(*owner, TcOwner::WgDriver);
        assert!(desired.iter().any(|class| {
            class.rate_kbps == 1_500
                && class.filter == FilterSpec::DstIp(peer.allowed_ip)
                && class.direction == Direction::Egress
        }));
        assert!(desired.iter().any(|class| {
            class.rate_kbps == 1_500
                && class.filter == FilterSpec::SrcIp(peer.allowed_ip)
                && class.direction == Direction::Ingress
        }));
    }

    #[tokio::test]
    async fn spawn_real_degrades_when_persisted_rate_apply_fails() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let seed_driver = WgDriver::new(cfg(), pool.clone(), Arc::clone(&mk), None);
        seed_driver.prepare().await.unwrap();
        let (peer, _) = seed_driver.add_peer(PeerCreate::default()).await.unwrap();
        WgRepo::new(&pool).set_rate(&peer.id, 1_500).await.unwrap();

        let backend = Arc::new(CannedBackend::with_kind(BackendKind::Kernel));
        let tc = Arc::new(MockTcManager::default());
        tc.set_apply_error("injected apply failure");
        let driver = WgDriver::with_backend(
            cfg_for_backend(BackendKind::Kernel),
            pool,
            mk,
            backend.clone() as Arc<dyn WgBackend>,
            resolved_backend(BackendKind::Kernel),
        )
        .with_tc_manager(tc.clone());

        driver.spawn_real().await.expect("spawn degrades");

        assert!(driver.is_running().await);
        assert!(driver.wg_tc_available().await);
        assert!(driver.wg_tc_apply_degraded().await);
        assert_eq!(backend.up_calls(), 1);
        assert_eq!(tc.applies().await.len(), 1);

        driver.spawn_real().await.expect("second spawn is no-op");
        assert_eq!(backend.up_calls(), 1);
    }

    #[test]
    fn normalize_user_peer_label_counts_chars_not_bytes() {
        let cjk = "你".repeat(64);
        assert!(cjk.len() > 64);
        assert_eq!(
            normalize_user_peer_label(Some(cjk.clone()))
                .unwrap()
                .as_deref(),
            Some(cjk.as_str())
        );

        let err = normalize_user_peer_label(Some("a".repeat(65))).expect_err("65 chars must fail");
        assert!(matches!(
            err,
            WgError::Invalid(msg) if msg == "wg-invalid-label"
        ));
        assert_eq!(
            normalize_user_peer_label(Some("x".to_owned()))
                .unwrap()
                .as_deref(),
            Some("x")
        );
        assert!(normalize_user_peer_label(Some(" \t\n ".to_owned()))
            .unwrap()
            .is_none());
    }

    fn stat(peer: &PeerView, handshake_secs: Option<u64>) -> BackendPeerStats {
        BackendPeerStats {
            public_key: *peer.public_key.as_bytes(),
            allowed_ip: Some(peer.allowed_ip),
            preshared_key: None,
            rx_bytes: 0,
            tx_bytes: 0,
            last_handshake: handshake_secs.map(std::time::Duration::from_secs),
        }
    }

    /// A driver over a canned backend with a recording tc manager and two
    /// peers rated 1500 kbit/s.
    async fn rated_pair() -> (
        tempfile::TempDir,
        WgDriver,
        Arc<CannedBackend>,
        Arc<MockTcManager>,
        PeerView,
        PeerView,
    ) {
        let (dir, pool) = pool().await;
        let backend = Arc::new(CannedBackend::new());
        let tc = Arc::new(MockTcManager::default());
        let driver = WgDriver::with_backend(
            cfg(),
            pool.clone(),
            master_key(),
            backend.clone() as Arc<dyn WgBackend>,
            resolved_backend(BackendKind::Userspace),
        )
        .with_tc_manager(tc.clone());
        driver.prepare().await.unwrap();
        *driver.inner.wg_tc_available.write().await = true;
        *driver.inner.started.write().await = true;
        let (a, _) = driver.add_peer(PeerCreate::default()).await.unwrap();
        let (b, _) = driver.add_peer(PeerCreate::default()).await.unwrap();
        WgRepo::new(&pool).set_rate(&a.id, 1_500).await.unwrap();
        WgRepo::new(&pool).set_rate(&b.id, 1_500).await.unwrap();
        (dir, driver, backend, tc, a, b)
    }

    fn shaped_ips(desired: &[DesiredClass]) -> std::collections::BTreeSet<String> {
        desired
            .iter()
            .map(|class| match &class.filter {
                FilterSpec::DstIp(ip) | FilterSpec::SrcIp(ip) => ip.to_string(),
                other => format!("{other:?}"),
            })
            .collect()
    }

    #[tokio::test]
    async fn only_active_rated_peers_are_shaped() {
        let (_dir, driver, backend, tc, a, b) = rated_pair().await;
        backend
            .set_stats(vec![stat(&a, Some(30)), stat(&b, Some(600))])
            .await;

        driver.apply_rate_caps().await.unwrap();

        let applies = tc.applies().await;
        let (_, desired) = applies.last().expect("apply call recorded");
        assert_eq!(
            desired.len(),
            2,
            "egress and ingress for the active peer only"
        );
        assert_eq!(shaped_ips(desired), [a.allowed_ip.to_string()].into());
    }

    #[tokio::test]
    async fn the_rate_refresher_follows_activity_changes() {
        let (_dir, driver, backend, tc, a, b) = rated_pair().await;
        backend
            .set_stats(vec![stat(&a, Some(30)), stat(&b, None)])
            .await;
        driver.apply_rate_caps().await.unwrap();
        let before = tc.applies().await.len();

        // Nothing changed: no apply.
        driver.refresh_rate_caps().await.unwrap();
        assert_eq!(tc.applies().await.len(), before);

        // b becomes active, a goes idle.
        backend
            .set_stats(vec![stat(&a, Some(400)), stat(&b, Some(5))])
            .await;
        driver.refresh_rate_caps().await.unwrap();
        let applies = tc.applies().await;
        assert_eq!(applies.len(), before + 1);
        assert_eq!(
            shaped_ips(&applies.last().unwrap().1),
            [b.allowed_ip.to_string()].into()
        );
    }

    #[tokio::test]
    async fn peer_apply_emits_tc_desired_classes_for_rated_peer() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let tc = Arc::new(MockTcManager::default());
        let driver = WgDriver::new(cfg(), pool.clone(), mk, None).with_tc_manager(tc.clone());
        driver.prepare().await.unwrap();
        *driver.inner.wg_tc_available.write().await = true;

        let (peer, _) = driver.add_peer(PeerCreate::default()).await.unwrap();
        WgRepo::new(&pool).set_rate(&peer.id, 1_500).await.unwrap();
        driver.sync_from_db().await.unwrap();

        let class_id = driver
            .inner
            .wg_class_ids
            .lock()
            .await
            .get(peer.allowed_ip)
            .expect("class id allocated");
        let applies = tc.applies().await;
        let (owner, desired) = applies.last().expect("apply call recorded");
        assert_eq!(*owner, TcOwner::WgDriver);
        assert_eq!(
            desired,
            &vec![
                DesiredClass {
                    class_dev: "wg-test".to_owned(),
                    redirect_from: None,
                    direction: Direction::Egress,
                    class_id,
                    rate_kbps: 1_500,
                    filter: FilterSpec::DstIp(peer.allowed_ip),
                },
                DesiredClass {
                    class_dev: "nsp-ifb-wg-test".to_owned(),
                    redirect_from: Some("wg-test".to_owned()),
                    direction: Direction::Ingress,
                    class_id,
                    rate_kbps: 1_500,
                    filter: FilterSpec::SrcIp(peer.allowed_ip),
                },
            ]
        );
    }

    #[tokio::test]
    async fn peer_apply_omits_zero_rate_peers_from_desired_set() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let tc = Arc::new(MockTcManager::default());
        let driver = WgDriver::new(cfg(), pool, mk, None).with_tc_manager(tc.clone());
        driver.prepare().await.unwrap();
        *driver.inner.wg_tc_available.write().await = true;

        driver.add_peer(PeerCreate::default()).await.unwrap();

        let applies = tc.applies().await;
        let (owner, desired) = applies.last().expect("apply call recorded");
        assert_eq!(*owner, TcOwner::WgDriver);
        assert!(desired.is_empty());
    }

    #[tokio::test]
    async fn desired_set_rebuild_releases_allocator_entries_for_rate_cleared_peers() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let tc = Arc::new(MockTcManager::default());
        let driver = WgDriver::new(cfg(), pool.clone(), mk, None).with_tc_manager(tc.clone());
        driver.prepare().await.unwrap();
        *driver.inner.wg_tc_available.write().await = true;

        let (peer, _) = driver.add_peer(PeerCreate::default()).await.unwrap();
        WgRepo::new(&pool).set_rate(&peer.id, 1_500).await.unwrap();
        driver.apply_wg_tc_desired_locked().await.unwrap();
        assert!(driver
            .inner
            .wg_class_ids
            .lock()
            .await
            .get(peer.allowed_ip)
            .is_some());

        WgRepo::new(&pool).set_rate(&peer.id, 0).await.unwrap();
        driver.apply_wg_tc_desired_locked().await.unwrap();

        assert!(driver
            .inner
            .wg_class_ids
            .lock()
            .await
            .get(peer.allowed_ip)
            .is_none());
        let applies = tc.applies().await;
        let (_, desired) = applies.last().expect("apply call recorded");
        assert!(desired.is_empty());
    }

    #[tokio::test]
    async fn desired_set_rebuild_releases_allocator_entries_for_removed_peers() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let tc = Arc::new(MockTcManager::default());
        let driver = WgDriver::new(cfg(), pool.clone(), mk, None).with_tc_manager(tc.clone());
        driver.prepare().await.unwrap();
        *driver.inner.wg_tc_available.write().await = true;

        let (peer, _) = driver.add_peer(PeerCreate::default()).await.unwrap();
        WgRepo::new(&pool).set_rate(&peer.id, 1_500).await.unwrap();
        driver.apply_wg_tc_desired_locked().await.unwrap();
        assert!(driver
            .inner
            .wg_class_ids
            .lock()
            .await
            .get(peer.allowed_ip)
            .is_some());

        WgRepo::new(&pool).delete(&peer.id).await.unwrap();
        driver.apply_wg_tc_desired_locked().await.unwrap();

        assert!(driver
            .inner
            .wg_class_ids
            .lock()
            .await
            .get(peer.allowed_ip)
            .is_none());
        let applies = tc.applies().await;
        let (_, desired) = applies.last().expect("apply call recorded");
        assert!(desired.is_empty());
    }

    #[tokio::test]
    async fn peer_apply_releases_class_id_on_remove_peer() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let tc = Arc::new(MockTcManager::default());
        let driver = WgDriver::new(cfg(), pool.clone(), mk, None).with_tc_manager(tc.clone());
        driver.prepare().await.unwrap();
        *driver.inner.wg_tc_available.write().await = true;

        let (peer, _) = driver.add_peer(PeerCreate::default()).await.unwrap();
        WgRepo::new(&pool).set_rate(&peer.id, 1_500).await.unwrap();
        driver.sync_from_db().await.unwrap();
        assert!(driver
            .inner
            .wg_class_ids
            .lock()
            .await
            .get(peer.allowed_ip)
            .is_some());

        driver.remove_peer(&peer.id).await.unwrap();

        assert!(driver
            .inner
            .wg_class_ids
            .lock()
            .await
            .get(peer.allowed_ip)
            .is_none());
        let applies = tc.applies().await;
        let (_, desired) = applies.last().expect("apply call recorded");
        assert!(!desired.iter().any(|class| {
            class.filter == FilterSpec::DstIp(peer.allowed_ip)
                || class.filter == FilterSpec::SrcIp(peer.allowed_ip)
        }));
    }

    #[tokio::test]
    async fn peer_apply_updates_class_id_when_allowed_ip_changes_for_same_user() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let backend = Arc::new(CannedBackend::with_kind(BackendKind::Kernel));
        let tc = Arc::new(MockTcManager::default());
        let driver = WgDriver::with_backend(
            cfg_for_backend(BackendKind::Kernel),
            pool.clone(),
            mk,
            backend.clone() as Arc<dyn WgBackend>,
            resolved_backend(BackendKind::Kernel),
        )
        .with_tc_manager(tc.clone());

        driver.spawn_real().await.expect("spawn");
        assert!(driver.wg_tc_available().await);

        let (peer, _) = driver.add_peer(PeerCreate::default()).await.unwrap();
        // The peer is active: only active peers are shaped.
        backend.set_stats(vec![stat(&peer, Some(5))]).await;
        WgRepo::new(&pool).set_rate(&peer.id, 1_500).await.unwrap();
        driver.sync_from_db().await.unwrap();
        let original_class_id = driver
            .inner
            .wg_class_ids
            .lock()
            .await
            .get(peer.allowed_ip)
            .expect("original class id allocated");

        let rotated_ip = "10.66.66.42".parse::<Ipv4Addr>().unwrap();
        let mut original_probe = WgClassIdAllocator::default();
        let mut rotated_probe = WgClassIdAllocator::default();
        assert_ne!(
            original_probe.allocate(peer.allowed_ip).unwrap(),
            rotated_probe.allocate(rotated_ip).unwrap(),
            "test fixture must exercise a real class-id change"
        );
        backend
            .set_stats(vec![BackendPeerStats {
                public_key: *peer.public_key.as_bytes(),
                allowed_ip: Some(peer.allowed_ip),
                preshared_key: None,
                rx_bytes: 0,
                tx_bytes: 0,
                // Active, so it stays shaped after the address change.
                last_handshake: Some(Duration::from_secs(5)),
            }])
            .await;
        sqlx::query(
            "UPDATE wg_peers SET allowed_ip = ?, updated_at = strftime('%s','now') WHERE id = ?",
        )
        .bind(rotated_ip.to_string())
        .bind(&peer.id)
        .execute(&pool)
        .await
        .unwrap();

        driver.sync_from_db().await.unwrap();

        let class_ids = driver.inner.wg_class_ids.lock().await;
        assert_eq!(class_ids.get(peer.allowed_ip), None);
        let rotated_class_id = class_ids
            .get(rotated_ip)
            .expect("rotated class id allocated");
        drop(class_ids);
        assert_ne!(rotated_class_id, original_class_id);

        let applies = tc.applies().await;
        let (_, desired) = applies.last().expect("apply call recorded");
        assert!(!desired.iter().any(|class| {
            class.filter == FilterSpec::DstIp(peer.allowed_ip)
                || class.filter == FilterSpec::SrcIp(peer.allowed_ip)
        }));
        assert!(desired.iter().any(|class| {
            class.class_id == rotated_class_id && class.filter == FilterSpec::DstIp(rotated_ip)
        }));
        assert!(desired.iter().any(|class| {
            class.class_id == rotated_class_id && class.filter == FilterSpec::SrcIp(rotated_ip)
        }));
    }

    #[tokio::test]
    async fn peer_apply_uses_disjoint_class_ids_for_two_concurrent_peers() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let tc = Arc::new(MockTcManager::default());
        let driver = WgDriver::new(cfg(), pool.clone(), mk, None).with_tc_manager(tc.clone());
        driver.prepare().await.unwrap();
        *driver.inner.wg_tc_available.write().await = true;

        let (first, _) = driver.add_peer(PeerCreate::default()).await.unwrap();
        let (second, _) = driver.add_peer(PeerCreate::default()).await.unwrap();
        WgRepo::new(&pool).set_rate(&first.id, 1_500).await.unwrap();
        WgRepo::new(&pool)
            .set_rate(&second.id, 2_500)
            .await
            .unwrap();

        driver.sync_from_db().await.unwrap();

        let applies = tc.applies().await;
        let (owner, desired) = applies.last().expect("apply call recorded");
        assert_eq!(*owner, TcOwner::WgDriver);

        let egress_by_ip = desired
            .iter()
            .filter_map(|class| match class.filter {
                FilterSpec::DstIp(ip) => Some((ip, class.class_id)),
                _ => None,
            })
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(egress_by_ip.len(), 2);
        let first_class_id = egress_by_ip
            .get(&first.allowed_ip)
            .copied()
            .expect("first peer egress class");
        let second_class_id = egress_by_ip
            .get(&second.allowed_ip)
            .copied()
            .expect("second peer egress class");
        assert_ne!(first_class_id, second_class_id);
        assert!(desired.iter().any(|class| {
            class.class_id == first_class_id && class.filter == FilterSpec::SrcIp(first.allowed_ip)
        }));
        assert!(desired.iter().any(|class| {
            class.class_id == second_class_id
                && class.filter == FilterSpec::SrcIp(second.allowed_ip)
        }));
    }

    #[tokio::test]
    async fn add_peer_rolls_back_when_tc_apply_fails() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let backend = Arc::new(CannedBackend::with_kind(BackendKind::Kernel));
        let tc = Arc::new(MockTcManager::default());
        tc.set_apply_error("injected apply failure");
        let driver = WgDriver::with_backend(
            cfg_for_backend(BackendKind::Kernel),
            pool.clone(),
            mk,
            backend.clone() as Arc<dyn WgBackend>,
            resolved_backend(BackendKind::Kernel),
        )
        .with_tc_manager(tc);
        driver.prepare().await.unwrap();
        *driver.inner.started.write().await = true;
        *driver.inner.wg_tc_available.write().await = true;

        let err = driver
            .add_peer(PeerCreate::default())
            .await
            .expect_err("tc apply failure should fail add_peer");

        assert!(matches!(err, WgError::Invalid(msg) if msg.contains("apply wg tc desired set")));
        assert!(WgRepo::new(&pool).list().await.unwrap().is_empty());
        assert!(driver
            .inner
            .ipam
            .lock()
            .await
            .as_ref()
            .expect("ipam")
            .allocated_ips()
            .is_empty());
        assert!(backend.live_peers().await.is_empty());
    }

    #[tokio::test]
    async fn wg_driver_stop_clears_tc_owner_rules() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let backend = Arc::new(CannedBackend::with_kind(BackendKind::Kernel));
        let tc = Arc::new(MockTcManager::default());
        let driver = WgDriver::with_backend(
            cfg_for_backend(BackendKind::Kernel),
            pool,
            mk,
            backend.clone() as Arc<dyn WgBackend>,
            resolved_backend(BackendKind::Kernel),
        )
        .with_tc_manager(tc.clone());

        driver.spawn_real().await.expect("spawn");
        assert!(driver.wg_tc_available().await);

        driver.stop().await.expect("stop");

        assert_eq!(tc.remove_owners().await, vec![TcOwner::WgDriver]);
        assert!(!driver.wg_tc_available().await);
    }

    #[tokio::test]
    async fn shutdown_releases_the_device_and_stop_deletes_it() {
        // Process exit leaves the device to the network namespace: deleting
        // a kernel device frees its peers one RCU grace period at a time.
        let (_dir, pool) = pool().await;
        let backend = Arc::new(CannedBackend::with_kind(BackendKind::Kernel));
        let tc = Arc::new(MockTcManager::default());
        let driver = WgDriver::with_backend(
            cfg_for_backend(BackendKind::Kernel),
            pool,
            master_key(),
            backend.clone() as Arc<dyn WgBackend>,
            resolved_backend(BackendKind::Kernel),
        )
        .with_tc_manager(tc.clone());

        driver.spawn_real().await.expect("spawn");
        Driver::shutdown(&driver).await.expect("shutdown");
        assert_eq!((backend.release_calls(), backend.down_calls()), (1, 0));
        assert_eq!(tc.remove_owners().await, vec![TcOwner::WgDriver]);
        assert!(!driver.wg_tc_available().await);

        driver.spawn_real().await.expect("spawn again");
        driver.stop().await.expect("stop");
        assert_eq!((backend.release_calls(), backend.down_calls()), (1, 1));
    }

    #[tokio::test]
    async fn peer_apply_stays_uncapped_when_wg_tc_available_is_false() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let tc = Arc::new(MockTcManager::default());
        let driver = WgDriver::new(cfg(), pool.clone(), mk, None).with_tc_manager(tc.clone());
        driver.prepare().await.unwrap();

        let (peer, _) = driver.add_peer(PeerCreate::default()).await.unwrap();
        WgRepo::new(&pool).set_rate(&peer.id, 1_500).await.unwrap();
        driver.sync_from_db().await.unwrap();

        assert!(tc.applies().await.is_empty());
    }

    #[tokio::test]
    async fn peer_apply_caps_active_rated_peer_on_userspace_backend() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let backend = Arc::new(CannedBackend::new());
        let tc = Arc::new(MockTcManager::default());
        let driver = WgDriver::with_backend(
            cfg(),
            pool.clone(),
            mk,
            backend.clone() as Arc<dyn WgBackend>,
            resolved_backend(BackendKind::Userspace),
        )
        .with_tc_manager(tc.clone());

        driver.spawn_real().await.expect("spawn");

        let (peer, _) = driver.add_peer(PeerCreate::default()).await.unwrap();
        // Lazy userspace stats list the peers installed, active ones included.
        backend.set_stats(vec![stat(&peer, Some(5))]).await;
        WgRepo::new(&pool).set_rate(&peer.id, 1_500).await.unwrap();
        driver.sync_from_db().await.unwrap();

        assert!(driver.wg_tc_available().await);
        let applies = tc.applies().await;
        let (owner, desired) = applies.last().expect("apply call recorded");
        assert_eq!(*owner, TcOwner::WgDriver);
        assert!(desired.iter().any(|class| class.class_dev == "wg-test"
            && class.rate_kbps == 1_500
            && class.filter == FilterSpec::DstIp(peer.allowed_ip)));
    }

    #[tokio::test]
    async fn prepare_generates_server_key_once() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let driver = WgDriver::new(cfg(), pool, mk, None);

        driver.prepare().await.expect("prepare");
        let first = driver.status_view().await.expect("status");

        driver.prepare().await.expect("prepare twice");
        let second = driver.status_view().await.expect("status again");

        assert_eq!(first.server_public_key, second.server_public_key);
        assert_eq!(second.total_peers, 0);
        assert_eq!(second.subnet, "10.66.66.0/24");
        assert_eq!(second.backend, "userspace");
    }

    #[tokio::test]
    async fn add_and_remove_peer_roundtrip_through_db() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let driver = WgDriver::new(cfg(), pool, mk, None);
        driver.prepare().await.unwrap();

        let (view, secrets) = driver
            .add_peer(PeerCreate {
                name: Some("alpha".into()),
                preshared: true,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(view.name.as_deref(), Some("alpha"));
        assert!(view.has_psk);
        assert_eq!(view.allowed_ip.to_string(), "10.66.66.2");
        // Server generated the keypair, so the one-shot private key is Some.
        assert!(secrets.private_key.is_some());
        assert!(secrets.preshared_key.is_some());

        let listed = driver.list_peers().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, view.id);

        let status = driver.status_view().await.unwrap();
        assert_eq!(status.total_peers, 1);

        driver.remove_peer(&view.id).await.unwrap();
        let listed = driver.list_peers().await.unwrap();
        assert!(listed.is_empty());
    }

    #[tokio::test]
    async fn add_peer_with_caller_public_key_omits_private_key() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let driver = WgDriver::new(cfg(), pool, mk, None);
        driver.prepare().await.unwrap();

        let caller_pub = [7u8; 32];
        let (view, secrets) = driver
            .add_peer(PeerCreate {
                public_key: Some(caller_pub),
                ..Default::default()
            })
            .await
            .unwrap();

        assert_eq!(view.public_key.as_bytes(), &caller_pub);
        assert!(secrets.private_key.is_none());
    }

    #[tokio::test]
    async fn rotate_user_wg_changes_public_key_keeps_ip() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let driver = WgDriver::new(cfg(), pool.clone(), mk, None);
        driver.prepare().await.unwrap();

        let users = nsp_db::UsersRepo::new(&pool);
        users.create("user-1", "alice", None, None).await.unwrap();

        let (view, initial) = driver.enable_user_wg("user-1", None).await.unwrap();
        let initial = initial.expect("first enable returns secrets");
        assert!(initial.private_key.is_some());
        let original_ip = view.allowed_ip;
        let original_pk = view.public_key;

        let (rotated, new_secrets) = driver.rotate_user_wg("user-1", None).await.unwrap();
        assert_eq!(rotated.allowed_ip, original_ip);
        assert_ne!(rotated.public_key.as_bytes(), original_pk.as_bytes());
        assert!(new_secrets.private_key.is_some());
    }

    #[tokio::test]
    async fn rotate_user_wg_accepts_caller_public_key() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let driver = WgDriver::new(cfg(), pool.clone(), mk, None);
        driver.prepare().await.unwrap();

        let users = nsp_db::UsersRepo::new(&pool);
        users.create("user-2", "bob", None, None).await.unwrap();

        let (_, _) = driver.enable_user_wg("user-2", None).await.unwrap();
        let caller_pub = [11u8; 32];
        let (rotated, secrets) = driver
            .rotate_user_wg("user-2", Some(caller_pub))
            .await
            .unwrap();

        assert_eq!(rotated.public_key.as_bytes(), &caller_pub);
        assert!(secrets.private_key.is_none());
    }

    #[tokio::test]
    async fn a_requested_address_held_by_a_peer_is_still_refused() {
        let (_dir, pool) = pool().await;
        let driver = WgDriver::new(cfg(), pool.clone(), master_key(), None);
        driver.prepare().await.unwrap();
        let users = nsp_db::UsersRepo::new(&pool);
        users.create("user-a", "a", None, None).await.unwrap();
        users.create("user-b", "b", None, None).await.unwrap();
        let (held, _) = driver
            .add_user_peer("user-a", UserPeerCreate::default())
            .await
            .unwrap();

        let err = driver
            .add_user_peer(
                "user-b",
                UserPeerCreate {
                    allowed_ip: Some(held.allowed_ip),
                    ..UserPeerCreate::default()
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, WgError::Ipam(IpamError::AlreadyLeasedToPeer(ip)) if ip == held.allowed_ip),
            "{err}"
        );
    }

    #[tokio::test]
    async fn user_peers_support_multi_peer_sync_and_disable() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let backend = Arc::new(CannedBackend::new());
        let driver = WgDriver::with_backend(
            cfg(),
            pool.clone(),
            mk,
            backend.clone() as Arc<dyn WgBackend>,
            resolved_backend(BackendKind::Userspace),
        );
        driver.prepare().await.unwrap();
        nsp_db::UsersRepo::new(&pool)
            .create("user-3", "multi", None, None)
            .await
            .unwrap();

        let mut views = Vec::new();
        for label in ["phone", "laptop", "tablet"] {
            let (view, secrets) = driver
                .add_user_peer(
                    "user-3",
                    UserPeerCreate {
                        public_key: None,
                        label: Some(label.to_owned()),
                        ..UserPeerCreate::default()
                    },
                )
                .await
                .unwrap();
            assert!(secrets.private_key.is_some());
            assert!(secrets.preshared_key.is_some());
            assert!(view.has_psk);
            assert_eq!(view.label.as_deref(), Some(label));
            views.push(view);
        }

        let ips = views
            .iter()
            .map(|view| view.allowed_ip)
            .collect::<std::collections::HashSet<_>>();
        assert_eq!(ips.len(), 3);
        let rows = WgRepo::new(&pool).list_by_user("user-3").await.unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(
            rows.iter()
                .filter_map(|row| row.label.as_deref())
                .collect::<Vec<_>>(),
            vec!["phone", "laptop", "tablet"]
        );

        driver.spawn_real().await.unwrap();
        assert!(backend.live_peers().await.is_empty());
        driver.sync_from_db().await.unwrap();
        driver.sync_from_db().await.unwrap();
        let live = backend.live_peers().await;
        assert_eq!(live.len(), 3);
        let live_keys = live
            .iter()
            .map(|peer| peer.public_key)
            .collect::<std::collections::HashSet<_>>();
        let db_keys = views
            .iter()
            .map(|view| *view.public_key.as_bytes())
            .collect::<std::collections::HashSet<_>>();
        assert_eq!(live_keys, db_keys);

        driver.disable_user_wg("user-3").await.unwrap();
        assert!(backend.live_peers().await.is_empty());
        assert!(WgRepo::new(&pool)
            .list_by_user("user-3")
            .await
            .unwrap()
            .is_empty());
        assert!(
            !nsp_db::UsersRepo::new(&pool)
                .get("user-3")
                .await
                .unwrap()
                .unwrap()
                .wg_enabled
        );
        assert!(driver
            .inner
            .ipam
            .lock()
            .await
            .as_ref()
            .expect("ipam")
            .allocated_ips()
            .is_empty());
    }

    #[tokio::test]
    async fn user_peer_rotate_and_delete_validate_peer_identity() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let backend = Arc::new(CannedBackend::new());
        let driver = WgDriver::with_backend(
            cfg(),
            pool.clone(),
            mk,
            backend.clone() as Arc<dyn WgBackend>,
            resolved_backend(BackendKind::Userspace),
        );
        nsp_db::UsersRepo::new(&pool)
            .create("user-rotate", "rotator", None, None)
            .await
            .unwrap();
        nsp_db::UsersRepo::new(&pool)
            .create("user-other", "other", None, None)
            .await
            .unwrap();
        driver.spawn_real().await.unwrap();

        let (first, _) = driver
            .add_user_peer("user-rotate", UserPeerCreate::default())
            .await
            .unwrap();
        let (second, _) = driver
            .add_user_peer("user-rotate", UserPeerCreate::default())
            .await
            .unwrap();
        let first_pk = *first.public_key.as_bytes();
        let second_pk = *second.public_key.as_bytes();

        let err = driver
            .rotate_user_wg("user-rotate", None)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            WgError::Invalid(msg) if msg == "user has multiple peers; specify peer_id"
        ));

        let caller_pub = [77u8; 32];
        let (rotated, secrets) = driver
            .rotate_peer(&second.id, Some(caller_pub))
            .await
            .unwrap();
        assert_eq!(rotated.id, second.id);
        assert_eq!(rotated.allowed_ip, second.allowed_ip);
        assert_eq!(rotated.public_key.as_bytes(), &caller_pub);
        assert!(secrets.private_key.is_none());
        assert!(secrets.preshared_key.is_some());

        let first_row = WgRepo::new(&pool).get(&first.id).await.unwrap().unwrap();
        assert_eq!(first_row.public_key, first_pk);
        let second_row = WgRepo::new(&pool).get(&second.id).await.unwrap().unwrap();
        assert_eq!(second_row.public_key, caller_pub);
        let live_keys = backend
            .live_peers()
            .await
            .iter()
            .map(|peer| peer.public_key)
            .collect::<std::collections::HashSet<_>>();
        assert!(live_keys.contains(&first_pk));
        assert!(live_keys.contains(&caller_pub));
        assert!(!live_keys.contains(&second_pk));

        let allocated_before = driver
            .inner
            .ipam
            .lock()
            .await
            .as_ref()
            .expect("ipam")
            .allocated_ips()
            .into_iter()
            .collect::<std::collections::HashSet<_>>();
        let err = driver
            .delete_user_peer("user-other", &first.id)
            .await
            .unwrap_err();
        assert!(matches!(err, WgError::NotFound(_)));
        assert!(WgRepo::new(&pool).get(&first.id).await.unwrap().is_some());
        let allocated_after = driver
            .inner
            .ipam
            .lock()
            .await
            .as_ref()
            .expect("ipam")
            .allocated_ips()
            .into_iter()
            .collect::<std::collections::HashSet<_>>();
        assert_eq!(allocated_after, allocated_before);
        assert!(backend
            .live_peers()
            .await
            .iter()
            .any(|peer| peer.public_key == first_pk));
    }

    #[tokio::test]
    async fn remove_of_unknown_peer_is_not_found() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let driver = WgDriver::new(cfg(), pool, mk, None);
        driver.prepare().await.unwrap();
        let err = driver.remove_peer("nope").await.unwrap_err();
        assert!(matches!(err, WgError::NotFound(_)));
    }

    #[tokio::test]
    async fn stop_is_idempotent_without_spawn() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let driver = WgDriver::new(cfg(), pool, mk, None);

        assert!(!driver.is_running().await);
        driver.stop().await.expect("first stop is a no-op");
        driver.stop().await.expect("second stop is still a no-op");
        assert!(!driver.is_running().await);
    }

    #[tokio::test]
    async fn hybrid_mode_requires_explicit_ip() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let driver = WgDriver::new(cfg_no_subnet(), pool, mk, None);
        driver.prepare().await.unwrap();

        // Auto-allocation is disabled -> error.
        let err = driver.add_peer(PeerCreate::default()).await.unwrap_err();
        assert!(matches!(err, WgError::Invalid(_)));

        // Explicit RFC1918 IP works.
        let (view, _) = driver
            .add_peer(PeerCreate {
                ip: Some("10.100.0.5".parse().unwrap()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(view.allowed_ip.to_string(), "10.100.0.5");

        // Non-RFC1918 IP rejected.
        let err = driver
            .add_peer(PeerCreate {
                ip: Some("8.8.8.8".parse().unwrap()),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(err, WgError::Invalid(_)));

        // Duplicate IP rejected.
        let err = driver
            .add_peer(PeerCreate {
                ip: Some("10.100.0.5".parse().unwrap()),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(err, WgError::Invalid(_)));
    }

    #[tokio::test]
    async fn explicit_ip_in_subnet_consumes_ipam_slot() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let driver = WgDriver::new(cfg(), pool, mk, None);
        driver.prepare().await.unwrap();

        driver
            .add_peer(PeerCreate {
                ip: Some("10.66.66.2".parse().unwrap()),
                ..Default::default()
            })
            .await
            .unwrap();

        // Next auto-allocation should skip .2 because the explicit IP
        // claimed it in IPAM.
        let (next, _) = driver.add_peer(PeerCreate::default()).await.unwrap();
        assert_eq!(next.allowed_ip.to_string(), "10.66.66.3");
    }

    #[tokio::test]
    async fn peers_outside_subnet_reports_conflicts() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let driver = WgDriver::new(cfg_no_subnet(), pool, mk, None);
        driver.prepare().await.unwrap();

        let (keeper, _) = driver
            .add_peer(PeerCreate {
                ip: Some("10.66.66.42".parse().unwrap()),
                ..Default::default()
            })
            .await
            .unwrap();
        let (mover, _) = driver
            .add_peer(PeerCreate {
                ip: Some("192.168.10.5".parse().unwrap()),
                ..Default::default()
            })
            .await
            .unwrap();

        let target: Ipv4Network = "10.66.66.0/24".parse().unwrap();
        let conflicts = driver.peers_outside_subnet(Some(target)).await.unwrap();
        assert_eq!(conflicts, vec![mover.id.clone()]);

        // With an empty target every peer is "outside".
        let all = driver.peers_outside_subnet(None).await.unwrap();
        assert!(all.contains(&keeper.id));
        assert!(all.contains(&mover.id));
    }

    async fn started_kernel_driver() -> (tempfile::TempDir, WgDriver, Arc<CannedBackend>) {
        let (dir, pool) = pool().await;
        let backend = Arc::new(CannedBackend::with_kind(BackendKind::Kernel));
        let driver = WgDriver::with_backend(
            cfg_for_backend(BackendKind::Kernel),
            pool,
            master_key(),
            backend.clone() as Arc<dyn WgBackend>,
            resolved_backend(BackendKind::Kernel),
        );
        driver.prepare().await.unwrap();
        *driver.inner.started.write().await = true;
        (dir, driver, backend)
    }

    #[tokio::test]
    async fn set_subnet_readdresses_started_interface() {
        let (_dir, driver, backend) = started_kernel_driver().await;
        let old_subnet = driver.subnet().await;
        let new_subnet: Ipv4Network = "10.200.0.0/24".parse().unwrap();

        driver.set_subnet(old_subnet).await.unwrap();
        assert!(backend.interface_subnets().await.is_empty());

        driver.set_subnet(Some(new_subnet)).await.unwrap();
        assert_eq!(
            backend.interface_subnets().await,
            vec![(old_subnet, Some(new_subnet))]
        );
        assert_eq!(driver.subnet().await, Some(new_subnet));
    }

    #[tokio::test]
    async fn set_subnet_leaves_stopped_interface_alone() {
        let (_dir, driver, backend) = started_kernel_driver().await;
        *driver.inner.started.write().await = false;

        let new_subnet: Ipv4Network = "10.200.0.0/24".parse().unwrap();
        driver.set_subnet(Some(new_subnet)).await.unwrap();

        assert!(backend.interface_subnets().await.is_empty());
        assert_eq!(driver.subnet().await, Some(new_subnet));
    }

    #[tokio::test]
    async fn set_subnet_keeps_previous_subnet_when_readdressing_fails() {
        let (_dir, driver, backend) = started_kernel_driver().await;
        let old_subnet = driver.subnet().await;
        backend.set_fail_interface_subnet(true);

        let new_subnet: Ipv4Network = "10.200.0.0/24".parse().unwrap();
        let err = driver.set_subnet(Some(new_subnet)).await.unwrap_err();

        assert!(matches!(err, WgError::Invalid(msg) if msg.contains("interface address change")));
        assert_eq!(driver.subnet().await, old_subnet);
    }

    #[tokio::test]
    async fn set_subnet_rebuilds_ipam() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let driver = WgDriver::new(cfg(), pool, mk, None);
        driver.prepare().await.unwrap();

        // With the default /24 subnet auto-allocate lands at .2 / .3.
        let (_, _) = driver.add_peer(PeerCreate::default()).await.unwrap();

        // Move to a different /24: pre-existing peer (.2) is outside
        // the new range. Caller would have rejected this at 409, but the
        // setter itself must still run cleanly and reseed IPAM.
        let new_subnet: Ipv4Network = "10.200.0.0/24".parse().unwrap();
        driver.set_subnet(Some(new_subnet)).await.unwrap();
        assert_eq!(driver.subnet().await, Some(new_subnet));

        // Next auto-allocation comes from the new subnet.
        let (fresh, _) = driver.add_peer(PeerCreate::default()).await.unwrap();
        assert!(fresh.allowed_ip.to_string().starts_with("10.200.0."));

        // Clearing the subnet moves into hybrid mode.
        driver.set_subnet(None).await.unwrap();
        assert_eq!(driver.subnet().await, None);
        let err = driver.add_peer(PeerCreate::default()).await.unwrap_err();
        assert!(matches!(err, WgError::Invalid(_)));
    }

    #[tokio::test]
    async fn set_subnet_re_reserves_dns_secondary_when_still_in_subnet() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let driver = WgDriver::new(cfg(), pool, mk, None);
        driver.prepare().await.unwrap();

        let dns_secondary: Ipv4Addr = "10.66.66.2".parse().unwrap();
        {
            let mut ipam_guard = driver.inner.ipam.lock().await;
            let ipam = ipam_guard.as_mut().expect("ipam seeded");
            ipam.reserve_dns_secondary(dns_secondary).unwrap();
        }
        driver.set_restorable_dns_secondary(Some(dns_secondary));
        assert_eq!(driver.current_dns_secondary().await, Some(dns_secondary));

        let wider_subnet: Ipv4Network = "10.0.0.0/8".parse().unwrap();
        driver.set_subnet(Some(wider_subnet)).await.unwrap();

        assert_eq!(driver.current_dns_secondary().await, Some(dns_secondary));
        let (peer, _) = driver.add_peer(PeerCreate::default()).await.unwrap();
        assert_ne!(peer.allowed_ip, dns_secondary);
    }

    #[tokio::test]
    async fn set_endpoint_host_updates_status_view() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let driver = WgDriver::new(cfg(), pool, mk, None);
        driver.prepare().await.unwrap();

        driver
            .set_endpoint_host(Some("new.example.com".into()))
            .await;
        let status = driver.status_view().await.unwrap();
        assert_eq!(status.endpoint_host.as_deref(), Some("new.example.com"));

        driver.set_endpoint_host(None).await;
        let status = driver.status_view().await.unwrap();
        assert!(status.endpoint_host.is_none());
    }

    fn public_of(private: [u8; 32]) -> String {
        B64.encode(PublicKey::from(&StaticSecret::from(private)).as_bytes())
    }

    #[tokio::test]
    async fn configured_server_key_replaces_and_outlives_a_generated_one() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let generated = WgDriver::new(cfg(), pool.clone(), mk.clone(), None)
            .status_view()
            .await
            .unwrap()
            .server_public_key;
        let configured = [7u8; 32];
        assert_ne!(generated, public_of(configured));

        let driver = WgDriver::new(cfg(), pool.clone(), mk.clone(), None)
            .with_server_private_key(configured);
        assert_eq!(
            driver.status_view().await.unwrap().server_public_key,
            public_of(configured)
        );

        // A later start without the setting keeps the stored key.
        let restarted = WgDriver::new(cfg(), pool, mk, None);
        assert_eq!(
            restarted.status_view().await.unwrap().server_public_key,
            public_of(configured)
        );
    }

    #[tokio::test]
    async fn configured_server_key_is_used_on_an_empty_database() {
        let (_dir, pool) = pool().await;
        let driver =
            WgDriver::new(cfg(), pool, master_key(), None).with_server_private_key([9u8; 32]);

        assert_eq!(
            driver.status_view().await.unwrap().server_public_key,
            public_of([9u8; 32])
        );
    }

    #[test]
    fn from_core_parses_userspace_backend() {
        let core = nsp_core::config::WireguardConfig {
            backend: "userspace".into(),
            ..Default::default()
        };
        let wg = WgConfig::from_core(&core, None).unwrap();
        assert_eq!(wg.backend, BackendKind::Userspace);
    }

    #[test]
    fn from_core_default_is_kernel() {
        let core = nsp_core::config::WireguardConfig::default();
        let wg = WgConfig::from_core(&core, None).unwrap();
        assert_eq!(wg.backend, BackendKind::Kernel);
    }

    #[test]
    fn from_core_rejects_unknown_backend() {
        let core = nsp_core::config::WireguardConfig {
            backend: "xdp".into(),
            ..Default::default()
        };
        assert!(WgConfig::from_core(&core, None).is_err());
    }

    /// Backend stub that returns a canned `list_peer_stats` payload.
    /// Used to drive [`traffic::sample_once`] without a live data plane.
    #[derive(Debug)]
    struct CannedBackend {
        kind: BackendKind,
        stats: tokio::sync::RwLock<Vec<BackendPeerStats>>,
        live_peers: tokio::sync::Mutex<Vec<BackendPeer>>,
        secondary_addresses: tokio::sync::Mutex<Vec<(Ipv4Addr, u8)>>,
        fail_secondary_add: std::sync::atomic::AtomicBool,
        fail_secondary_remove: std::sync::atomic::AtomicBool,
        supports_secondary_add: std::sync::atomic::AtomicBool,
        interface_subnets: tokio::sync::Mutex<Vec<InterfaceSubnetChange>>,
        fail_interface_subnet: std::sync::atomic::AtomicBool,
        up_calls: std::sync::atomic::AtomicUsize,
        down_calls: std::sync::atomic::AtomicUsize,
        release_calls: std::sync::atomic::AtomicUsize,
    }

    type InterfaceSubnetChange = (Option<Ipv4Network>, Option<Ipv4Network>);

    impl CannedBackend {
        fn new() -> Self {
            Self::with_kind(BackendKind::Userspace)
        }

        fn with_kind(kind: BackendKind) -> Self {
            Self {
                kind,
                stats: tokio::sync::RwLock::new(Vec::new()),
                live_peers: tokio::sync::Mutex::new(Vec::new()),
                secondary_addresses: tokio::sync::Mutex::new(Vec::new()),
                fail_secondary_add: std::sync::atomic::AtomicBool::new(false),
                fail_secondary_remove: std::sync::atomic::AtomicBool::new(false),
                supports_secondary_add: std::sync::atomic::AtomicBool::new(true),
                interface_subnets: tokio::sync::Mutex::new(Vec::new()),
                fail_interface_subnet: std::sync::atomic::AtomicBool::new(false),
                up_calls: std::sync::atomic::AtomicUsize::new(0),
                down_calls: std::sync::atomic::AtomicUsize::new(0),
                release_calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        async fn set_stats(&self, stats: Vec<BackendPeerStats>) {
            *self.stats.write().await = stats;
        }

        async fn secondary_addresses(&self) -> Vec<(Ipv4Addr, u8)> {
            self.secondary_addresses.lock().await.clone()
        }

        async fn live_peers(&self) -> Vec<BackendPeer> {
            self.live_peers.lock().await.clone()
        }

        fn set_fail_secondary_add(&self, fail: bool) {
            self.fail_secondary_add
                .store(fail, std::sync::atomic::Ordering::SeqCst);
        }

        fn set_supports_secondary_add(&self, supports: bool) {
            self.supports_secondary_add
                .store(supports, std::sync::atomic::Ordering::SeqCst);
        }

        async fn interface_subnets(&self) -> Vec<InterfaceSubnetChange> {
            self.interface_subnets.lock().await.clone()
        }

        fn set_fail_interface_subnet(&self, fail: bool) {
            self.fail_interface_subnet
                .store(fail, std::sync::atomic::Ordering::SeqCst);
        }

        fn up_calls(&self) -> usize {
            self.up_calls.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn down_calls(&self) -> usize {
            self.down_calls.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn release_calls(&self) -> usize {
            self.release_calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl WgBackend for CannedBackend {
        fn kind(&self) -> BackendKind {
            self.kind
        }
        async fn up(&self, _params: backend::BackendBringUp) -> Result<()> {
            self.up_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        async fn down(&self) -> Result<()> {
            self.down_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        async fn release(&self) -> Result<()> {
            self.release_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        async fn is_running(&self) -> bool {
            true
        }
        async fn add_or_update_peer(&self, peer: BackendPeer) -> Result<()> {
            let mut peers = self.live_peers.lock().await;
            if let Some(existing) = peers
                .iter_mut()
                .find(|existing| existing.public_key == peer.public_key)
            {
                *existing = peer;
            } else {
                peers.push(peer);
            }
            Ok(())
        }
        async fn remove_peer(&self, public_key: &[u8; 32]) -> Result<()> {
            self.live_peers
                .lock()
                .await
                .retain(|peer| &peer.public_key != public_key);
            Ok(())
        }
        fn supports_secondary_address(&self) -> bool {
            self.supports_secondary_add
                .load(std::sync::atomic::Ordering::SeqCst)
        }
        async fn add_secondary_address(&self, addr: Ipv4Addr, prefix: u8) -> Result<()> {
            if self
                .fail_secondary_add
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Err(WgError::Invalid("secondary address add failed".into()));
            }
            self.secondary_addresses.lock().await.push((addr, prefix));
            Ok(())
        }
        async fn remove_secondary_address(&self, addr: Ipv4Addr, prefix: u8) -> Result<()> {
            if self
                .fail_secondary_remove
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Err(WgError::Invalid("secondary address removal failed".into()));
            }
            self.secondary_addresses
                .lock()
                .await
                .retain(|value| *value != (addr, prefix));
            Ok(())
        }
        async fn set_interface_subnet(
            &self,
            old: Option<Ipv4Network>,
            new: Option<Ipv4Network>,
        ) -> Result<()> {
            if self
                .fail_interface_subnet
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Err(WgError::Invalid("interface address change failed".into()));
            }
            self.interface_subnets.lock().await.push((old, new));
            Ok(())
        }
        async fn list_peer_stats(&self) -> Result<Vec<BackendPeerStats>> {
            Ok(self.stats.read().await.clone())
        }
        fn availability(&self) -> backend::BackendAvailability {
            backend::BackendAvailability::ok()
        }
    }

    #[tokio::test]
    async fn managed_settings_apply_restores_live_dns_secondary_address_and_ipam() {
        let (_dir, pool) = pool().await;
        let backend = Arc::new(CannedBackend::new());
        let driver = WgDriver::with_backend(
            cfg(),
            pool,
            master_key(),
            backend.clone(),
            ResolvedBackend {
                requested: BackendKind::Userspace,
                effective: BackendKind::Userspace,
            },
        );
        driver.spawn_real().await.unwrap();
        let address = "10.66.66.2".parse().unwrap();
        driver.reserve_dns_secondary(address).await.unwrap();
        assert_eq!(backend.secondary_addresses().await, vec![(address, 24)]);
        backend
            .fail_secondary_remove
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(driver.restore_dns_secondary(None).await.is_err());
        assert_eq!(driver.current_dns_secondary().await, Some(address));
        assert_eq!(backend.secondary_addresses().await, vec![(address, 24)]);
        backend
            .fail_secondary_remove
            .store(false, std::sync::atomic::Ordering::SeqCst);
        driver.restore_dns_secondary(None).await.unwrap();
        assert_eq!(driver.current_dns_secondary().await, None);
        assert!(backend.secondary_addresses().await.is_empty());
        driver.restore_dns_secondary(Some(address)).await.unwrap();
        assert_eq!(driver.current_dns_secondary().await, Some(address));
        assert_eq!(backend.secondary_addresses().await, vec![(address, 24)]);
        assert_eq!(
            backend.up_calls(),
            1,
            "compensation must not restart the interface"
        );
    }

    #[tokio::test]
    async fn spawn_real_restores_reserved_dns_secondary_after_stop() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let backend = Arc::new(CannedBackend::new());
        let resolved = ResolvedBackend {
            requested: BackendKind::Userspace,
            effective: BackendKind::Userspace,
        };
        let driver = WgDriver::with_backend(
            cfg(),
            pool,
            mk,
            backend.clone() as Arc<dyn WgBackend>,
            resolved,
        );
        driver.spawn_real().await.expect("initial spawn");

        let dns_secondary: Ipv4Addr = "10.66.66.2".parse().unwrap();
        driver
            .reserve_dns_secondary(dns_secondary)
            .await
            .expect("reserve dns secondary");
        assert_eq!(
            backend.secondary_addresses().await,
            vec![(dns_secondary, 24)]
        );

        driver.stop().await.expect("stop");
        driver.spawn_real().await.expect("restart");

        assert_eq!(driver.current_dns_secondary().await, Some(dns_secondary));
        assert_eq!(
            backend.secondary_addresses().await,
            vec![(dns_secondary, 24), (dns_secondary, 24)]
        );

        let (peer, _) = driver.add_peer(PeerCreate::default()).await.unwrap();
        assert_ne!(peer.allowed_ip, dns_secondary);
    }

    #[tokio::test]
    async fn stopped_dns_secondary_reservation_is_restored_on_spawn() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let backend = Arc::new(CannedBackend::new());
        let resolved = ResolvedBackend {
            requested: BackendKind::Userspace,
            effective: BackendKind::Userspace,
        };
        let driver = WgDriver::with_backend(
            cfg(),
            pool,
            mk,
            backend.clone() as Arc<dyn WgBackend>,
            resolved,
        );
        driver.spawn_real().await.expect("initial spawn");
        driver.stop().await.expect("stop");

        let dns_secondary: Ipv4Addr = "10.66.66.2".parse().unwrap();
        backend.set_fail_secondary_add(true);
        driver
            .reserve_dns_secondary(dns_secondary)
            .await
            .expect("stopped reserve must defer backend add");
        assert_eq!(driver.current_dns_secondary().await, Some(dns_secondary));
        assert!(backend.secondary_addresses().await.is_empty());

        backend.set_fail_secondary_add(false);
        driver.spawn_real().await.expect("restart");

        assert_eq!(driver.current_dns_secondary().await, Some(dns_secondary));
        assert_eq!(
            backend.secondary_addresses().await,
            vec![(dns_secondary, 24)]
        );
    }

    #[tokio::test]
    async fn stopped_unsupported_dns_secondary_reservation_is_rejected_without_ipam_poison() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let backend = Arc::new(CannedBackend::new());
        backend.set_supports_secondary_add(false);
        let resolved = ResolvedBackend {
            requested: BackendKind::Userspace,
            effective: BackendKind::Userspace,
        };
        let driver = WgDriver::with_backend(
            cfg(),
            pool,
            mk,
            backend.clone() as Arc<dyn WgBackend>,
            resolved,
        );
        driver.prepare().await.expect("prepare");

        let dns_secondary: Ipv4Addr = "10.66.66.2".parse().unwrap();
        let err = driver
            .reserve_dns_secondary(dns_secondary)
            .await
            .expect_err("unsupported stopped reserve must fail");
        assert!(matches!(err, WgError::Unsupported(_)));
        assert_eq!(driver.current_dns_secondary().await, None);

        driver
            .spawn_real()
            .await
            .expect("start must not replay rejected secondary");
        assert!(backend.secondary_addresses().await.is_empty());
    }

    #[tokio::test]
    async fn failed_dns_secondary_add_is_not_restored_after_restart() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let backend = Arc::new(CannedBackend::new());
        let resolved = ResolvedBackend {
            requested: BackendKind::Userspace,
            effective: BackendKind::Userspace,
        };
        let driver = WgDriver::with_backend(
            cfg(),
            pool,
            mk,
            backend.clone() as Arc<dyn WgBackend>,
            resolved,
        );
        driver.spawn_real().await.expect("initial spawn");

        let dns_secondary: Ipv4Addr = "10.66.66.2".parse().unwrap();
        backend.set_fail_secondary_add(true);
        let err = driver
            .reserve_dns_secondary(dns_secondary)
            .await
            .expect_err("backend add failure must reject reservation");
        assert!(matches!(err, WgError::Invalid(_)));
        assert_eq!(
            driver.current_dns_secondary().await,
            Some(dns_secondary),
            "failed reservation remains excluded from peer allocation until IPAM reseed"
        );
        assert!(backend.secondary_addresses().await.is_empty());

        driver.stop().await.expect("stop");
        driver
            .spawn_real()
            .await
            .expect("restart must not replay failed DNS secondary");

        assert_eq!(driver.current_dns_secondary().await, None);
        assert!(backend.secondary_addresses().await.is_empty());
    }

    #[tokio::test]
    async fn sample_traffic_now_persists_totals_and_samples() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let backend = Arc::new(CannedBackend::new());
        let resolved = ResolvedBackend {
            requested: BackendKind::Userspace,
            effective: BackendKind::Userspace,
        };
        let driver = WgDriver::with_backend(
            cfg(),
            pool.clone(),
            mk,
            backend.clone() as Arc<dyn WgBackend>,
            resolved,
        );
        driver.prepare().await.unwrap();

        let caller_pub = [42u8; 32];
        let (view, _) = driver
            .add_peer(PeerCreate {
                public_key: Some(caller_pub),
                ..Default::default()
            })
            .await
            .unwrap();

        // Inject a stats reading and trigger one sweep.
        backend
            .set_stats(vec![BackendPeerStats {
                public_key: caller_pub,
                allowed_ip: Some(view.allowed_ip),
                preshared_key: None,
                rx_bytes: 1_500,
                tx_bytes: 2_500,
                last_handshake: Some(std::time::Duration::from_secs(30)),
            }])
            .await;
        let recorded = driver.sample_traffic_now().await.unwrap();
        assert_eq!(recorded, 1);

        let summary = driver
            .traffic_summary(&view.id)
            .await
            .unwrap()
            .expect("summary present after sample");
        assert_eq!(summary.total_rx_bytes, 1_500);
        assert_eq!(summary.total_tx_bytes, 2_500);

        let listed = driver.list_peers().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].total_rx_bytes, 1_500);
        assert_eq!(listed[0].total_tx_bytes, 2_500);

        // Second sweep with a higher counter accumulates an
        // additional delta into the cumulative total.
        backend
            .set_stats(vec![BackendPeerStats {
                public_key: caller_pub,
                allowed_ip: Some(view.allowed_ip),
                preshared_key: None,
                rx_bytes: 4_000,
                tx_bytes: 5_000,
                last_handshake: None,
            }])
            .await;
        driver.sample_traffic_now().await.unwrap();
        let summary = driver.traffic_summary(&view.id).await.unwrap().unwrap();
        assert_eq!(summary.total_rx_bytes, 4_000);
        assert_eq!(summary.total_tx_bytes, 5_000);

        let samples = driver.traffic_samples(&view.id, 0, 10).await.unwrap();
        // Both samples land in the same hour bucket.
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].rx_bytes, 4_000);
        assert_eq!(samples[0].tx_bytes, 5_000);
    }

    #[tokio::test]
    async fn userspace_default_is_lazy_and_skips_eager_seed() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let driver = WgDriver::new(cfg(), pool, mk, None);
        // The lazy userspace backend must opt out of eager peer
        // seeding so spawn_real avoids the up-front DB scan.
        assert!(!driver.inner.backend.eager_seed_peers());
        assert_eq!(driver.backend_kind(), BackendKind::Userspace);
    }

    #[tokio::test]
    async fn db_peer_resolver_round_trips_inserted_peer() {
        let (_dir, pool) = pool().await;
        let mk = master_key();
        let driver = WgDriver::new(cfg(), pool.clone(), Arc::clone(&mk), None);
        driver.prepare().await.unwrap();

        // Persist a peer through the normal API; the row will land in
        // wg_peers with an encrypted PSK if requested.
        let caller_pub = [9u8; 32];
        let (view, _) = driver
            .add_peer(PeerCreate {
                public_key: Some(caller_pub),
                preshared: true,
                ..Default::default()
            })
            .await
            .unwrap();

        let resolver = DbPeerResolver::new(pool.clone(), mk, Arc::new(Mutex::new(())));
        let hit = resolver.resolve(caller_pub).await.unwrap();
        let peer = hit.expect("resolver must surface the persisted peer");
        assert_eq!(peer.public_key, caller_pub);
        assert_eq!(peer.allowed_ip, view.allowed_ip);
        assert!(
            peer.preshared_key.is_some(),
            "PSK must round-trip via DataKey"
        );

        let miss = resolver.resolve([0xAB; 32]).await.unwrap();
        assert!(miss.is_none(), "unknown pubkeys must yield None");
    }
}
