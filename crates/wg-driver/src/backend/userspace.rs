//! Userspace backend backed by `mullvad/gotatun`.
//!
//! Owns a single `gotatun::device::Device` for the lifetime of the
//! backend. The device handles all crypto + UDP I/O on a TUN
//! interface created by gotatun itself; no `ip`/`wg` shelling out.
//!
//! Two modes are supported:
//!
//! - **Eager** ([`UserspaceBackend::new`]): every peer in
//!   `BackendBringUp::initial_peers` is loaded into the device at
//!   bring-up time. Equivalent to the original behaviour.
//! - **Lazy** ([`UserspaceBackend::lazy`]): the device starts with no
//!   peers; inbound handshake inits trigger a [`PeerResolver`] lookup
//!   that installs the peer on the fly. See [`super::lazy`] for the
//!   wrapper that drives this.

use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use gotatun::device::uapi::UapiServer;
use gotatun::device::{Device, DeviceTransports, Peer as GtPeer};
use gotatun::udp::socket::UdpSocketFactory;
use ipnetwork::{IpNetwork, Ipv4Network};
use tokio::sync::{Mutex, RwLock};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::error::{Result, WgError};

use super::kernel::{ip_addr_add, ip_addr_remove, ip_link_set_up, move_interface_address};
use super::lazy::{
    peer_to_gotatun, AddPeerCallback, LazyContext, LazyPeerUdpFactory, PeerResolver,
};
use super::uapi::UapiSocket;
use super::{
    BackendAvailability, BackendBringUp, BackendKind, BackendPeer, BackendPeerStats, WgBackend,
};

/// Default eager-mode transport stack — kernel TUN + tokio UDP socket.
pub type Transports = gotatun::device::DefaultDeviceTransports;

/// Lazy-mode transport stack: the UDP factory is wrapped so we can
/// peek at handshake inits before gotatun consumes them.
pub type LazyTransports = (
    LazyPeerUdpFactory<UdpSocketFactory>,
    gotatun::tun::tun_async_device::TunDevice,
    gotatun::tun::tun_async_device::TunDevice,
);

/// How often the eviction loop runs in lazy mode. The same tick also
/// prunes the negative resolver cache.
const EVICTION_INTERVAL: Duration = Duration::from_secs(60);

/// Idle threshold after which a lazily-installed peer is removed from
/// the live device. Three minutes covers the WireGuard rekey window
/// (REKEY_AFTER_TIME = 120s + REJECT_AFTER_TIME = 180s) — anything
/// older has no live session and would re-handshake before data
/// flows again, so dropping it is safe.
const EVICTION_IDLE: Duration = Duration::from_secs(180);

/// Upper bound on how long `create_tun` may spin while the kernel
/// releases a TUN slot from a previous `down()`. gotatun's
/// `Device: Drop` spawns its connection-teardown task on the tokio
/// handle and returns immediately, so the actual `close(2)` of the
/// underlying tun fd is reaped asynchronously. A rapid stop→start
/// (the WG lifecycle endpoint contract) races that teardown and the
/// kernel returns EBUSY until the fd is gone. Three seconds is well
/// above the observed teardown latency on Linux and still fits inside
/// the API-side `wg.running` poll budget.
const TUN_OPEN_RETRY_TOTAL: Duration = Duration::from_secs(3);

/// Poll step between `create_tun` retries — short enough that even
/// a sub-50ms teardown is observed promptly without burning CPU.
const TUN_OPEN_RETRY_STEP: Duration = Duration::from_millis(25);

struct EvictionTask {
    cancel: CancellationToken,
    handle: JoinHandle<()>,
}

struct LazyState {
    resolver: Arc<dyn PeerResolver>,
    device: RwLock<Option<Arc<Device<LazyTransports>>>>,
    ctx: RwLock<Option<Arc<LazyContext>>>,
    eviction: Mutex<Option<EvictionTask>>,
}

enum Mode {
    Eager {
        device: RwLock<Option<Arc<Device<Transports>>>>,
    },
    Lazy(LazyState),
}

pub struct UserspaceBackend {
    mode: Mode,
    /// Name of the live TUN interface, kept for address changes.
    interface: Mutex<Option<String>>,
    /// Read-only UAPI socket of the live device, for `wg show`.
    uapi: Mutex<Option<UapiSocket>>,
}

impl std::fmt::Debug for UserspaceBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match &self.mode {
            Mode::Eager { .. } => "eager",
            Mode::Lazy(_) => "lazy",
        };
        f.debug_struct("UserspaceBackend")
            .field("mode", &kind)
            .finish()
    }
}

impl Default for UserspaceBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl UserspaceBackend {
    /// Eager mode — all peers are installed at bring-up from
    /// `BackendBringUp::initial_peers`.
    pub fn new() -> Self {
        Self {
            mode: Mode::Eager {
                device: RwLock::new(None),
            },
            interface: Mutex::new(None),
            uapi: Mutex::new(None),
        }
    }

    /// Lazy mode — peers are looked up on demand via `resolver` when
    /// their handshake init arrives. `BackendBringUp::initial_peers`
    /// is ignored; it is the resolver's job to surface peers from
    /// persistence on a per-pubkey basis.
    pub fn lazy(resolver: Arc<dyn PeerResolver>) -> Self {
        Self {
            mode: Mode::Lazy(LazyState {
                resolver,
                device: RwLock::new(None),
                ctx: RwLock::new(None),
                eviction: Mutex::new(None),
            }),
            interface: Mutex::new(None),
            uapi: Mutex::new(None),
        }
    }

    /// Snapshot of the live [`LazyContext`], if the backend is up in
    /// lazy mode. Useful for tests + status views.
    pub async fn lazy_context(&self) -> Option<Arc<LazyContext>> {
        match &self.mode {
            Mode::Lazy(state) => state.ctx.read().await.clone(),
            _ => None,
        }
    }
}

#[async_trait]
impl WgBackend for UserspaceBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Userspace
    }

    async fn up(&self, params: BackendBringUp) -> Result<()> {
        if self.is_running().await {
            return Ok(());
        }
        let interface = params.interface.clone();
        let subnet = params.subnet;
        let (uapi_client, uapi_server) = UapiServer::new();
        match &self.mode {
            Mode::Eager { device: slot } => bring_up_eager(slot, params, uapi_server).await,
            Mode::Lazy(state) => bring_up_lazy(state, params, uapi_server).await,
        }?;
        // The TUN device is created bare: give it the gateway address and
        // raise the link, or the host neither answers nor routes for peers.
        if let Err(err) = configure_link(&interface, subnet).await {
            let _ = self.down().await;
            return Err(err);
        }
        match UapiSocket::bind(&interface, uapi_client) {
            Ok(socket) => *self.uapi.lock().await = Some(socket),
            // Only `wg show` depends on it; the tunnel works without.
            Err(err) => tracing::warn!(%interface, %err, "wg: no UAPI socket for wg show"),
        }
        *self.interface.lock().await = Some(interface);
        Ok(())
    }

    async fn set_interface_subnet(
        &self,
        old: Option<Ipv4Network>,
        new: Option<Ipv4Network>,
    ) -> Result<()> {
        let interface = self
            .interface
            .lock()
            .await
            .clone()
            .ok_or(WgError::NotStarted)?;
        move_interface_address(interface, old, new).await
    }

    async fn down(&self) -> Result<()> {
        *self.uapi.lock().await = None;
        *self.interface.lock().await = None;
        match &self.mode {
            Mode::Eager { device } => {
                *device.write().await = None;
            }
            Mode::Lazy(state) => {
                if let Some(task) = state.eviction.lock().await.take() {
                    task.cancel.cancel();
                    let _ = task.handle.await;
                }
                *state.device.write().await = None;
                *state.ctx.write().await = None;
            }
        }
        Ok(())
    }

    async fn is_running(&self) -> bool {
        match &self.mode {
            Mode::Eager { device } => device.read().await.is_some(),
            Mode::Lazy(state) => state.device.read().await.is_some(),
        }
    }

    async fn add_or_update_peer(&self, peer: BackendPeer) -> Result<()> {
        let gtp = peer_to_gotatun(&peer)?;
        match &self.mode {
            Mode::Eager { device } => {
                let Some(device) = device.read().await.clone() else {
                    return Err(WgError::NotStarted);
                };
                upsert_peer(&device, gtp, true).await?;
            }
            Mode::Lazy(state) => {
                let Some(device) = state.device.read().await.clone() else {
                    return Err(WgError::NotStarted);
                };
                let ctx = state.ctx.read().await.clone();
                // A peer without an endpoint can receive nothing before its
                // client's handshake, which installs it: installing it now
                // would only feed the eviction loop.
                let install = gtp.endpoint.is_some();
                let outcome = upsert_peer(&device, gtp, install).await?;
                if let Some(ctx) = ctx {
                    match outcome {
                        Upsert::Skipped => ctx.note_known(peer.public_key),
                        Upsert::Installed | Upsert::Updated => ctx.note_installed(peer.public_key),
                    }
                }
            }
        }
        Ok(())
    }

    async fn remove_peer(&self, public_key: &[u8; 32]) -> Result<()> {
        let pk = PublicKey::from(*public_key);
        match &self.mode {
            Mode::Eager { device } => {
                let Some(device) = device.read().await.clone() else {
                    return Err(WgError::NotStarted);
                };
                device
                    .remove_peer(&pk)
                    .await
                    .map(|_| ())
                    .map_err(|e| WgError::Gotatun(format!("remove peer: {e}")))?;
            }
            Mode::Lazy(state) => {
                let Some(device) = state.device.read().await.clone() else {
                    return Err(WgError::NotStarted);
                };
                device
                    .remove_peer(&pk)
                    .await
                    .map(|_| ())
                    .map_err(|e| WgError::Gotatun(format!("remove peer: {e}")))?;
                if let Some(ctx) = state.ctx.read().await.as_ref() {
                    ctx.forget_installed(public_key);
                }
            }
        }
        Ok(())
    }

    fn supports_secondary_address(&self) -> bool {
        true
    }

    async fn add_secondary_address(&self, addr: Ipv4Addr, prefix: u8) -> Result<()> {
        let interface = self
            .interface
            .lock()
            .await
            .clone()
            .ok_or(WgError::NotStarted)?;
        ip_addr_add(interface, addr, prefix).await
    }

    async fn remove_secondary_address(&self, addr: Ipv4Addr, prefix: u8) -> Result<()> {
        let interface = self
            .interface
            .lock()
            .await
            .clone()
            .ok_or(WgError::NotStarted)?;
        ip_addr_remove(interface, addr, prefix).await
    }

    async fn list_peer_stats(&self) -> Result<Vec<BackendPeerStats>> {
        match &self.mode {
            Mode::Eager { device } => {
                let Some(device) = device.read().await.clone() else {
                    return Ok(Vec::new());
                };
                Ok(snapshot_peers(device.peers().await))
            }
            Mode::Lazy(state) => {
                let Some(device) = state.device.read().await.clone() else {
                    return Ok(Vec::new());
                };
                Ok(snapshot_peers(device.peers().await))
            }
        }
    }

    fn availability(&self) -> BackendAvailability {
        if !Path::new("/dev/net/tun").exists() {
            return BackendAvailability::missing("tun device unavailable");
        }
        match has_cap_net_admin() {
            Some(true) | None => BackendAvailability::ok(),
            Some(false) => BackendAvailability::missing("CAP_NET_ADMIN missing"),
        }
    }

    fn eager_seed_peers(&self) -> bool {
        matches!(self.mode, Mode::Eager { .. })
    }
}

/// Interface MTU, matching the kernel WireGuard default: it leaves room for
/// the tunnel overhead inside a 1500-byte path, so large packets are
/// fragmented or refused before encryption, never after it.
const INTERFACE_MTU: u32 = 1420;

async fn configure_link(interface: &str, subnet: Option<Ipv4Network>) -> Result<()> {
    move_interface_address(interface.to_owned(), None, subnet).await?;
    ip_link_set_up(interface.to_owned(), INTERFACE_MTU).await
}

async fn bring_up_eager(
    slot: &RwLock<Option<Arc<Device<Transports>>>>,
    params: BackendBringUp,
    uapi: UapiServer,
) -> Result<()> {
    if slot.read().await.is_some() {
        return Ok(());
    }
    let static_secret = StaticSecret::from(params.server_private_key);
    let tun = open_tun_retry(&params.interface).await?;
    let mut builder = gotatun::device::build()
        .with_default_udp()
        .with_ip(tun)
        .with_private_key(static_secret)
        .with_listen_port(params.listen_port)
        .with_uapi(uapi);

    for peer in &params.initial_peers {
        builder = builder.with_peer(peer_to_gotatun(peer)?);
    }

    let device = builder
        .build()
        .await
        .map_err(|e| WgError::Gotatun(format!("build device: {e}")))?;
    *slot.write().await = Some(Arc::new(device));
    Ok(())
}

async fn bring_up_lazy(state: &LazyState, params: BackendBringUp, uapi: UapiServer) -> Result<()> {
    if state.device.read().await.is_some() {
        return Ok(());
    }

    let static_secret = StaticSecret::from(params.server_private_key);
    let ctx = LazyContext::new(static_secret.clone(), Arc::clone(&state.resolver));

    // Build the device with NO private key and NO peers — gotatun's
    // `Connection::set_up` is only triggered inside the builder when
    // peers are present, so we delay the connection start until
    // `set_private_key` below trips Reconfigure::Yes.
    let factory = LazyPeerUdpFactory::new(UdpSocketFactory, Arc::clone(&ctx));
    let tun = open_tun_retry(&params.interface).await?;
    let device = gotatun::device::build()
        .with_udp(factory)
        .with_ip(tun)
        .with_listen_port(params.listen_port)
        .with_uapi(uapi)
        .build()
        .await
        .map_err(|e| WgError::Gotatun(format!("build device: {e}")))?;
    let device = Arc::new(device);

    // Install the device-backed installer on the context BEFORE the
    // connection comes up, so the very first inbound packet that
    // races a `set_private_key` already has a working installer.
    //
    // NSP-001: the installer holds a `Weak<Device>` rather than a
    // strong `Arc<Device>` to break the strong reference cycle that
    // otherwise pins the device alive forever:
    //
    //   Device --owns--> DeviceState
    //     --owns--> LazyPeerUdpFactory / LazyPeerUdpRecv
    //       --Arc<LazyContext>--> installer
    //         --Arc<Device>-->  (back here)
    //
    // With a strong installer ref the strong count never reached zero
    // on `down()`, gotatun's `Device::Drop` never fired, and the next
    // `up()` got EBUSY on the still-open TUN slot.
    let installer: Arc<dyn AddPeerCallback> = Arc::new(DeviceInstaller {
        device: Arc::downgrade(&device),
    });
    ctx.install_add_peer(installer)?;

    // Trigger Connection::set_up inside gotatun. Until this returns
    // the device is built but inert.
    device
        .set_private_key(static_secret)
        .await
        .map_err(|e| WgError::Gotatun(format!("set private_key: {e}")))?;

    *state.ctx.write().await = Some(Arc::clone(&ctx));
    *state.device.write().await = Some(Arc::clone(&device));
    spawn_eviction(state, &device, &ctx).await;
    Ok(())
}

async fn spawn_eviction(
    state: &LazyState,
    device: &Arc<Device<LazyTransports>>,
    ctx: &Arc<LazyContext>,
) {
    let mut slot = state.eviction.lock().await;
    if slot.is_some() {
        return;
    }
    let cancel = CancellationToken::new();
    let device = Arc::clone(device);
    let ctx = Arc::clone(ctx);
    let token = cancel.clone();
    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = token.cancelled() => break,
                _ = tokio::time::sleep(EVICTION_INTERVAL) => {}
            }
            evict_idle(&device, &ctx).await;
        }
    });
    *slot = Some(EvictionTask { cancel, handle });
}

fn peer_idle_expired(last_handshake: Option<Duration>, installation_age: Option<Duration>) -> bool {
    match last_handshake {
        Some(age) => age > EVICTION_IDLE,
        None => installation_age.is_some_and(|age| age > EVICTION_IDLE),
    }
}

async fn evict_idle(device: &Device<LazyTransports>, ctx: &Arc<LazyContext>) {
    let stats = device.peers().await;
    for ps in stats {
        let idle_too_long = peer_idle_expired(
            ps.stats.last_handshake,
            ctx.installation_age(&ps.peer.public_key.to_bytes()),
        );
        if !idle_too_long {
            continue;
        }
        if let Err(err) = device.remove_peer(&ps.peer.public_key).await {
            tracing::warn!(target: "nsp::wg::lazy", %err, "evict idle peer failed");
            continue;
        }
        ctx.forget_installed(&ps.peer.public_key.to_bytes());
        tracing::debug!(
            target: "nsp::wg::lazy",
            "evicted idle peer (no handshake within {}s)",
            EVICTION_IDLE.as_secs(),
        );
    }
    let pruned = ctx.prune_negative();
    if pruned > 0 {
        tracing::trace!(
            target: "nsp::wg::lazy",
            pruned,
            "pruned expired negative-cache entries",
        );
    }
}

fn snapshot_peers(peers: Vec<gotatun::device::configure::PeerStats>) -> Vec<BackendPeerStats> {
    peers
        .into_iter()
        .map(|ps| BackendPeerStats {
            public_key: ps.peer.public_key.to_bytes(),
            allowed_ip: ps.peer.allowed_ips.iter().find_map(|ip| match ip {
                IpNetwork::V4(v4) => Some(v4.ip()),
                IpNetwork::V6(_) => None,
            }),
            preshared_key: ps.peer.preshared_key,
            rx_bytes: ps.stats.rx_bytes as u64,
            tx_bytes: ps.stats.tx_bytes as u64,
            last_handshake: ps.stats.last_handshake,
        })
        .collect()
}

/// Type-erased shim that hands a freshly-resolved peer to the live
/// gotatun device.
///
/// Holds a [`Weak<Device>`] to break the reference cycle with
/// [`LazyContext`]; see `bring_up_lazy` for the full rationale. The
/// upgrade-and-call pattern in `add` means the installer becomes a
/// no-op once the device has been torn down, which is exactly the
/// desired behaviour: any handshake init that races a stop should
/// silently drop on the wire rather than resurrect the device.
struct DeviceInstaller {
    device: Weak<Device<LazyTransports>>,
}

#[async_trait]
impl AddPeerCallback for DeviceInstaller {
    async fn add(&self, peer: BackendPeer) -> Result<()> {
        let Some(device) = self.device.upgrade() else {
            return Err(WgError::NotStarted);
        };
        upsert_peer(&device, peer_to_gotatun(&peer)?, true)
            .await
            .map(|_| ())
    }

    async fn remove(&self, public_key: [u8; 32]) -> Result<()> {
        let Some(device) = self.device.upgrade() else {
            return Err(WgError::NotStarted);
        };
        device
            .remove_peer(&PublicKey::from(public_key))
            .await
            .map(|_| ())
            .map_err(|e| WgError::Gotatun(format!("lazy remove_peer: {e}")))
    }
}

/// What [`upsert_peer`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Upsert {
    Updated,
    Installed,
    Skipped,
}

/// Update `peer` in place when the device has it, or install it when
/// `install` allows. An update without an endpoint keeps the one the peer
/// has, as the kernel does; gotatun's own update would clear it.
async fn upsert_peer<T: DeviceTransports>(
    device: &Device<T>,
    peer: GtPeer,
    install: bool,
) -> Result<Upsert> {
    let key = peer.public_key;
    device
        .write(async |device| {
            let (endpoint, allowed_ips) = (peer.endpoint, peer.allowed_ips.clone());
            let (preshared_key, keepalive) = (peer.preshared_key, peer.keepalive);
            let updated = device
                .modify_peer(&key, |current| {
                    current.clear_allowed_ips();
                    current.add_allowed_ips(allowed_ips);
                    current.set_preshared_key(preshared_key);
                    current.set_keepalive(keepalive);
                    if endpoint.is_some() {
                        current.set_endpoint(endpoint);
                    }
                })
                .await;
            if updated {
                Upsert::Updated
            } else if install {
                device.add_peer(peer);
                Upsert::Installed
            } else {
                Upsert::Skipped
            }
        })
        .await
        .map_err(|e| WgError::Gotatun(format!("add peer: {e}")))
}

/// Open a TUN device by name, retrying for [`TUN_OPEN_RETRY_TOTAL`] on
/// kernel `EBUSY`. The previous `down()` may still be reaping the
/// gotatun connection-teardown task (see [`super::userspace`] module
/// docs); during that window the kernel keeps the named TUN slot
/// busy. Any non-EBUSY error returns immediately.
async fn open_tun_retry(interface: &str) -> Result<gotatun::tun::tun_async_device::TunDevice> {
    let deadline = Instant::now() + TUN_OPEN_RETRY_TOTAL;
    let mut attempts = 0_u32;
    loop {
        match gotatun::tun::tun_async_device::TunDevice::from_name(interface) {
            Ok(tun) => {
                if attempts > 0 {
                    tracing::info!(
                        target: "nsp::wg",
                        iface = interface,
                        attempts,
                        "tun slot freed; opened after retry",
                    );
                }
                return Ok(tun);
            }
            Err(err) => {
                attempts += 1;
                if Instant::now() < deadline && is_tun_busy(&err) {
                    tracing::debug!(
                        target: "nsp::wg",
                        iface = interface,
                        attempts,
                        %err,
                        "tun slot busy; retrying",
                    );
                    tokio::time::sleep(TUN_OPEN_RETRY_STEP).await;
                    continue;
                }
                return Err(WgError::Gotatun(format!(
                    "create tun `{interface}`: TUN device error: {err}"
                )));
            }
        }
    }
}

/// Whether the supplied tun-open error indicates the kernel is still
/// holding the TUN slot from a recent close. Walks the `Error::source`
/// chain looking for an [`std::io::Error`] with `raw_os_error() == EBUSY`
/// (16 on Linux); falls back to a stringified `"resource busy"` match
/// if the chain is interrupted by a non-downcastable wrapper.
fn is_tun_busy(err: &gotatun::tun::tun_async_device::Error) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            // EBUSY on Linux. Hard-coded to keep this crate free of a
            // libc direct dependency.
            if io.raw_os_error() == Some(16) {
                return true;
            }
        }
        cur = e.source();
    }
    err.to_string().to_lowercase().contains("resource busy")
}

/// Read `/proc/self/status` and return whether `CAP_NET_ADMIN` (bit 12) is
/// set in the effective capability mask. Returns `None` on non-Linux hosts
/// or when the probe cannot read the status file.
fn has_cap_net_admin() -> Option<bool> {
    const CAP_NET_ADMIN_BIT: u64 = 1 << 12;
    let data = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in data.lines() {
        if let Some(hex) = line.strip_prefix("CapEff:") {
            let hex = hex.trim();
            let bits = u64::from_str_radix(hex, 16).ok()?;
            return Some(bits & CAP_NET_ADMIN_BIT != 0);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_handshaken_peer_receives_full_installation_interval() {
        let installed = Instant::now();
        let now = installed + Duration::from_millis(520);
        // Calibrate the supplied monotonic time independently of the predicate.
        assert_eq!(now.duration_since(installed), Duration::from_millis(520));
        assert_eq!(EVICTION_IDLE, Duration::from_secs(180));
        assert!(
            !peer_idle_expired(None, Some(now.duration_since(installed))),
            "a successfully installed peer must not expire after half a second"
        );
        assert!(!peer_idle_expired(None, Some(Duration::from_secs(179))));
        assert!(!peer_idle_expired(None, Some(Duration::from_secs(180))));
        assert!(peer_idle_expired(None, Some(Duration::from_secs(181))));
        assert!(!peer_idle_expired(None, None));
        for installation_age in [None, Some(Duration::ZERO), Some(Duration::from_secs(181))] {
            assert!(!peer_idle_expired(
                Some(Duration::from_secs(179)),
                installation_age
            ));
            assert!(!peer_idle_expired(
                Some(Duration::from_secs(180)),
                installation_age
            ));
            assert!(peer_idle_expired(
                Some(Duration::from_secs(181)),
                installation_age
            ));
        }
    }

    /// EBUSY io::Error wrapped through the tun-crate `Io` variant and
    /// the gotatun-tun `OpenTun` wrapper must be classified as busy.
    /// This is the exact chain create_tun produces on a fast restart.
    #[test]
    fn supports_secondary_addresses() {
        // The DNS forwarder binds its second address on the TUN device.
        assert!(UserspaceBackend::new().supports_secondary_address());
    }

    #[test]
    fn ebusy_chain_is_recognised_as_busy() {
        let io_err = std::io::Error::from_raw_os_error(16);
        let tun_err = tun::Error::Io(io_err);
        let err = gotatun::tun::tun_async_device::Error::OpenTun(tun_err);
        assert!(is_tun_busy(&err), "EBUSY chain should be classified busy");
    }

    /// Permission-denied io::Error is *not* EBUSY — the retry loop
    /// must surface it immediately. EACCES = 13 on Linux.
    #[test]
    fn eacces_chain_is_not_busy() {
        let io_err = std::io::Error::from_raw_os_error(13);
        let tun_err = tun::Error::Io(io_err);
        let err = gotatun::tun::tun_async_device::Error::OpenTun(tun_err);
        assert!(
            !is_tun_busy(&err),
            "EACCES must not trigger the busy-retry path",
        );
    }

    /// Non-io tun error (string-wrapped) without an EBUSY source must
    /// not be retried.
    #[test]
    fn non_io_error_is_not_busy() {
        let tun_err = tun::Error::String("misc kernel weirdness".into());
        let err = gotatun::tun::tun_async_device::Error::OpenTun(tun_err);
        assert!(!is_tun_busy(&err));
    }

    /// Stringified-but-source-chain-broken errors still get recognised
    /// via the fallback substring match — defends against future
    /// wrapper layers that strip downcast access.
    #[test]
    fn stringified_busy_falls_back_to_substring_match() {
        let tun_err = tun::Error::String("Resource busy (os error 16)".into());
        let err = gotatun::tun::tun_async_device::Error::OpenTun(tun_err);
        assert!(is_tun_busy(&err));
    }
}

/// Privileged tests on a real TUN device. Run with
/// `cargo test -p nsp-wg-driver --features netns --lib -- --ignored`
/// as root or with CAP_NET_ADMIN.
#[cfg(all(test, feature = "netns", target_os = "linux"))]
mod netns_tests {
    use super::*;

    #[derive(Debug)]
    struct NoPeers;

    #[async_trait]
    impl PeerResolver for NoPeers {
        async fn resolve(&self, _: [u8; 32]) -> Result<Option<BackendPeer>> {
            Ok(None)
        }
    }

    fn is_root() -> bool {
        std::process::Command::new("id")
            .arg("-u")
            .output()
            .is_ok_and(|out| String::from_utf8_lossy(&out.stdout).trim() == "0")
    }

    fn bring_up(interface: &str, listen_port: u16) -> BackendBringUp {
        BackendBringUp {
            interface: interface.to_owned(),
            listen_port,
            server_private_key: [7; 32],
            subnet: Some("10.77.81.0/24".parse().unwrap()),
            initial_peers: Vec::new(),
        }
    }

    fn peer(key: u8, ip: &str, endpoint: Option<&str>) -> BackendPeer {
        BackendPeer {
            public_key: [key; 32],
            allowed_ip: ip.parse().unwrap(),
            endpoint: endpoint.map(|e| e.parse().unwrap()),
            keepalive: None,
            preshared_key: None,
        }
    }

    impl UserspaceBackend {
        async fn device_peers(&self) -> Vec<gotatun::device::configure::PeerStats> {
            match &self.mode {
                Mode::Eager { device } => device.read().await.clone().unwrap().peers().await,
                Mode::Lazy(state) => state.device.read().await.clone().unwrap().peers().await,
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore]
    async fn lazy_mode_installs_only_peers_it_can_reach() {
        if !is_root() {
            return;
        }
        let backend = UserspaceBackend::lazy(Arc::new(NoPeers));
        backend.up(bring_up("wgl834", 51834)).await.unwrap();

        // No endpoint: its client's handshake installs it.
        backend
            .add_or_update_peer(peer(1, "10.77.81.2", None))
            .await
            .unwrap();
        assert!(backend.list_peer_stats().await.unwrap().is_empty());

        // With an endpoint the server may have to start the handshake.
        backend
            .add_or_update_peer(peer(2, "10.77.81.3", Some("127.0.0.1:61000")))
            .await
            .unwrap();
        let live: Vec<[u8; 32]> = backend
            .list_peer_stats()
            .await
            .unwrap()
            .iter()
            .map(|stat| stat.public_key)
            .collect();
        assert_eq!(live, vec![[2; 32]]);

        // Removing a peer that was never installed succeeds.
        backend.remove_peer(&[1; 32]).await.unwrap();
        backend.down().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore]
    async fn wg_show_reads_the_device_through_its_uapi_socket() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        if !is_root() {
            return;
        }
        // gotatun binds its socket at build time only when it has peers.
        let backend = UserspaceBackend::new();
        let mut params = bring_up("wgl837", 51837);
        params.initial_peers = vec![peer(4, "10.77.81.6", Some("127.0.0.1:61002"))];
        backend.up(params).await.unwrap();
        let path = "/var/run/wireguard/wgl837.sock";

        let read = |request: &'static str| async move {
            let mut stream = tokio::net::UnixStream::connect(path).await.unwrap();
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut lines = BufReader::new(stream).lines();
            let mut reply = Vec::new();
            while let Some(line) = lines.next_line().await.unwrap() {
                if line.is_empty() {
                    break;
                }
                reply.push(line);
            }
            reply
        };
        let config = read("get=1\n\n").await;
        assert!(
            config.contains(&"listen_port=51837".to_owned()),
            "{config:?}"
        );
        assert!(
            config.contains(&format!("public_key={}", "04".repeat(32))),
            "{config:?}"
        );
        assert!(
            config.contains(&"allowed_ip=10.77.81.6/32".to_owned()),
            "{config:?}"
        );
        assert_eq!(config.last().map(String::as_str), Some("errno=0"));

        assert_eq!(read("set=1\nreplace_peers=true\n\n").await, vec!["errno=1"]);
        assert_eq!(backend.list_peer_stats().await.unwrap().len(), 1);

        backend.down().await.unwrap();
        assert!(!Path::new(path).exists());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore]
    async fn an_update_without_an_endpoint_keeps_the_endpoint() {
        if !is_root() {
            return;
        }
        for (backend, interface, port) in [
            (UserspaceBackend::new(), "wgl835", 51835),
            (UserspaceBackend::lazy(Arc::new(NoPeers)), "wgl836", 51836),
        ] {
            backend.up(bring_up(interface, port)).await.unwrap();
            backend
                .add_or_update_peer(peer(3, "10.77.81.4", Some("127.0.0.1:61001")))
                .await
                .unwrap();
            // As the kernel does: no endpoint means keep the current one.
            backend
                .add_or_update_peer(peer(3, "10.77.81.5", None))
                .await
                .unwrap();
            let peers = backend.device_peers().await;
            assert_eq!(peers.len(), 1, "{interface}");
            assert_eq!(
                peers[0].peer.endpoint,
                Some("127.0.0.1:61001".parse().unwrap()),
                "{interface}"
            );
            assert_eq!(
                peers[0].peer.allowed_ips,
                vec!["10.77.81.5/32".parse::<IpNetwork>().unwrap()],
                "{interface}"
            );
            backend.down().await.unwrap();
        }
    }
}
