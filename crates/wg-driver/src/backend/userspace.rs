//! Userspace backend on the nsplane WireGuard engine.
//!
//! Owns one engine for the lifetime of the interface: a TUN device with
//! segmentation offloads (`IFF_VNET_HDR` with TSO and USO) is its packet
//! source and sink, and a UDP socket with GRO and GSO its transport, so
//! packets cross both in batches rather than one per system call. The
//! engine configures neither: addresses, MTU and link state are set with
//! `ip`, as for the kernel backend.
//!
//! Two modes are supported:
//!
//! - **Eager** ([`UserspaceBackend::new`]): every peer in
//!   `BackendBringUp::initial_peers` is loaded into the engine at
//!   bring-up time.
//! - **Lazy** ([`UserspaceBackend::lazy`]): the engine starts with no
//!   peers; inbound handshake inits trigger a [`PeerResolver`] lookup
//!   that installs the peer on the fly. See [`super::lazy`] for the
//!   transport wrapper that drives this.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ipnetwork::Ipv4Network;
use nsplane::{
    AllowedIp, Ecn, Engine, EngineBuilder, EngineError, EngineHandle, PacketSink, PacketSource,
    Path, Peer, PeerStats, Transport, UdpTransport,
};
use nsplane_tun::{Tun, TunOptions};
use nsplane_uapi::{Uapi, TRANSPORT_ID};
use tokio::sync::RwLock;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::error::{Result, WgError};

use super::kernel::{ip_addr_add, ip_addr_remove, ip_link_set_up, move_interface_address};
use super::lazy::{AddPeerCallback, LazyContext, LazyTransport, PeerResolver};
use super::uapi::UapiSocket;
use super::{
    BackendAvailability, BackendBringUp, BackendKind, BackendPeer, BackendPeerStats, WgBackend,
};

/// How often the eviction loop runs in lazy mode. The same tick also
/// prunes the negative resolver cache.
const EVICTION_INTERVAL: Duration = Duration::from_secs(60);

/// Idle threshold after which a lazily-installed peer is removed from
/// the live engine. Three minutes covers the WireGuard rekey window
/// (REKEY_AFTER_TIME = 120s + REJECT_AFTER_TIME = 180s) — anything
/// older has no live session and would re-handshake before data
/// flows again, so dropping it is safe.
const EVICTION_IDLE: Duration = Duration::from_secs(180);

/// Interface MTU, matching the kernel WireGuard default: it leaves room for
/// the tunnel overhead inside a 1500-byte path, so large packets are
/// fragmented or refused before encryption, never after it.
const INTERFACE_MTU: u32 = 1420;

pub struct UserspaceBackend {
    /// `Some` in lazy mode.
    resolver: Option<Arc<dyn PeerResolver>>,
    live: RwLock<Option<Live>>,
}

/// The engine of a live interface and what hangs off it.
struct Live {
    device: Device,
    interface: String,
    /// Read-only UAPI socket of the engine, for `wg show`.
    _uapi: Option<UapiSocket>,
}

impl std::fmt::Debug for UserspaceBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = if self.resolver.is_some() {
            "lazy"
        } else {
            "eager"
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
            resolver: None,
            live: RwLock::new(None),
        }
    }

    /// Lazy mode — peers are looked up on demand via `resolver` when
    /// their handshake init arrives. `BackendBringUp::initial_peers`
    /// is ignored; it is the resolver's job to surface peers from
    /// persistence on a per-pubkey basis.
    pub fn lazy(resolver: Arc<dyn PeerResolver>) -> Self {
        Self {
            resolver: Some(resolver),
            live: RwLock::new(None),
        }
    }

    /// Snapshot of the live [`LazyContext`], if the backend is up in
    /// lazy mode. Useful for tests + status views.
    pub async fn lazy_context(&self) -> Option<Arc<LazyContext>> {
        self.live.read().await.as_ref()?.device.lazy.clone()
    }

    async fn interface(&self) -> Result<String> {
        Ok(self
            .live
            .read()
            .await
            .as_ref()
            .ok_or(WgError::NotStarted)?
            .interface
            .clone())
    }
}

#[async_trait]
impl WgBackend for UserspaceBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Userspace
    }

    async fn up(&self, params: BackendBringUp) -> Result<()> {
        let mut live = self.live.write().await;
        if live.is_some() {
            return Ok(());
        }
        let interface = params.interface;
        let (tun, transport) = open_data_plane(&interface, params.listen_port)?;
        // The TUN device is created bare: give it the gateway address and
        // raise the link, or the host neither answers nor routes for peers.
        // Dropping `tun` on failure removes the device again.
        configure_link(&interface, params.subnet).await?;
        let (source, sink) = tun
            .split()
            .map_err(|e| userspace(format!("open tun `{interface}`: {e}")))?;
        let port = transport.local_addr().port();
        let device = Device::start(
            source,
            sink,
            transport,
            StaticSecret::from(params.server_private_key),
            self.resolver.as_ref(),
        )?;
        if self.resolver.is_none() {
            for peer in &params.initial_peers {
                if let Err(err) = device.add_or_update_peer(peer).await {
                    device.stop().await;
                    return Err(err);
                }
            }
        }
        let uapi = match UapiSocket::bind(
            &interface,
            Uapi::with_listen_port(device.handle.clone(), port),
        ) {
            Ok(socket) => Some(socket),
            // Only `wg show` depends on it; the tunnel works without.
            Err(err) => {
                tracing::warn!(%interface, %err, "wg: no UAPI socket for wg show");
                None
            }
        };
        *live = Some(Live {
            device,
            interface,
            _uapi: uapi,
        });
        Ok(())
    }

    async fn set_interface_subnet(
        &self,
        old: Option<Ipv4Network>,
        new: Option<Ipv4Network>,
    ) -> Result<()> {
        move_interface_address(self.interface().await?, old, new).await
    }

    async fn down(&self) -> Result<()> {
        // Stopped under the lock: an `up` waits until the interface name
        // and the port are free again.
        let mut live = self.live.write().await;
        if let Some(live) = live.take() {
            drop(live._uapi);
            live.device.stop().await;
        }
        Ok(())
    }

    async fn is_running(&self) -> bool {
        self.live.read().await.is_some()
    }

    async fn add_or_update_peer(&self, peer: BackendPeer) -> Result<()> {
        let live = self.live.read().await;
        let live = live.as_ref().ok_or(WgError::NotStarted)?;
        live.device.add_or_update_peer(&peer).await
    }

    async fn remove_peer(&self, public_key: &[u8; 32]) -> Result<()> {
        let live = self.live.read().await;
        let live = live.as_ref().ok_or(WgError::NotStarted)?;
        live.device.remove_peer(public_key).await
    }

    fn supports_secondary_address(&self) -> bool {
        true
    }

    async fn add_secondary_address(&self, addr: Ipv4Addr, prefix: u8) -> Result<()> {
        ip_addr_add(self.interface().await?, addr, prefix).await
    }

    async fn remove_secondary_address(&self, addr: Ipv4Addr, prefix: u8) -> Result<()> {
        ip_addr_remove(self.interface().await?, addr, prefix).await
    }

    async fn list_peer_stats(&self) -> Result<Vec<BackendPeerStats>> {
        let live = self.live.read().await;
        match live.as_ref() {
            Some(live) => live.device.peer_stats().await,
            None => Ok(Vec::new()),
        }
    }

    fn availability(&self) -> BackendAvailability {
        if !std::path::Path::new("/dev/net/tun").exists() {
            return BackendAvailability::missing("tun device unavailable");
        }
        match has_cap_net_admin() {
            Some(true) | None => BackendAvailability::ok(),
            Some(false) => BackendAvailability::missing("CAP_NET_ADMIN missing"),
        }
    }

    fn eager_seed_peers(&self) -> bool {
        self.resolver.is_none()
    }
}

async fn configure_link(interface: &str, subnet: Option<Ipv4Network>) -> Result<()> {
    move_interface_address(interface.to_owned(), None, subnet).await?;
    ip_link_set_up(interface.to_owned(), INTERFACE_MTU).await
}

fn userspace(message: String) -> WgError {
    WgError::Userspace(message)
}

fn engine_error(err: EngineError) -> WgError {
    userspace(err.to_string())
}

/// Create the TUN device `interface` with segmentation offloads, and bind
/// the UDP socket on `listen_port` (0 picks one) for IPv4 and, where the
/// host has it, IPv6.
pub(crate) fn open_data_plane(interface: &str, listen_port: u16) -> Result<(Tun, UdpTransport)> {
    let tun = Tun::create_with(interface, TunOptions::new())
        .map_err(|e| userspace(format!("create tun `{interface}`: {e}")))?;
    let transport = UdpTransport::bind(
        TRANSPORT_ID,
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, listen_port)),
    )
    .map_err(|e| userspace(format!("bind udp port {listen_port}: {e}")))?;
    Ok((tun, transport))
}

/// The engine's description of `peer`. An update replaces the allowed IP,
/// the preshared key and the keepalive, and keeps the endpoint when `peer`
/// has none, as the kernel does.
pub(crate) fn peer_config(peer: &BackendPeer) -> Peer {
    Peer {
        allowed_ips: vec![AllowedIp {
            addr: IpAddr::V4(peer.allowed_ip),
            cidr: 32,
        }],
        replace_allowed_ips: true,
        // All zeros removes the key, 0 disables the keepalive.
        preshared_key: Some(peer.preshared_key.unwrap_or([0; 32])),
        persistent_keepalive: Some(peer.keepalive.unwrap_or(0)),
        path: peer.endpoint.map(endpoint_path),
        ..Peer::new(PublicKey::from(peer.public_key))
    }
}

/// The path to a peer's configured endpoint, over the UDP transport.
pub(crate) fn endpoint_path(addr: SocketAddr) -> Path {
    Path {
        transport: TRANSPORT_ID,
        addr,
        ecn: Ecn::NotEct,
    }
}

/// A running engine, with the lazy-peer machinery around it in lazy mode.
pub(crate) struct Device {
    engine: Engine,
    pub(crate) handle: EngineHandle,
    lazy: Option<Arc<LazyContext>>,
    eviction: Option<EvictionTask>,
}

struct EvictionTask {
    cancel: CancellationToken,
    handle: JoinHandle<()>,
}

impl Device {
    /// Start an engine with no peers on `source`, `sink` and `transport`;
    /// with a resolver, peers are installed as their handshakes arrive.
    pub(crate) fn start<Src: PacketSource, Snk: PacketSink, T: Transport>(
        source: Src,
        sink: Snk,
        transport: T,
        private_key: StaticSecret,
        resolver: Option<&Arc<dyn PeerResolver>>,
    ) -> Result<Self> {
        let builder = EngineBuilder::new(source, sink).private_key(private_key.clone());
        let lazy = resolver.map(|resolver| LazyContext::new(private_key, Arc::clone(resolver)));
        let builder = match &lazy {
            Some(ctx) => builder.transport(LazyTransport::new(transport, Arc::clone(ctx))),
            None => builder.transport(transport),
        };
        let engine = builder
            .build()
            .map_err(|e| userspace(format!("start engine: {e}")))?;
        let handle = engine.handle();
        let eviction = match &lazy {
            Some(ctx) => {
                ctx.install_add_peer(Arc::new(EngineInstaller {
                    handle: handle.clone(),
                }))?;
                Some(spawn_eviction(handle.clone(), Arc::clone(ctx)))
            }
            None => None,
        };
        Ok(Self {
            engine,
            handle,
            lazy,
            eviction,
        })
    }

    /// Stop the engine. Every engine task is joined before this returns,
    /// closing the TUN device and the socket.
    pub(crate) async fn stop(self) {
        if let Some(task) = self.eviction {
            task.cancel.cancel();
            let _ = task.handle.await;
        }
        let _ = self.handle.shutdown().await;
        if let Err(err) = self.engine.wait().await {
            tracing::warn!(target: "nsp::wg", %err, "userspace engine failed");
        }
    }

    async fn add_or_update_peer(&self, peer: &BackendPeer) -> Result<()> {
        let Some(ctx) = &self.lazy else {
            upsert(&self.handle, peer, true).await?;
            return Ok(());
        };
        // A peer without an endpoint can receive nothing before its
        // client's handshake, which installs it: installing it now
        // would only feed the eviction loop.
        if upsert(&self.handle, peer, peer.endpoint.is_some()).await? {
            ctx.note_installed(peer.public_key);
        } else {
            ctx.note_known(peer.public_key);
        }
        Ok(())
    }

    async fn remove_peer(&self, public_key: &[u8; 32]) -> Result<()> {
        self.handle
            .remove_peer(PublicKey::from(*public_key))
            .await
            .map_err(engine_error)?;
        if let Some(ctx) = &self.lazy {
            ctx.forget_installed(public_key);
        }
        Ok(())
    }

    async fn peer_stats(&self) -> Result<Vec<BackendPeerStats>> {
        let peers = self.handle.peers().await.map_err(engine_error)?;
        Ok(peers.into_iter().map(backend_stats).collect())
    }
}

/// Update `peer` on the engine when the engine has it, or install it when
/// `install` allows. Returns whether the engine has the peer now.
async fn upsert(handle: &EngineHandle, peer: &BackendPeer, install: bool) -> Result<bool> {
    let known = handle
        .peer_id(PublicKey::from(peer.public_key))
        .await
        .map_err(engine_error)?
        .is_some();
    if !known && !install {
        return Ok(false);
    }
    handle
        .add_or_update_peer(peer_config(peer))
        .await
        .map_err(engine_error)?;
    Ok(true)
}

fn backend_stats(peer: PeerStats) -> BackendPeerStats {
    BackendPeerStats {
        public_key: peer.public_key.to_bytes(),
        allowed_ip: peer.allowed_ips.iter().find_map(|ip| match ip.addr {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        }),
        preshared_key: peer.preshared_key,
        rx_bytes: peer.rx,
        tx_bytes: peer.tx,
        last_handshake: peer.last_handshake,
    }
}

/// Installs and removes lazily resolved peers on the engine. Once the
/// engine has stopped, every call fails, so a handshake init that races a
/// stop installs nothing.
struct EngineInstaller {
    handle: EngineHandle,
}

#[async_trait]
impl AddPeerCallback for EngineInstaller {
    async fn add(&self, peer: BackendPeer) -> Result<()> {
        upsert(&self.handle, &peer, true).await.map(|_| ())
    }

    async fn remove(&self, public_key: [u8; 32]) -> Result<()> {
        self.handle
            .remove_peer(PublicKey::from(public_key))
            .await
            .map_err(engine_error)
    }
}

fn spawn_eviction(handle: EngineHandle, ctx: Arc<LazyContext>) -> EvictionTask {
    let cancel = CancellationToken::new();
    let token = cancel.clone();
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = token.cancelled() => break,
                _ = tokio::time::sleep(EVICTION_INTERVAL) => {}
            }
            evict_idle(&handle, &ctx).await;
        }
    });
    EvictionTask {
        cancel,
        handle: task,
    }
}

fn peer_idle_expired(last_handshake: Option<Duration>, installation_age: Option<Duration>) -> bool {
    match last_handshake {
        Some(age) => age > EVICTION_IDLE,
        None => installation_age.is_some_and(|age| age > EVICTION_IDLE),
    }
}

async fn evict_idle(handle: &EngineHandle, ctx: &Arc<LazyContext>) {
    let peers = match handle.peers().await {
        Ok(peers) => peers,
        Err(err) => {
            tracing::warn!(target: "nsp::wg::lazy", %err, "list peers for eviction failed");
            return;
        }
    };
    for peer in peers {
        let key = peer.public_key.to_bytes();
        if !peer_idle_expired(peer.last_handshake, ctx.installation_age(&key)) {
            continue;
        }
        if let Err(err) = handle.remove_peer(peer.public_key).await {
            tracing::warn!(target: "nsp::wg::lazy", %err, "evict idle peer failed");
            continue;
        }
        ctx.forget_installed(&key);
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
    use std::collections::HashMap;
    use std::sync::Mutex as StdMutex;
    use std::time::Instant;

    use nsplane::{ChannelSink, ChannelSource, ChannelTransport, PacketBuf, PeerId};
    use tokio::sync::mpsc;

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

    #[test]
    fn supports_secondary_addresses() {
        // The DNS forwarder binds its second address on the TUN device.
        assert!(UserspaceBackend::new().supports_secondary_address());
    }

    #[derive(Debug, Default)]
    struct Peers(StdMutex<HashMap<[u8; 32], BackendPeer>>);

    #[async_trait]
    impl PeerResolver for Peers {
        async fn resolve(&self, public_key: [u8; 32]) -> Result<Option<BackendPeer>> {
            Ok(self.0.lock().unwrap().get(&public_key).cloned())
        }
    }

    const SERVER: &str = "192.0.2.1:51820";
    const CLIENT: &str = "192.0.2.2:40000";
    const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
    const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);

    fn peer(key: [u8; 32], ip: Ipv4Addr, endpoint: Option<&str>) -> BackendPeer {
        BackendPeer {
            public_key: key,
            allowed_ip: ip,
            endpoint: endpoint.map(|e| e.parse().unwrap()),
            keepalive: None,
            preshared_key: None,
        }
    }

    /// An IPv4 packet with an experimental protocol number; the engine
    /// routes on the addresses only.
    fn ipv4(src: Ipv4Addr, dst: Ipv4Addr) -> PacketBuf {
        let mut packet = vec![0x45, 0, 0, 24, 0, 0, 0x40, 0, 64, 253, 0, 0];
        packet.extend_from_slice(&src.octets());
        packet.extend_from_slice(&dst.octets());
        let mut sum: u32 = packet
            .chunks(2)
            .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        packet.extend_from_slice(b"ping");
        PacketBuf::from_packet(&packet)
    }

    /// A device on in-memory I/O and the test ends of its source and sink.
    struct Node {
        device: Device,
        input: mpsc::Sender<PacketBuf>,
        output: mpsc::Receiver<(PeerId, PacketBuf)>,
        _mtu: tokio::sync::watch::Sender<u16>,
    }

    fn node(
        transport: ChannelTransport,
        key: [u8; 32],
        resolver: Option<&Arc<dyn PeerResolver>>,
    ) -> Node {
        let (source, input, mtu) = ChannelSource::new(64, 1420);
        let (sink, output) = ChannelSink::new(64);
        let device =
            Device::start(source, sink, transport, StaticSecret::from(key), resolver).unwrap();
        Node {
            device,
            input,
            output,
            _mtu: mtu,
        }
    }

    fn link() -> (ChannelTransport, ChannelTransport) {
        ChannelTransport::pair(
            64,
            (TRANSPORT_ID, SERVER.parse().unwrap()),
            (TRANSPORT_ID, CLIENT.parse().unwrap()),
        )
    }

    async fn wait_for(what: &str, mut done: impl AsyncFnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !done().await {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn lazy_device_installs_a_known_client_on_its_handshake() {
        let (server_key, client_key) = ([1; 32], [2; 32]);
        let server_pub = PublicKey::from(&StaticSecret::from(server_key)).to_bytes();
        let client_pub = PublicKey::from(&StaticSecret::from(client_key)).to_bytes();
        let peers = Arc::new(Peers::default());
        peers
            .0
            .lock()
            .unwrap()
            .insert(client_pub, peer(client_pub, CLIENT_IP, None));
        let resolver: Arc<dyn PeerResolver> = peers;
        let (server_end, client_end) = link();
        let mut server = node(server_end, server_key, Some(&resolver));
        let client = node(client_end, client_key, None);
        client
            .device
            .add_or_update_peer(&BackendPeer {
                keepalive: Some(25),
                ..peer(server_pub, SERVER_IP, Some(SERVER))
            })
            .await
            .unwrap();

        // The first packet starts the handshake that installs the client.
        client.input.send(ipv4(CLIENT_IP, SERVER_IP)).await.unwrap();
        wait_for("the lazy install", async || {
            !server.device.peer_stats().await.unwrap().is_empty()
        })
        .await;
        let ctx = server.device.lazy.clone().unwrap();
        assert_eq!(ctx.installed_keys(), vec![client_pub]);

        // That handshake was dropped as unknown; the next one completes.
        let id = client
            .device
            .handle
            .peer_id(PublicKey::from(server_pub))
            .await
            .unwrap()
            .unwrap();
        client
            .device
            .handle
            .force_handshake(id, None)
            .await
            .unwrap();
        wait_for("a delivered packet", async || {
            client.input.send(ipv4(CLIENT_IP, SERVER_IP)).await.unwrap();
            tokio::time::timeout(Duration::from_millis(50), server.output.recv())
                .await
                .is_ok()
        })
        .await;
        let stats = server.device.peer_stats().await.unwrap();
        assert_eq!(stats[0].allowed_ip, Some(CLIENT_IP));
        assert!(stats[0].last_handshake.is_some());
        assert!(stats[0].rx_bytes > 0 && stats[0].tx_bytes > 0);

        // Not idle: the eviction pass keeps it.
        evict_idle(&server.device.handle, &ctx).await;
        assert_eq!(server.device.peer_stats().await.unwrap().len(), 1);

        server.device.stop().await;
        client.device.stop().await;
    }

    #[tokio::test]
    async fn lazy_device_installs_only_peers_it_can_reach() {
        let resolver: Arc<dyn PeerResolver> = Arc::new(Peers::default());
        let (server_end, _client_end) = link();
        let server = node(server_end, [1; 32], Some(&resolver));
        let device = &server.device;

        // No endpoint: its client's handshake installs it.
        device
            .add_or_update_peer(&peer([3; 32], CLIENT_IP, None))
            .await
            .unwrap();
        assert!(device.peer_stats().await.unwrap().is_empty());

        // With an endpoint the server may have to start the handshake.
        device
            .add_or_update_peer(&peer([4; 32], CLIENT_IP, Some(CLIENT)))
            .await
            .unwrap();
        let live: Vec<[u8; 32]> = device
            .peer_stats()
            .await
            .unwrap()
            .iter()
            .map(|stat| stat.public_key)
            .collect();
        assert_eq!(live, vec![[4; 32]]);
        assert_eq!(
            device.lazy.as_ref().unwrap().installed_keys(),
            vec![[4; 32]]
        );

        // Removing a peer that was never installed succeeds.
        device.remove_peer(&[3; 32]).await.unwrap();
        device.remove_peer(&[4; 32]).await.unwrap();
        assert!(device.peer_stats().await.unwrap().is_empty());
        assert!(device.lazy.as_ref().unwrap().installed_keys().is_empty());
        server.device.stop().await;
    }

    #[tokio::test]
    async fn an_update_keeps_the_endpoint_and_replaces_the_rest() {
        let resolver: Arc<dyn PeerResolver> = Arc::new(Peers::default());
        for resolver in [None, Some(&resolver)] {
            let (server_end, _client_end) = link();
            let server = node(server_end, [1; 32], resolver);
            let device = &server.device;
            device
                .add_or_update_peer(&BackendPeer {
                    keepalive: Some(25),
                    preshared_key: Some([9; 32]),
                    ..peer([5; 32], Ipv4Addr::new(10, 77, 0, 4), Some(CLIENT))
                })
                .await
                .unwrap();
            // As the kernel does: no endpoint means keep the current one.
            device
                .add_or_update_peer(&peer([5; 32], Ipv4Addr::new(10, 77, 0, 5), None))
                .await
                .unwrap();
            let peers = device.handle.peers().await.unwrap();
            assert_eq!(peers.len(), 1);
            let live = &peers[0];
            assert_eq!(live.path.map(|path| path.addr), CLIENT.parse().ok());
            assert_eq!(
                live.allowed_ips
                    .iter()
                    .map(|ip| (ip.addr, ip.cidr))
                    .collect::<Vec<_>>(),
                vec![(IpAddr::V4(Ipv4Addr::new(10, 77, 0, 5)), 32)]
            );
            assert_eq!(live.preshared_key, None);
            assert_eq!(live.persistent_keepalive, None);
            server.device.stop().await;
        }
    }
}

/// Privileged tests on a real TUN device. Run with
/// `cargo test -p nsp-wg-driver --features netns --lib -- --ignored`
/// as root or with CAP_NET_ADMIN.
#[cfg(all(test, feature = "netns", target_os = "linux"))]
mod netns_tests {
    use super::*;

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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore]
    async fn wg_show_reads_the_device_through_its_uapi_socket() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        if !is_root() {
            return;
        }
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
        assert!(!std::path::Path::new(path).exists());
    }
}
