//! Lazy peer resolution for the userspace backend.
//!
//! In lazy mode the gotatun device is brought up with **no peers**.
//! Inbound handshake-init packets are inspected on the UDP recv path
//! by [`LazyPeerUdpRecv`]: when the embedded static public key is not
//! yet installed on the device, an async task queries the configured
//! [`PeerResolver`] (usually a SQLite-backed lookup) and — on a hit —
//! calls `Device::add_or_update_peer` so the next handshake retransmit
//! lands on a fully-installed peer.
//!
//! This lets a single device serve a huge user base while keeping only
//! the actively-handshaking peers resident in memory. The kernel
//! backend keeps eager-loading because in-kernel WG already scales
//! peer lookup at near-zero cost.
//!
//! ## Lifecycle
//!
//! 1. Construct a [`LazyContext`] holding the server keys + resolver.
//! 2. Wrap the gotatun UDP factory with [`LazyPeerUdpFactory`].
//! 3. Build the device with no private key and no peers.
//! 4. Install an [`AddPeerCallback`] on the context that forwards to
//!    the freshly-built device.
//! 5. Call `Device::set_private_key(real_key)` — this trips
//!    `Reconfigure::Yes` inside gotatun, which starts the connection
//!    tasks. From this point on inbound packets flow through the
//!    wrapped recv and trigger lazy installs.
//!
//! ## DOS surface
//!
//! `parse_handshake_anon` succeeds for any 32-byte payload encrypted
//! with the (public) server static key, so an attacker can craft
//! handshake inits with arbitrary pubkeys to force DB scans. The
//! [`LazyContext`] caches negative resolutions for [`NEGATIVE_TTL`] to
//! keep that to one DB lookup per unique forged pubkey per minute. The
//! negative cache is pruned by the eviction task; it does not grow
//! unbounded between sweeps but it is not capped per-tick.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use gotatun::device::Peer as GtPeer;
use gotatun::noise::handshake::parse_handshake_anon;
use gotatun::packet::{Packet, PacketBufPool, WgHandshakeInit, WgPacketType};
use gotatun::udp::{UdpRecv, UdpTransportFactory, UdpTransportFactoryParams};
use ipnetwork::IpNetwork;
use tokio::sync::{Mutex as AsyncMutex, OnceCell};
use x25519_dalek::{PublicKey, StaticSecret};
use zerocopy::FromBytes;

use crate::error::{Result, WgError};

use super::BackendPeer;

/// Default TTL for negative resolution cache entries — pubkeys that
/// the resolver reported as unknown. Inbound handshake retries within
/// this window are silently dropped without hitting the DB.
pub const NEGATIVE_TTL: Duration = Duration::from_secs(60);

/// Resolves a peer's persisted material from a public key. The
/// userspace backend's lazy flow consults this on every previously-
/// unseen handshake init.
#[async_trait]
pub trait PeerResolver: Send + Sync + std::fmt::Debug {
    /// Look up the peer with `public_key` in persistent storage.
    ///
    /// `Ok(Some(peer))` installs the peer on the live device.
    /// `Ok(None)` is cached as "unknown" for [`NEGATIVE_TTL`].
    /// `Err(_)` is logged and not cached — the next retry will retry.
    async fn resolve(&self, public_key: [u8; 32]) -> Result<Option<BackendPeer>>;

    /// Re-check that a resolved peer is still present immediately
    /// before installing it on the live backend. Resolver
    /// implementations backed by persistent state should override
    /// this to close resolve/install staleness windows.
    async fn is_current(&self, peer: &BackendPeer) -> Result<bool> {
        let _ = peer;
        Ok(true)
    }

    /// Optional guard held across current-check, install, and stale
    /// rollback. The production DB resolver returns WgDriver's
    /// `peer_state` lock so lazy install cannot race `sync_from_db`
    /// IPAM release.
    fn install_guard(&self) -> Option<Arc<AsyncMutex<()>>> {
        None
    }
}

/// Type-erased shim that lets [`LazyContext`] call
/// `Device::add_or_update_peer` without leaking the device's
/// transport-tuple type into the public API.
#[async_trait]
pub(crate) trait AddPeerCallback: Send + Sync {
    async fn add(&self, peer: BackendPeer) -> Result<()>;
    async fn remove(&self, public_key: [u8; 32]) -> Result<()>;
}

struct InstalledPeer {
    installed_at: Instant,
    validated: bool,
}

/// Shared state between the wrapped UDP recv tasks and the rest of
/// the backend (eviction loop, post-build wiring).
pub struct LazyContext {
    server_private: StaticSecret,
    server_public: PublicKey,
    resolver: Arc<dyn PeerResolver>,
    /// Physical installation lifetime and independently validated lookup eligibility.
    /// Only validated entries skip authoritative resolution; every installed
    /// entry retains its original age until successful removal.
    installed: StdRwLock<HashMap<[u8; 32], InstalledPeer>>,
    installation_clock: Arc<dyn Fn() -> Instant + Send + Sync>,
    /// Pubkeys the resolver reported as unknown, and when. Pruned by
    /// the eviction task.
    negative: StdMutex<HashMap<[u8; 32], Instant>>,
    /// Pubkeys with an in-flight resolve task. Used to single-flight
    /// duplicate handshake inits during the resolve window.
    in_flight: StdMutex<HashSet<[u8; 32]>>,
    /// Filled after `Device::build` so the recv path can install peers.
    /// Until populated, the wrapper drops handshake inits silently
    /// (the WG client will retry).
    add_peer: OnceCell<Arc<dyn AddPeerCallback>>,
    /// Optional driver peer-state lock. Production lazy installs use
    /// the same guard as `WgDriver::sync_from_db` so recheck, install,
    /// and stale-install rollback cannot race IPAM release.
    install_guard: Option<Arc<AsyncMutex<()>>>,
    negative_ttl: Duration,
}

impl std::fmt::Debug for LazyContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LazyContext")
            .field("resolver", &self.resolver)
            .field(
                "installed_count",
                &self.installed.read().map(|s| s.len()).unwrap_or(0),
            )
            .finish_non_exhaustive()
    }
}

impl LazyContext {
    pub fn new(server_private: StaticSecret, resolver: Arc<dyn PeerResolver>) -> Arc<Self> {
        let server_public = PublicKey::from(&server_private);
        let install_guard = resolver.install_guard();
        Arc::new(Self {
            server_private,
            server_public,
            resolver,
            installed: StdRwLock::new(HashMap::new()),
            installation_clock: Arc::new(Instant::now),
            negative: StdMutex::new(HashMap::new()),
            in_flight: StdMutex::new(HashSet::new()),
            add_peer: OnceCell::new(),
            install_guard,
            negative_ttl: NEGATIVE_TTL,
        })
    }

    /// Wire the device-backed installer. Must be called after
    /// `Device::build` and before `Device::set_private_key` so the
    /// recv tasks have an installer the moment the connection comes
    /// up.
    pub(crate) fn install_add_peer(&self, cb: Arc<dyn AddPeerCallback>) -> Result<()> {
        self.add_peer
            .set(cb)
            .map_err(|_| WgError::Invalid("lazy add_peer already installed".into()))
    }

    /// Snapshot of installed pubkeys with successful currency validation.
    pub fn installed_keys(&self) -> Vec<[u8; 32]> {
        self.installed
            .read()
            .map(|s| {
                s.iter()
                    .filter_map(|(key, peer)| peer.validated.then_some(*key))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Mark a pubkey as installed without going through the lazy
    /// resolve flow. Used when the operator explicitly adds a peer
    /// via the API so the recv-path fast-path skips redundant work.
    pub fn note_installed(&self, pubkey: [u8; 32]) {
        self.record_installation(pubkey, true);
    }

    /// Forget an "unknown" resolution of `pubkey`: its peer exists now, so
    /// its next handshake resolves it instead of waiting out
    /// [`NEGATIVE_TTL`].
    pub fn note_known(&self, pubkey: [u8; 32]) {
        if let Ok(mut negative) = self.negative.lock() {
            negative.remove(&pubkey);
        }
    }

    fn record_installation(&self, pubkey: [u8; 32], validated: bool) {
        if let Ok(mut installed) = self.installed.write() {
            let peer = installed.entry(pubkey).or_insert_with(|| InstalledPeer {
                installed_at: (self.installation_clock)(),
                validated,
            });
            peer.validated = validated;
        }
    }

    fn invalidate_validation(&self, pubkey: &[u8; 32]) {
        if let Ok(mut installed) = self.installed.write() {
            if let Some(peer) = installed.get_mut(pubkey) {
                peer.validated = false;
            }
        }
        if let Ok(mut negative) = self.negative.lock() {
            negative.remove(pubkey);
        }
    }

    fn publish_validation(&self, pubkey: &[u8; 32]) {
        if let Ok(mut installed) = self.installed.write() {
            if let Some(peer) = installed.get_mut(pubkey) {
                peer.validated = true;
            }
        }
    }

    fn is_validated_installed(&self, pubkey: &[u8; 32]) -> bool {
        self.installed
            .read()
            .map(|installed| installed.get(pubkey).is_some_and(|peer| peer.validated))
            .unwrap_or(false)
    }

    /// Age since the first successful installation; updates retain that origin.
    pub(crate) fn installation_age(&self, pubkey: &[u8; 32]) -> Option<Duration> {
        self.installed
            .read()
            .ok()?
            .get(pubkey)
            .map(|installed| (self.installation_clock)().duration_since(installed.installed_at))
    }

    /// Drop a pubkey from the installed mirror. Called by the
    /// eviction task after it removes the peer from the live device,
    /// and by the explicit `remove_peer` path.
    pub fn forget_installed(&self, pubkey: &[u8; 32]) {
        if let Ok(mut s) = self.installed.write() {
            s.remove(pubkey);
        }
    }

    /// Borrow the resolver. Useful for building a fresh
    /// [`LazyContext`] on `up()` after a previous `down()` cleared
    /// the slot.
    pub fn resolver(&self) -> Arc<dyn PeerResolver> {
        Arc::clone(&self.resolver)
    }

    /// Prune negative-cache entries older than [`Self::negative_ttl`].
    /// Returns the number of entries dropped.
    pub fn prune_negative(&self) -> usize {
        let Ok(mut neg) = self.negative.lock() else {
            return 0;
        };
        let before = neg.len();
        neg.retain(|_, ts| ts.elapsed() < self.negative_ttl);
        before - neg.len()
    }

    /// Inspect a freshly-received UDP packet and, when it is a
    /// handshake init for an unknown pubkey, spawn a resolve+install
    /// task. The packet itself is left untouched and will continue
    /// downstream into gotatun's normal pipeline.
    fn try_register(self: &Arc<Self>, packet: &[u8]) {
        // No installer wired up yet — nothing we can do with a hit.
        if self.add_peer.get().is_none() {
            return;
        }
        let Some(pubkey) = parse_init_pubkey(packet, &self.server_private, &self.server_public)
        else {
            return;
        };

        if self.is_validated_installed(&pubkey) {
            return;
        }

        if let Ok(neg) = self.negative.lock() {
            if let Some(ts) = neg.get(&pubkey) {
                if ts.elapsed() < self.negative_ttl {
                    return;
                }
            }
        }

        if let Ok(mut flight) = self.in_flight.lock() {
            if !flight.insert(pubkey) {
                return;
            }
        } else {
            return;
        }

        let ctx = Arc::clone(self);
        tokio::spawn(async move {
            ctx.resolve_and_install(pubkey).await;
        });
    }

    async fn resolve_and_install(self: Arc<Self>, pubkey: [u8; 32]) {
        let result = if let Some(cb) = self.add_peer.get() {
            let cb = Arc::clone(cb);
            let remove_cb = Arc::clone(&cb);
            self.resolve_and_install_with(
                pubkey,
                move |peer| {
                    let cb = Arc::clone(&cb);
                    async move { cb.add(peer).await }
                },
                move |public_key| async move { remove_cb.remove(public_key).await },
            )
            .await
        } else {
            Ok(false)
        };
        if let Err(err) = result {
            tracing::warn!(
                target: "nsp::wg::lazy",
                %err,
                pubkey = %hex_short(&pubkey),
                "lazy resolve/install failed",
            );
        }
        if let Ok(mut flight) = self.in_flight.lock() {
            flight.remove(&pubkey);
        }
    }

    #[doc(hidden)]
    pub async fn resolve_and_install_for_test<F, Fut, R, RFut>(
        &self,
        pubkey: [u8; 32],
        install: F,
        remove: R,
    ) -> Result<bool>
    where
        F: Fn(BackendPeer) -> Fut + Send,
        Fut: Future<Output = Result<()>> + Send,
        R: FnOnce([u8; 32]) -> RFut + Clone + Send,
        RFut: Future<Output = Result<()>> + Send,
    {
        self.resolve_and_install_with(pubkey, install, remove).await
    }

    async fn resolve_and_install_with<F, Fut, R, RFut>(
        &self,
        pubkey: [u8; 32],
        install: F,
        remove: R,
    ) -> Result<bool>
    where
        F: Fn(BackendPeer) -> Fut + Send,
        Fut: Future<Output = Result<()>> + Send,
        R: FnOnce([u8; 32]) -> RFut + Clone + Send,
        RFut: Future<Output = Result<()>> + Send,
    {
        self.invalidate_validation(&pubkey);
        let Some(peer) = self.resolver.resolve(pubkey).await? else {
            if let Ok(mut neg) = self.negative.lock() {
                neg.insert(pubkey, Instant::now());
            }
            tracing::trace!(
                target: "nsp::wg::lazy",
                pubkey = %hex_short(&pubkey),
                "lazy resolve: unknown peer",
            );
            return Ok(false);
        };

        let _install_guard = match &self.install_guard {
            Some(guard) => Some(guard.lock().await),
            None => None,
        };
        if !self.resolver.is_current(&peer).await? {
            tracing::debug!(
                target: "nsp::wg::lazy",
                pubkey = %hex_short(&pubkey),
                "lazy resolve: peer row disappeared before install",
            );
            return Ok(false);
        }

        match install(peer.clone()).await {
            Ok(()) => {
                self.record_installation(pubkey, false);
                if !self.resolver.is_current(&peer).await? {
                    // Each successful installation may need its own rollback.
                    if let Err(err) = remove.clone()(pubkey).await {
                        tracing::warn!(
                            target: "nsp::wg::lazy",
                            %err,
                            pubkey = %hex_short(&pubkey),
                            "lazy stale-install rollback failed",
                        );
                        return Err(err);
                    }
                    self.forget_installed(&pubkey);
                    if let Some(current_peer) = self.resolver.resolve(pubkey).await? {
                        if self.resolver.is_current(&current_peer).await? {
                            install(current_peer.clone()).await?;
                            self.record_installation(pubkey, false);
                            if self.resolver.is_current(&current_peer).await? {
                                self.publish_validation(&pubkey);
                            } else {
                                remove(pubkey).await?;
                                self.forget_installed(&pubkey);
                            }
                        }
                    }
                    tracing::debug!(
                        target: "nsp::wg::lazy",
                        pubkey = %hex_short(&pubkey),
                        "lazy resolve: peer row changed or disappeared during install",
                    );
                    return Ok(false);
                }
                self.publish_validation(&pubkey);
                if let Ok(mut neg) = self.negative.lock() {
                    neg.remove(&pubkey);
                }
                tracing::debug!(
                    target: "nsp::wg::lazy",
                    pubkey = %hex_short(&pubkey),
                    "peer installed via lazy resolver",
                );
                Ok(true)
            }
            Err(err) => {
                tracing::warn!(
                    target: "nsp::wg::lazy",
                    %err,
                    pubkey = %hex_short(&pubkey),
                    "lazy add_peer failed",
                );
                Ok(false)
            }
        }
    }
}

fn hex_short(bytes: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(8);
    for b in &bytes[..4] {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Decode the embedded peer static public key from a handshake init
/// packet. Returns `None` if the buffer is the wrong size, the type
/// byte does not match, or AEAD-open fails.
pub(crate) fn parse_init_pubkey(
    packet: &[u8],
    server_private: &StaticSecret,
    server_public: &PublicKey,
) -> Option<[u8; 32]> {
    if packet.len() < WgHandshakeInit::LEN {
        return None;
    }
    if packet[0] != WgPacketType::HandshakeInit.0 {
        return None;
    }
    let init = WgHandshakeInit::ref_from_bytes(&packet[..WgHandshakeInit::LEN]).ok()?;
    let half = parse_handshake_anon(server_private, server_public, init).ok()?;
    Some(half.peer_static_public)
}

/// Convert a [`BackendPeer`] into gotatun's peer config. Mirrors the
/// helper in `userspace.rs` to avoid leaking that module's private
/// helpers across the file boundary.
pub(crate) fn peer_to_gotatun(peer: &BackendPeer) -> Result<GtPeer> {
    let public = PublicKey::from(peer.public_key);
    let allowed_ip: IpNetwork = format!("{}/32", peer.allowed_ip)
        .parse()
        .map_err(|e| WgError::Invalid(format!("peer allowed_ip: {e}")))?;
    let mut gtp = GtPeer::new(public).with_allowed_ip(allowed_ip);
    if let Some(endpoint) = peer.endpoint {
        gtp = gtp.with_endpoint(endpoint);
    }
    if let Some(psk) = peer.preshared_key {
        gtp = gtp.with_preshared_key(psk);
    }
    if let Some(k) = peer.keepalive {
        gtp.keepalive = Some(k);
    }
    Ok(gtp)
}

/// Wraps a [`UdpTransportFactory`] so that each bound recv socket
/// passes through [`LazyPeerUdpRecv`].
pub struct LazyPeerUdpFactory<F: UdpTransportFactory> {
    inner: F,
    ctx: Arc<LazyContext>,
}

impl<F: UdpTransportFactory> LazyPeerUdpFactory<F> {
    pub fn new(inner: F, ctx: Arc<LazyContext>) -> Self {
        Self { inner, ctx }
    }
}

impl<F: UdpTransportFactory> UdpTransportFactory for LazyPeerUdpFactory<F> {
    type SendV4 = F::SendV4;
    type SendV6 = F::SendV6;
    type RecvV4 = LazyPeerUdpRecv<F::RecvV4>;
    type RecvV6 = LazyPeerUdpRecv<F::RecvV6>;

    async fn bind(
        &mut self,
        params: &UdpTransportFactoryParams,
    ) -> io::Result<((Self::SendV4, Self::RecvV4), (Self::SendV6, Self::RecvV6))> {
        let ((send4, recv4), (send6, recv6)) = self.inner.bind(params).await?;
        Ok((
            (send4, LazyPeerUdpRecv::new(recv4, Arc::clone(&self.ctx))),
            (send6, LazyPeerUdpRecv::new(recv6, Arc::clone(&self.ctx))),
        ))
    }
}

/// Wraps a [`UdpRecv`] to run [`LazyContext::try_register`] on every
/// inbound packet before handing it off to gotatun.
pub struct LazyPeerUdpRecv<R: UdpRecv> {
    inner: R,
    ctx: Arc<LazyContext>,
}

impl<R: UdpRecv> LazyPeerUdpRecv<R> {
    pub fn new(inner: R, ctx: Arc<LazyContext>) -> Self {
        Self { inner, ctx }
    }
}

impl<R: UdpRecv> UdpRecv for LazyPeerUdpRecv<R> {
    type RecvManyBuf = R::RecvManyBuf;

    async fn recv_from(&mut self, pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        let (packet, addr) = self.inner.recv_from(pool).await?;
        self.ctx.try_register(&packet);
        Ok((packet, addr))
    }

    async fn recv_many_from(
        &mut self,
        recv_buf: &mut Self::RecvManyBuf,
        pool: &mut PacketBufPool,
        packets: &mut Vec<(Packet, SocketAddr)>,
    ) -> io::Result<()> {
        let start = packets.len();
        self.inner.recv_many_from(recv_buf, pool, packets).await?;
        for (packet, _) in &packets[start..] {
            self.ctx.try_register(packet);
        }
        Ok(())
    }

    fn enable_udp_gro(&self) -> io::Result<()> {
        self.inner.enable_udp_gro()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    mod replacement_validation {
        use super::*;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Mutex,
        };

        #[derive(Debug)]
        struct ChangingPeer {
            current: Mutex<Option<BackendPeer>>,
            checks: AtomicUsize,
        }

        #[async_trait]
        impl PeerResolver for ChangingPeer {
            async fn resolve(&self, _key: [u8; 32]) -> Result<Option<BackendPeer>> {
                Ok(self.current.lock().unwrap().clone())
            }

            async fn is_current(&self, peer: &BackendPeer) -> Result<bool> {
                self.checks.fetch_add(1, Ordering::SeqCst);
                Ok(self
                    .current
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_some_and(|current| current.allowed_ip == peer.allowed_ip))
            }
        }

        #[tokio::test]
        async fn a_second_stale_installation_cannot_leave_a_live_replacement() {
            let mut observations = Vec::new();
            for revoke_at in [1, 2] {
                let key = [19; 32];
                let original = BackendPeer {
                    public_key: key,
                    allowed_ip: Ipv4Addr::new(10, 0, 0, 2),
                    endpoint: None,
                    keepalive: None,
                    preshared_key: None,
                };
                let mut replacement = original.clone();
                replacement.allowed_ip = Ipv4Addr::new(10, 0, 0, 3);
                let resolver = Arc::new(ChangingPeer {
                    current: Mutex::new(Some(original)),
                    checks: AtomicUsize::new(0),
                });
                let ctx = LazyContext::new(StaticSecret::from([3; 32]), resolver.clone());
                let live = Mutex::new(None);
                let installations = AtomicUsize::new(0);
                let removals = AtomicUsize::new(0);
                let result = ctx
                    .resolve_and_install_for_test(
                        key,
                        |peer| {
                            *live.lock().unwrap() = Some(peer);
                            let count = installations.fetch_add(1, Ordering::SeqCst) + 1;
                            *resolver.current.lock().unwrap() = if count == revoke_at {
                                None
                            } else {
                                Some(replacement.clone())
                            };
                            async { Ok(()) }
                        },
                        |removed| {
                            assert_eq!(removed, key);
                            removals.fetch_add(1, Ordering::SeqCst);
                            *live.lock().unwrap() = None;
                            async { Ok(()) }
                        },
                    )
                    .await;
                assert!(resolver.current.lock().unwrap().is_none());
                assert!(ctx.installed_keys().is_empty());
                assert!(!result.unwrap());
                let observed = (
                    revoke_at,
                    installations.load(Ordering::SeqCst),
                    removals.load(Ordering::SeqCst),
                    resolver.checks.load(Ordering::SeqCst),
                    live.lock().unwrap().as_ref().map(|peer| peer.allowed_ip),
                );
                eprintln!("live installation after revocation: {observed:?}");
                observations.push(observed);
            }
            assert_eq!(
                observations,
                vec![(1, 1, 1, 2, None), (2, 2, 2, 4, None)],
                "a replacement rejected by its own post-install check must be removed from the live backend"
            );
        }
    }

    mod installation_boundaries {
        use super::*;
        use std::collections::VecDeque;
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Debug)]
        struct CurrencySequence {
            peer: BackendPeer,
            checks: StdMutex<VecDeque<&'static str>>,
        }

        #[async_trait]
        impl PeerResolver for CurrencySequence {
            async fn resolve(&self, _: [u8; 32]) -> Result<Option<BackendPeer>> {
                Ok(Some(self.peer.clone()))
            }

            async fn is_current(&self, _: &BackendPeer) -> Result<bool> {
                match self.checks.lock().unwrap().pop_front().unwrap() {
                    "yes" => Ok(true),
                    "no" => Ok(false),
                    "read" => Err(WgError::Invalid("read".into())),
                    _ => unreachable!(),
                }
            }
        }

        #[tokio::test]
        async fn every_installation_boundary_preserves_cleanup_and_validation() {
            // Expected counts and state are independent of the implementation.
            let cases = [
                (vec!["yes", "yes"], 0, 0, 1, 0, "true", true, true),
                (vec!["no"], 0, 0, 0, 0, "false", false, false),
                (vec!["read"], 0, 0, 0, 0, "read", false, false),
                (vec!["yes", "read"], 0, 0, 1, 0, "read", true, false),
                (vec!["yes"], 1, 0, 1, 0, "false", false, false),
                (vec!["yes", "no"], 0, 1, 1, 1, "remove", true, false),
                (vec!["yes", "no", "no"], 0, 0, 1, 1, "false", false, false),
                (vec!["yes", "no", "read"], 0, 0, 1, 1, "read", false, false),
                (vec!["yes", "no", "yes"], 2, 0, 2, 1, "add", false, false),
                (
                    vec!["yes", "no", "yes", "yes"],
                    0,
                    0,
                    2,
                    1,
                    "false",
                    true,
                    true,
                ),
                (
                    vec!["yes", "no", "yes", "read"],
                    0,
                    0,
                    2,
                    1,
                    "read",
                    true,
                    false,
                ),
                (
                    vec!["yes", "no", "yes", "no"],
                    0,
                    0,
                    2,
                    2,
                    "false",
                    false,
                    false,
                ),
                (
                    vec!["yes", "no", "yes", "no"],
                    0,
                    2,
                    2,
                    2,
                    "remove",
                    true,
                    false,
                ),
            ];
            for (checks, fail_add, fail_remove, adds, removes, outcome, live, validated) in cases {
                let key = [23; 32];
                let resolver = Arc::new(CurrencySequence {
                    peer: dummy_peer(key),
                    checks: StdMutex::new(checks.into()),
                });
                let (ctx, clock) = controlled_installation_context(resolver.clone());
                let origin = *clock.lock().unwrap();
                let add_calls = AtomicUsize::new(0);
                let remove_calls = AtomicUsize::new(0);
                let backend_live = StdMutex::new(false);
                let result = ctx
                    .resolve_and_install_for_test(
                        key,
                        |_| {
                            let count = add_calls.fetch_add(1, Ordering::SeqCst) + 1;
                            let result = if count == fail_add {
                                Err(WgError::Invalid("add".into()))
                            } else {
                                *backend_live.lock().unwrap() = true;
                                *clock.lock().unwrap() =
                                    origin + Duration::from_secs(count as u64 * 20);
                                Ok(())
                            };
                            async { result }
                        },
                        |_| {
                            let count = remove_calls.fetch_add(1, Ordering::SeqCst) + 1;
                            let result = if count == fail_remove {
                                Err(WgError::Invalid("remove".into()))
                            } else {
                                *backend_live.lock().unwrap() = false;
                                Ok(())
                            };
                            async { result }
                        },
                    )
                    .await;
                let actual_outcome = match result {
                    Ok(true) => "true".to_owned(),
                    Ok(false) => "false".to_owned(),
                    Err(WgError::Invalid(message)) => message,
                    Err(err) => panic!("unexpected error: {err}"),
                };
                assert_eq!(actual_outcome, outcome);
                assert_eq!(add_calls.load(Ordering::SeqCst), adds);
                assert_eq!(remove_calls.load(Ordering::SeqCst), removes);
                assert!(resolver.checks.lock().unwrap().is_empty());
                assert_eq!(*backend_live.lock().unwrap(), live);
                assert_eq!(ctx.is_validated_installed(&key), validated);
                assert_eq!(
                    ctx.installed_keys(),
                    if validated { vec![key] } else { vec![] }
                );
                for elapsed in [100, 101] {
                    *clock.lock().unwrap() = origin + Duration::from_secs(elapsed);
                    assert_eq!(
                        clock.lock().unwrap().duration_since(origin),
                        Duration::from_secs(elapsed)
                    );
                    assert_eq!(
                        ctx.installation_age(&key),
                        live.then(|| Duration::from_secs(elapsed - adds as u64 * 20))
                    );
                }
            }
        }
    }

    mod currency_validation {
        use super::*;
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Debug)]
        pub(super) struct CurrentReadFailure {
            pub(super) peer: BackendPeer,
            pub(super) fail_at: Option<usize>,
            pub(super) checks: AtomicUsize,
        }

        #[async_trait]
        impl PeerResolver for CurrentReadFailure {
            async fn resolve(&self, public_key: [u8; 32]) -> Result<Option<BackendPeer>> {
                assert_eq!(public_key, self.peer.public_key);
                Ok(Some(self.peer.clone()))
            }

            async fn is_current(&self, _peer: &BackendPeer) -> Result<bool> {
                let check = self.checks.fetch_add(1, Ordering::SeqCst) + 1;
                if self.fail_at == Some(check) {
                    Err(WgError::Invalid("persistent currency read failed".into()))
                } else {
                    Ok(true)
                }
            }
        }

        #[tokio::test]
        async fn lazy_currency_read_failures_remain_eligible_for_another_lookup() {
            let mut observations = Vec::new();
            for fail_at in [Some(1), Some(2), None] {
                let key = [7; 32];
                let resolver = Arc::new(CurrentReadFailure {
                    peer: BackendPeer {
                        public_key: key,
                        allowed_ip: Ipv4Addr::new(10, 0, 0, 2),
                        endpoint: None,
                        keepalive: None,
                        preshared_key: None,
                    },
                    fail_at,
                    checks: AtomicUsize::new(0),
                });
                let ctx = LazyContext::new(StaticSecret::from([1; 32]), resolver.clone());
                let installations = AtomicUsize::new(0);
                let result = ctx
                    .resolve_and_install_for_test(
                        key,
                        |_| async {
                            installations.fetch_add(1, Ordering::SeqCst);
                            Ok(())
                        },
                        |_| async { Ok(()) },
                    )
                    .await;
                let observed = (
                    fail_at,
                    result.is_err(),
                    installations.load(Ordering::SeqCst),
                    resolver.checks.load(Ordering::SeqCst),
                    ctx.installed_keys().len(),
                );
                eprintln!("currency read observation: {observed:?}");
                observations.push(observed);
            }

            assert_eq!(
                observations,
                vec![
                    (Some(1), true, 0, 1, 0),
                    (Some(2), true, 1, 2, 0),
                    (None, false, 1, 2, 1),
                ],
                "failed currency validation must not populate the cache that skips incoming handshake lookup"
            );
        }
    }

    #[tokio::test]
    async fn currency_errors_preserve_physical_age_without_cache_eligibility() {
        use currency_validation::CurrentReadFailure;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let key = [9; 32];
        let resolver = Arc::new(CurrentReadFailure {
            peer: dummy_peer(key),
            fail_at: Some(2),
            checks: AtomicUsize::new(0),
        });
        let (ctx, clock) = controlled_installation_context(resolver.clone());
        let origin = *clock.lock().unwrap();
        let result = ctx
            .resolve_and_install_for_test(
                key,
                |_| {
                    *clock.lock().unwrap() = origin + Duration::from_secs(20);
                    async { Ok(()) }
                },
                |_| async { Ok(()) },
            )
            .await;
        // Calibrate completion time before reading installation age.
        assert_eq!(
            clock.lock().unwrap().duration_since(origin),
            Duration::from_secs(20)
        );
        assert!(result.is_err());
        assert!(ctx.installed_keys().is_empty());
        assert!(!ctx.is_validated_installed(&key));
        assert_eq!(ctx.installation_age(&key), Some(Duration::ZERO));
        *clock.lock().unwrap() = origin + Duration::from_secs(200);
        assert_eq!(ctx.installation_age(&key), Some(Duration::from_secs(180)));
        assert!(ctx
            .resolve_and_install_for_test(key, |_| async { Ok(()) }, |_| async { Ok(()) })
            .await
            .unwrap());
        assert_eq!(resolver.checks.load(Ordering::SeqCst), 4);
        assert!(ctx.is_validated_installed(&key));
        assert_eq!(ctx.installed_keys(), vec![key]);
        assert_eq!(ctx.installation_age(&key), Some(Duration::from_secs(180)));
        *clock.lock().unwrap() = origin + Duration::from_secs(201);
        assert_eq!(ctx.installation_age(&key), Some(Duration::from_secs(181)));
        ctx.forget_installed(&key);
        assert_eq!(ctx.installation_age(&key), None);
        assert!(!ctx.is_validated_installed(&key));
    }

    #[derive(Debug)]
    struct StaleAfterInstallation {
        peer: BackendPeer,
        checks: std::sync::atomic::AtomicUsize,
    }

    #[async_trait]
    impl PeerResolver for StaleAfterInstallation {
        async fn resolve(&self, _: [u8; 32]) -> Result<Option<BackendPeer>> {
            Ok(Some(self.peer.clone()))
        }
        async fn is_current(&self, _: &BackendPeer) -> Result<bool> {
            Ok(self
                .checks
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                == 0)
        }
    }

    #[tokio::test]
    async fn stale_removal_failure_keeps_age_and_lookup_eligibility() {
        for remove_fails in [false, true] {
            let key = [10; 32];
            let resolver = Arc::new(StaleAfterInstallation {
                peer: dummy_peer(key),
                checks: std::sync::atomic::AtomicUsize::new(0),
            });
            let (ctx, clock) = controlled_installation_context(resolver);
            let origin = *clock.lock().unwrap();
            let result = ctx
                .resolve_and_install_for_test(
                    key,
                    |_| async { Ok(()) },
                    |_| async move {
                        if remove_fails {
                            Err(WgError::Invalid("stale removal rejected".into()))
                        } else {
                            Ok(())
                        }
                    },
                )
                .await;
            *clock.lock().unwrap() = origin + Duration::from_secs(7);
            assert_eq!(
                clock.lock().unwrap().duration_since(origin),
                Duration::from_secs(7)
            );
            assert_eq!(result.is_err(), remove_fails);
            assert!(ctx.installed_keys().is_empty());
            assert!(!ctx.is_validated_installed(&key));
            assert_eq!(
                ctx.installation_age(&key),
                remove_fails.then_some(Duration::from_secs(7))
            );
        }
    }

    /// A resolver that hands back a hard-coded mapping. Useful in
    /// unit tests to drive the lazy flow without a real DB.
    #[derive(Debug, Default)]
    pub struct MapResolver {
        pub map: std::sync::Mutex<HashMap<[u8; 32], BackendPeer>>,
        pub hits: std::sync::atomic::AtomicUsize,
        pub misses: std::sync::atomic::AtomicUsize,
    }

    impl MapResolver {
        pub fn insert(&self, public_key: [u8; 32], peer: BackendPeer) {
            self.map.lock().unwrap().insert(public_key, peer);
        }
    }

    #[async_trait]
    impl PeerResolver for MapResolver {
        async fn resolve(&self, public_key: [u8; 32]) -> Result<Option<BackendPeer>> {
            let hit = self.map.lock().unwrap().get(&public_key).cloned();
            if hit.is_some() {
                self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            } else {
                self.misses
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            Ok(hit)
        }
    }

    /// Capturing installer — records the peers add_peer was called with.
    #[derive(Debug, Default)]
    struct Recorder {
        peers: tokio::sync::Mutex<Vec<BackendPeer>>,
    }

    #[async_trait]
    impl AddPeerCallback for Recorder {
        async fn add(&self, peer: BackendPeer) -> Result<()> {
            self.peers.lock().await.push(peer);
            Ok(())
        }

        async fn remove(&self, public_key: [u8; 32]) -> Result<()> {
            self.peers
                .lock()
                .await
                .retain(|peer| peer.public_key != public_key);
            Ok(())
        }
    }

    fn dummy_peer(public_key: [u8; 32]) -> BackendPeer {
        BackendPeer {
            public_key,
            allowed_ip: Ipv4Addr::new(10, 0, 0, 1),
            endpoint: None,
            keepalive: None,
            preshared_key: None,
        }
    }

    fn controlled_installation_context(
        resolver: Arc<dyn PeerResolver>,
    ) -> (Arc<LazyContext>, Arc<StdMutex<Instant>>) {
        let clock = Arc::new(StdMutex::new(Instant::now()));
        let source = Arc::clone(&clock);
        let mut ctx = LazyContext::new(StaticSecret::random(), resolver);
        Arc::get_mut(&mut ctx).unwrap().installation_clock =
            Arc::new(move || *source.lock().unwrap());
        (ctx, clock)
    }

    #[test]
    fn installation_age_survives_sync_and_ends_on_explicit_removal() {
        let (ctx, clock) = controlled_installation_context(Arc::new(MapResolver::default()));
        let key = [7; 32];
        let origin = *clock.lock().unwrap();
        ctx.note_installed(key);
        assert_eq!(ctx.installation_age(&key), Some(Duration::ZERO));
        *clock.lock().unwrap() = origin + Duration::from_secs(7);
        // The time source advances exactly seven seconds, independently of age storage.
        assert_eq!(
            clock.lock().unwrap().duration_since(origin),
            Duration::from_secs(7)
        );
        assert_eq!(ctx.installation_age(&key), Some(Duration::from_secs(7)));
        for elapsed in [179, 180, 181] {
            *clock.lock().unwrap() = origin + Duration::from_secs(elapsed);
            ctx.note_installed(key);
            assert_eq!(
                ctx.installation_age(&key),
                Some(Duration::from_secs(elapsed))
            );
        }
        ctx.forget_installed(&key);
        assert_eq!(ctx.installation_age(&key), None);
        assert!(ctx.installed_keys().is_empty());
        ctx.note_installed(key);
        assert_eq!(ctx.installation_age(&key), Some(Duration::ZERO));
    }

    #[tokio::test]
    async fn lazy_installation_starts_age_only_after_success() {
        let key = [8; 32];
        let resolver = Arc::new(MapResolver::default());
        resolver.insert(key, dummy_peer(key));
        let (ctx, clock) = controlled_installation_context(resolver);
        let origin = *clock.lock().unwrap();
        let failed = ctx
            .resolve_and_install_for_test(
                key,
                |_| async { Err(WgError::Invalid("installation rejected".into())) },
                |_| async { Ok(()) },
            )
            .await
            .unwrap();
        assert!(!failed);
        assert_eq!(ctx.installation_age(&key), None);
        let successful_clock = Arc::clone(&clock);
        assert!(ctx
            .resolve_and_install_for_test(
                key,
                move |_| {
                    *successful_clock.lock().unwrap() = origin + Duration::from_secs(20);
                    async { Ok(()) }
                },
                |_| async { Ok(()) }
            )
            .await
            .unwrap());
        assert_eq!(
            clock.lock().unwrap().duration_since(origin),
            Duration::from_secs(20)
        );
        assert_eq!(ctx.installation_age(&key), Some(Duration::ZERO));
        *clock.lock().unwrap() = origin + Duration::from_secs(200);
        assert!(ctx
            .resolve_and_install_for_test(key, |_| async { Ok(()) }, |_| async { Ok(()) })
            .await
            .unwrap());
        assert_eq!(ctx.installation_age(&key), Some(Duration::from_secs(180)));
    }

    fn build_init_packet(client_priv: &StaticSecret, server_pub: &PublicKey) -> (Packet, [u8; 32]) {
        // Use gotatun's noise crate to build a valid handshake init.
        // Re-implementing the noise dance would duplicate ~200 lines;
        // routing through the public Tunn API gives us a real packet.
        use gotatun::noise::index_table::IndexTable;
        use gotatun::noise::rate_limiter::RateLimiter;
        use gotatun::noise::Tunn;
        use zerocopy::IntoBytes;
        let client_pub = PublicKey::from(client_priv);
        let pubkey_bytes: [u8; 32] = *client_pub.as_bytes();
        let table = IndexTable::from_os_rng();
        let limiter = Arc::new(RateLimiter::new(server_pub, 100));
        let mut tunn = Tunn::new(client_priv.clone(), *server_pub, None, None, table, limiter);
        let init = tunn
            .format_handshake_initiation(true)
            .expect("handshake init must produce a packet");
        let bytes: &[u8] = (*init).as_bytes();
        let packet = Packet::copy_from(bytes);
        (packet, pubkey_bytes)
    }

    #[tokio::test]
    async fn try_register_installs_known_peer() {
        let server_priv = StaticSecret::random();
        let resolver = Arc::new(MapResolver::default());
        let ctx = LazyContext::new(server_priv.clone(), resolver.clone());
        let recorder = Arc::new(Recorder::default());
        ctx.install_add_peer(recorder.clone()).unwrap();

        let client_priv = StaticSecret::random();
        let server_pub = PublicKey::from(&server_priv);
        let (packet, pubkey) = build_init_packet(&client_priv, &server_pub);
        resolver.insert(pubkey, dummy_peer(pubkey));

        ctx.try_register(&packet);
        // Spawned task runs on the same runtime; yield until it
        // finishes by sleeping a tick.
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            if recorder.peers.lock().await.len() == 1 {
                break;
            }
        }
        let peers = recorder.peers.lock().await;
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].public_key, pubkey);
        assert_eq!(resolver.hits.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert!(ctx.installed_keys().contains(&pubkey));
    }

    #[tokio::test]
    async fn a_peer_known_after_an_unknown_handshake_resolves_on_the_next_one() {
        // The client handshakes before the push that creates its peer: the
        // key is cached as unknown. Once the peer exists, `note_known` must
        // let the next handshake resolve it instead of waiting out the TTL.
        let server_priv = StaticSecret::random();
        let resolver = Arc::new(MapResolver::default());
        let ctx = LazyContext::new(server_priv.clone(), resolver.clone());
        let recorder = Arc::new(Recorder::default());
        ctx.install_add_peer(recorder.clone()).unwrap();
        let (packet, pubkey) =
            build_init_packet(&StaticSecret::random(), &PublicKey::from(&server_priv));

        ctx.try_register(&packet);
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            if ctx.negative.lock().unwrap().contains_key(&pubkey) {
                break;
            }
        }
        assert!(ctx.negative.lock().unwrap().contains_key(&pubkey));

        resolver.insert(pubkey, dummy_peer(pubkey));
        ctx.note_known(pubkey);
        assert!(!ctx.negative.lock().unwrap().contains_key(&pubkey));
        ctx.try_register(&packet);
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            if recorder.peers.lock().await.len() == 1 {
                break;
            }
        }
        assert_eq!(recorder.peers.lock().await.len(), 1);
    }

    #[tokio::test]
    async fn unknown_peer_lands_in_negative_cache() {
        let server_priv = StaticSecret::random();
        let resolver = Arc::new(MapResolver::default());
        let ctx = LazyContext::new(server_priv.clone(), resolver.clone());
        let recorder = Arc::new(Recorder::default());
        ctx.install_add_peer(recorder.clone()).unwrap();

        let client_priv = StaticSecret::random();
        let server_pub = PublicKey::from(&server_priv);
        let (packet, pubkey) = build_init_packet(&client_priv, &server_pub);

        ctx.try_register(&packet);
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            if resolver.misses.load(std::sync::atomic::Ordering::Relaxed) == 1 {
                break;
            }
        }
        assert_eq!(
            resolver.misses.load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        assert!(recorder.peers.lock().await.is_empty());
        assert!(ctx.negative.lock().unwrap().contains_key(&pubkey));

        // Replays within the TTL must NOT trigger another DB lookup.
        ctx.try_register(&packet);
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            resolver.misses.load(std::sync::atomic::Ordering::Relaxed),
            1
        );
    }

    #[tokio::test]
    async fn parse_init_rejects_non_handshake_packets() {
        let server_priv = StaticSecret::random();
        let server_pub = PublicKey::from(&server_priv);
        let mut buf = vec![0u8; WgHandshakeInit::LEN];
        // Type byte = 4 (data), not handshake init.
        buf[0] = 4;
        assert!(parse_init_pubkey(&buf, &server_priv, &server_pub).is_none());
    }
}
