//! DNS driver: forwarding resolver scaffold for PLAN-008.

#![forbid(unsafe_code)]

pub mod cache;
pub mod error;
pub mod forwarder;
pub mod server;
pub mod upstream;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

pub use error::DnsError;

use arc_swap::ArcSwap;
use ipnetwork::Ipv4Network;
use nsp_core::config::{DnsConfig, DnsUpstream};
use nsp_wg_driver::WgDriver;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::forwarder::UpstreamSet;
pub use crate::server::ListenerAddresses;
use crate::server::{ServerListener, SpawnedListener, UpstreamSlot};

/// One bind's worth of state: the two listener tasks plus the hot-swap
/// slot they share. Aborting the handles tears the listener down.
struct Listener {
    bind: SocketAddr,
    addresses: ListenerAddresses,
    upstreams: UpstreamSlot,
    udp_handle: JoinHandle<()>,
    tcp_handle: JoinHandle<()>,
}

impl Listener {
    fn abort(&self) {
        self.udp_handle.abort();
        self.tcp_handle.abort();
    }
}

type ListenerSpawnFuture<'a> =
    Pin<Box<dyn Future<Output = Result<SpawnedListener, DnsError>> + Send + 'a>>;

trait ListenerSpawner: Send + Sync + std::fmt::Debug {
    fn spawn(&self, listener: ServerListener) -> ListenerSpawnFuture<'_>;
}

#[derive(Debug)]
struct RealListenerSpawner;

impl ListenerSpawner for RealListenerSpawner {
    fn spawn(&self, listener: ServerListener) -> ListenerSpawnFuture<'_> {
        Box::pin(listener.spawn())
    }
}

/// Snapshot of the driver's live state. Held behind a single
/// [`tokio::sync::Mutex`] so [`DnsDriver::apply`] is a serialised
/// writer (per-query paths never take this lock).
struct Inner {
    config: DnsConfig,
    listeners: Vec<Listener>,
}

/// Lifecycle owner for the DNS forwarder. Wraps the UDP/TCP listener
/// tasks spawned via [`DnsDriver::spawn`]; [`DnsDriver::abort`] tears
/// every listener down.
///
/// IPAM coordination with WireGuard happens at bind time: when a
/// secondary bind sits inside the WG subnet the driver reserves it via
/// [`WgDriver::reserve_dns_secondary`] so the IPAM allocator cannot
/// lease the same address to a peer. Re-applying a config with the
/// same secondary bind re-asserts the reservation (idempotent).
pub struct DnsDriver {
    inner: Mutex<Inner>,
    wg: Option<WgDriver>,
    listener_spawner: Arc<dyn ListenerSpawner>,
}

impl std::fmt::Debug for DnsDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Avoid touching the async mutex from a synchronous Debug; the
        // count of listeners and last-applied config are inspectable
        // via the (test-only) `listener_count` helper instead.
        f.debug_struct("DnsDriver")
            .field("wg_attached", &self.wg.is_some())
            .finish_non_exhaustive()
    }
}

/// Validate `cfg` against the rules `DnsDriver` enforces at bind time
/// (empty-upstreams when `enabled`, wildcard binds, parseable upstream
/// URLs). Called by both [`DnsDriver::apply`] and the `/api/dns` PUT
/// handler so the API rejects bad input before persisting it.
///
/// Disabled configs still reject invalid scalar values that would be
/// persisted and later applied when DNS is enabled. The contents of the
/// upstream / bind fields are irrelevant when no listeners will be spawned.
///
/// # Errors
///
/// - [`DnsError::InvalidUrl`] when `enabled = true` but both upstream
///   groups are empty, or any explicit bind for a spawned listener is a
///   wildcard address (`0.0.0.0` / `::`), or any upstream URL fails to parse.
/// - [`DnsError::UnsupportedScheme`] when an upstream URL uses a scheme
///   the driver does not support (e.g. `doh://`).
pub fn validate(cfg: &DnsConfig) -> Result<(), DnsError> {
    if !cfg.enabled {
        return Ok(());
    }
    if cfg.primary_upstreams.is_empty() && cfg.secondary_upstreams.is_empty() {
        return Err(DnsError::InvalidUrl(
            "dns enabled but no upstreams configured".into(),
        ));
    }
    for (label, ups) in [
        ("primary_upstreams", &cfg.primary_upstreams),
        ("secondary_upstreams", &cfg.secondary_upstreams),
    ] {
        if !ups.is_empty() && ups.iter().all(|u| u.fallback) {
            return Err(DnsError::InvalidUrl(format!(
                "dns {label}: fallback upstreams need a main upstream in the same group"
            )));
        }
    }
    if !cfg.primary_upstreams.is_empty() {
        if let Some(ip) = cfg.primary_bind {
            reject_wildcard("primary_bind", ip)?;
        }
    }
    if !cfg.secondary_upstreams.is_empty() {
        if let Some(ip) = cfg.secondary_bind {
            reject_wildcard("secondary_bind", ip)?;
        }
    }
    // Parse every upstream URL up-front so the API can reject configs
    // the driver would refuse at apply time. `from_upstream` is pure —
    // no I/O, no allocation beyond the parsed result — so it is cheap
    // enough to run inline rather than via a separate helper.
    //
    // For TLS upstreams we additionally enforce the SNI rule that the
    // transport layer enforces at handshake time (`upstream::tls`).
    // Keeping both sites behind `require_valid_dot_sni` means a bad
    // config is rejected at the validator boundary rather than reaching
    // the driver and failing per-query, and the two checks cannot
    // drift apart.
    for u in cfg
        .primary_upstreams
        .iter()
        .chain(cfg.secondary_upstreams.iter())
    {
        let parsed = crate::upstream::url::from_upstream(u)?;
        if matches!(parsed.proto, crate::upstream::url::UpstreamProto::Tls) {
            let sni = parsed.server_name.as_deref().unwrap_or("");
            crate::upstream::url::require_valid_dot_sni(sni, parsed.tls_insecure)?;
            if parsed.tls_files != crate::upstream::tls::TlsFiles::default() {
                // Load the files now so a bad path or key is refused here
                // rather than failing every query.
                crate::upstream::tls::client_config(
                    parsed.tls_insecure,
                    &parsed.tls_files,
                    &parsed.addr,
                )?;
            }
        }
    }
    for name in cfg.hosts.keys() {
        let trimmed = name.trim().trim_end_matches('.');
        let valid = !trimmed.is_empty()
            && hickory_proto::rr::Name::from_ascii(trimmed).is_ok()
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_');
        if !valid {
            return Err(DnsError::InvalidUrl(format!(
                "dns hosts: invalid name `{name}`"
            )));
        }
    }
    Ok(())
}

impl DnsDriver {
    /// Actual UDP and TCP endpoints, retained across upstream-only changes.
    pub async fn listener_addresses(&self) -> Vec<ListenerAddresses> {
        self.inner
            .lock()
            .await
            .listeners
            .iter()
            .map(|listener| listener.addresses)
            .collect()
    }

    /// Snapshot the effective policy for managed application and compensation.
    pub async fn effective_config(&self) -> DnsConfig {
        self.inner.lock().await.config.clone()
    }
    /// Spawn the forwarder per `config`.
    ///
    /// Returns an `Arc<Self>` with no listeners when `config.enabled = false`;
    /// [`apply`](Self::apply) can later bring listeners up without restarting
    /// the process. WG is borrowed for subnet-derived bind defaults and to
    /// reserve the secondary bind in IPAM when it sits inside the WG subnet.
    ///
    /// # Errors
    ///
    /// - [`DnsError::InvalidUrl`] when `enabled = true` but both upstream
    ///   groups are empty, when binds resolve to a wildcard
    ///   (`0.0.0.0` / `::`), when binds are unset and WireGuard is
    ///   disabled, or when the WG subnet is too small to derive
    ///   defaults.
    /// - [`DnsError::InvalidUrl`] (wrapping the underlying message) when
    ///   reserving the secondary bind in IPAM fails — including the
    ///   `Unsupported` case surfaced by the userspace WG backend. The
    ///   operator's workaround is to pick explicit `primary_bind` /
    ///   `secondary_bind` addresses outside the WG subnet.
    pub async fn spawn(config: &DnsConfig, wg: Option<&WgDriver>) -> Result<Arc<Self>, DnsError> {
        Self::spawn_with_spawner(config, wg, Arc::new(RealListenerSpawner)).await
    }

    async fn spawn_with_spawner(
        config: &DnsConfig,
        wg: Option<&WgDriver>,
        listener_spawner: Arc<dyn ListenerSpawner>,
    ) -> Result<Arc<Self>, DnsError> {
        let driver = Arc::new(Self {
            inner: Mutex::new(Inner {
                config: DnsConfig::default(),
                listeners: Vec::new(),
            }),
            wg: wg.cloned(),
            listener_spawner,
        });
        driver.apply(config).await?;
        Ok(driver)
    }

    /// Build a placeholder driver with zero listeners and no applied
    /// configuration. Used as a recoverable fallback when
    /// [`spawn`](Self::spawn) fails at boot: the operator can later
    /// `PUT /api/dns` with a valid config and [`apply`](Self::apply)
    /// will spawn listeners from the disabled state, exactly as if the
    /// process had booted with `enabled = false`. The WG handle is
    /// retained so subsequent `apply()` calls can still derive
    /// subnet-based bind defaults and reserve the secondary bind.
    pub fn disabled(wg: Option<&WgDriver>) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Inner {
                config: DnsConfig::default(),
                listeners: Vec::new(),
            }),
            wg: wg.cloned(),
            listener_spawner: Arc::new(RealListenerSpawner),
        })
    }

    /// Apply `new` against the live driver state.
    ///
    /// Diff semantics, by `(bind_addr, port)` tuple:
    ///
    /// * **Removed** binds — the existing listener's UDP/TCP handles are
    ///   aborted and dropped.
    /// * **Added** binds — fresh UDP+TCP tasks are spawned.
    /// * **Kept** binds (same address + port) — the listener task is
    ///   reused; only its `Arc<UpstreamSet>` is swapped atomically via
    ///   [`ArcSwap::store`]. In-flight queries that have already
    ///   dereferenced the old set keep using it; queries arriving after
    ///   the swap see the new one on the next `recv_from` / `accept`.
    ///
    /// Two-phase implementation so a partial failure cannot leave the
    /// driver in an intermediate state.
    ///
    /// **Phase 1 — fallible.** Build the new `UpstreamSet`s, bind any
    /// new sockets, and stage everything in local data structures
    /// without touching `inner.listeners`. The mutex held across both
    /// phases means existing listeners cannot change underneath us.
    /// If any bind fails we abort every staged fresh listener (so the
    /// ports they grabbed are freed) and return — `inner` is exactly
    /// as we found it.
    ///
    /// **Phase 2 — infallible.** Hot-swap the upstream slots on KEPT
    /// listeners ([`ArcSwap::store`] is sync + infallible), abort + drop
    /// REMOVED listeners ([`JoinHandle::abort`] is infallible), append
    /// NEW listeners to `inner.listeners`, and finally update
    /// `inner.config`. This phase performs no I/O and no fallible
    /// operations.
    pub async fn apply(&self, new: &DnsConfig) -> Result<(), DnsError> {
        validate(new)?;
        let mut guard = self.inner.lock().await;

        let DesiredState {
            specs: desired,
            wg_secondary_reserve,
        } = desired_listeners(new, self.wg.as_ref()).await?;

        // Snapshot existing binds for fast "kept vs new" classification
        // in phase 1. We deliberately do NOT drain `guard.listeners` here
        // — phase 1 only inspects; phase 2 is the sole writer.
        let existing_binds: HashSet<SocketAddr> = guard.listeners.iter().map(|l| l.bind).collect();

        // Phase 1: build everything that can fail.
        //
        // `new_upstreams_for_kept` collects the UpstreamSet to publish
        // into each kept listener's slot during phase 2. `fresh` holds
        // newly-bound listeners (UDP+TCP sockets already up) that will
        // be appended to `guard.listeners` in phase 2.
        //
        // WG-owned secondary binds are reserved immediately before staging
        // that listener: kernel WG cannot bind the derived secondary address
        // until it exists on the interface. If that add succeeds but a later
        // DNS bind still fails, there is no release path yet; the runtime
        // reservation/address is intentionally retained so retrying the same
        // DNS config is idempotent and peer allocation cannot race into it.
        let mut new_upstreams_for_kept: HashMap<SocketAddr, UpstreamSet> = HashMap::new();
        let mut fresh: Vec<Listener> = Vec::with_capacity(desired.len());
        let mut wg_secondary_reserved = false;
        for spec in desired {
            if !wg_secondary_reserved
                && matches!(
                    (wg_secondary_reserve, spec.bind.ip()),
                    (Some(v4), IpAddr::V4(bind)) if bind == v4
                )
            {
                if let (Some(v4), Some(wg)) = (wg_secondary_reserve, self.wg.as_ref()) {
                    if let Err(e) = wg.reserve_dns_secondary(v4).await {
                        tracing::error!(
                            target: "dns_driver",
                            addr = %v4,
                            error = %e,
                            "wg reserve_dns_secondary failed; aborting fresh listeners",
                        );
                        for l in fresh {
                            l.abort();
                        }
                        return Err(DnsError::InvalidUrl(format!(
                            "reserve dns secondary {v4}: {e}"
                        )));
                    }
                    wg_secondary_reserved = true;
                }
            }
            if existing_binds.contains(&spec.bind) {
                new_upstreams_for_kept.insert(spec.bind, spec.upstreams);
            } else {
                let slot: UpstreamSlot = Arc::new(ArcSwap::from_pointee(spec.upstreams));
                let listener = ServerListener {
                    bind: spec.bind,
                    group: slot.clone(),
                };
                match self.listener_spawner.spawn(listener).await {
                    Ok(spawned) => {
                        tracing::info!(
                            target: "dns_driver",
                            bind = %spec.bind,
                            "dns listener spawned",
                        );
                        fresh.push(Listener {
                            bind: spec.bind,
                            addresses: spawned.addresses,
                            upstreams: slot,
                            udp_handle: spawned.udp_handle,
                            tcp_handle: spawned.tcp_handle,
                        });
                    }
                    Err(e) => {
                        tracing::error!(
                            target: "dns_driver",
                            bind = %spec.bind,
                            error = %e,
                            "dns listener bind failed; aborting this apply attempt",
                        );
                        for l in fresh {
                            l.abort();
                        }
                        // `guard.listeners` was never mutated; existing
                        // listeners — kept or otherwise — keep running
                        // with their pre-apply upstream sets.
                        return Err(e);
                    }
                }
            }
        }

        // Phase 2: commit. Every operation below is infallible.

        // Drain existing listeners so we can split them into kept (with
        // hot-swapped upstreams) and removed (abort + drop). `std::mem::take`
        // leaves `guard.listeners` empty so subsequent push order is fully
        // controlled here.
        let prior_listeners = std::mem::take(&mut guard.listeners);
        let mut kept: Vec<Listener> = Vec::with_capacity(prior_listeners.len());
        for l in prior_listeners {
            match new_upstreams_for_kept.remove(&l.bind) {
                Some(new_set) => {
                    l.upstreams.store(Arc::new(new_set));
                    tracing::info!(
                        target: "dns_driver",
                        bind = %l.bind,
                        "dns listener upstream set hot-swapped",
                    );
                    kept.push(l);
                }
                None => {
                    tracing::info!(
                        target: "dns_driver",
                        bind = %l.bind,
                        "dns listener removed",
                    );
                    l.abort();
                }
            }
        }

        guard.listeners = kept.into_iter().chain(fresh).collect();
        guard.config = new.clone();
        Ok(())
    }

    /// Abort every listener task. Idempotent — calling [`abort`](Self::abort)
    /// on an already-aborted driver is a no-op. Takes `Arc<Self>` so callers
    /// don't have to `Arc::try_unwrap`; outstanding clones remain valid but
    /// observe an empty listener set.
    pub async fn abort(self: Arc<Self>) {
        let mut guard = self.inner.lock().await;
        for l in guard.listeners.drain(..) {
            l.abort();
        }
        // Leave `config` in place — observers reading it after abort see
        // the last applied intent rather than a synthetic default.
    }

    /// Number of live listener handles. Test-visible only.
    #[cfg(test)]
    async fn listener_count(&self) -> usize {
        self.inner.lock().await.listeners.len()
    }
}

#[derive(Debug)]
struct ListenerSpec {
    bind: SocketAddr,
    upstreams: UpstreamSet,
}

/// Output of [`desired_listeners`]: the listener specs that should be
/// live after this apply, plus — if the resolved secondary bind sits
/// inside the WG subnet — the IPv4 address the WG driver must reserve
/// in IPAM before phase 2 commits. The reservation itself is performed
/// in [`DnsDriver::apply`] (P1.9), not here, so a failed reservation
/// cannot leave bound sockets stranded.
#[derive(Debug)]
struct DesiredState {
    specs: Vec<ListenerSpec>,
    wg_secondary_reserve: Option<std::net::Ipv4Addr>,
}

async fn desired_listeners(
    cfg: &DnsConfig,
    wg: Option<&WgDriver>,
) -> Result<DesiredState, DnsError> {
    if !cfg.enabled {
        return Ok(DesiredState {
            specs: Vec::new(),
            wg_secondary_reserve: None,
        });
    }

    let port = cfg.port.unwrap_or(53);
    let wg_subnet = match wg {
        Some(driver) => driver.subnet().await,
        None => None,
    };

    let timeout = Duration::from_millis(cfg.query_timeout_ms.unwrap_or(2500));
    let hosts = Arc::new(crate::forwarder::normalise_hosts(&cfg.hosts));
    let primary_set = build_set(&cfg.primary_upstreams, timeout, &hosts)?;
    let secondary_set = build_set(&cfg.secondary_upstreams, timeout, &hosts)?;

    let mut wg_secondary_reserve = None;
    let mut specs = Vec::with_capacity(2);
    if primary_set.upstreams.is_empty() {
        tracing::info!(
            target: "dns_driver",
            label = "primary",
            "no upstreams configured for group; skipping listener"
        );
    } else {
        let bind = resolve_bind("primary", cfg.primary_bind, wg_subnet, BindKind::Primary)?;
        reject_wildcard("primary_bind", bind)?;
        specs.push(ListenerSpec {
            bind: SocketAddr::new(bind, port),
            upstreams: primary_set,
        });
    }
    if secondary_set.upstreams.is_empty() {
        tracing::info!(
            target: "dns_driver",
            label = "secondary",
            "no upstreams configured for group; skipping listener"
        );
    } else {
        let bind = resolve_bind(
            "secondary",
            cfg.secondary_bind,
            wg_subnet,
            BindKind::Secondary,
        )?;
        reject_wildcard("secondary_bind", bind)?;
        // Identify (but do NOT perform) the WG IPAM reservation candidate.
        // `DnsDriver::apply` runs this reservation immediately before
        // binding this secondary listener, because kernel WG must add the
        // secondary interface address before the socket can bind it.
        wg_secondary_reserve = match (wg, wg_subnet, bind) {
            (Some(_), Some(subnet), IpAddr::V4(v4)) if subnet.contains(v4) => Some(v4),
            _ => None,
        };
        specs.push(ListenerSpec {
            bind: SocketAddr::new(bind, port),
            upstreams: secondary_set,
        });
    }
    Ok(DesiredState {
        specs,
        wg_secondary_reserve,
    })
}

#[derive(Debug, Clone, Copy)]
enum BindKind {
    Primary,
    Secondary,
}

fn resolve_bind(
    label: &str,
    explicit: Option<IpAddr>,
    wg_subnet: Option<Ipv4Network>,
    kind: BindKind,
) -> Result<IpAddr, DnsError> {
    if let Some(ip) = explicit {
        return Ok(ip);
    }
    let subnet = wg_subnet.ok_or_else(|| {
        DnsError::InvalidUrl(format!(
            "dns: {label}_bind unset and wg disabled; set explicit bind"
        ))
    })?;
    let nth = match kind {
        BindKind::Primary => 1,
        BindKind::Secondary => 2,
    };
    subnet
        .nth(nth)
        .map(IpAddr::V4)
        .ok_or_else(|| DnsError::InvalidUrl(format!("dns: wg subnet too small for {label} bind")))
}

fn reject_wildcard(label: &str, ip: IpAddr) -> Result<(), DnsError> {
    if ip.is_unspecified() {
        return Err(DnsError::InvalidUrl(format!(
            "dns: {label} set to wildcard not allowed; set explicit internal IPs"
        )));
    }
    Ok(())
}

fn build_set(
    ups: &[DnsUpstream],
    timeout: Duration,
    hosts: &Arc<BTreeMap<String, Ipv4Addr>>,
) -> Result<UpstreamSet, DnsError> {
    let mut main = Vec::with_capacity(ups.len());
    let mut fallback = Vec::new();
    for u in ups {
        let parsed = crate::upstream::url::from_upstream(u)?;
        if u.fallback {
            fallback.push(parsed);
        } else {
            main.push(parsed);
        }
    }
    let label = main
        .iter()
        .map(|u| u.addr.as_str())
        .collect::<Vec<_>>()
        .join(",");
    Ok(UpstreamSet {
        upstreams: main,
        fallback,
        timeout,
        hosts: Arc::clone(hosts),
        cache: Arc::default(),
        health: Arc::new(crate::forwarder::TierHealth::new(
            label,
            crate::forwarder::FallbackPolicy::default(),
        )),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use nsp_core::crypto::MasterKey;
    use nsp_wg_driver::{
        backend::BackendAvailability, BackendBringUp, BackendKind, BackendPeer, BackendPeerStats,
        ResolvedBackend, Result as WgResult, WgBackend, WgConfig, WgDriver,
    };
    use std::collections::HashSet;
    use std::net::Ipv4Addr;
    use tokio::net::{TcpListener, UdpSocket};
    use tokio::sync::Mutex as TokioMutex;

    fn upstream(url: &str) -> DnsUpstream {
        DnsUpstream {
            url: url.into(),
            tls_insecure: false,
            tls_server_name: None,
            ..DnsUpstream::default()
        }
    }

    async fn ephemeral_loopback() -> Ipv4Addr {
        // Reserve an ephemeral port to derive an unused (ip, port) pair
        // — UDP bind+drop releases the port immediately.
        let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let addr = sock.local_addr().expect("local_addr");
        match addr.ip() {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(_) => unreachable!("bound v4 loopback"),
        }
    }

    /// Pick two unused ports on the loopback by binding+dropping.
    async fn pick_two_ports() -> (u16, u16) {
        let bind = Ipv4Addr::LOCALHOST;
        let p1 = pick_listener_port(bind).await;
        loop {
            let p2 = pick_listener_port(bind).await;
            if p1 != p2 {
                return (p1, p2);
            }
        }
    }

    async fn pick_listener_port(bind: Ipv4Addr) -> u16 {
        let tcp = TcpListener::bind(SocketAddr::new(IpAddr::V4(bind), 0))
            .await
            .expect("tcp bind");
        let port = tcp.local_addr().expect("tcp local_addr").port();
        let udp = UdpSocket::bind(SocketAddr::new(IpAddr::V4(bind), port))
            .await
            .expect("udp bind");
        drop(udp);
        drop(tcp);
        port
    }

    async fn pool() -> (tempfile::TempDir, nsp_db::Pool) {
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("test.db"))
            .await
            .expect("open db");
        (dir, pool)
    }

    #[test]
    fn test_database_directories_are_unique_and_removed() {
        let mut directories = HashSet::new();
        let mut guards = Vec::new();
        for _ in 0..1024 {
            let dir = tempfile::tempdir().unwrap();
            assert!(
                directories.insert(dir.path().to_owned()),
                "database directory reused"
            );
            guards.push(dir);
        }
        drop(guards);
        assert!(directories.iter().all(|path| !path.exists()));
    }

    #[derive(Debug)]
    struct AddressApplyingBackend {
        available: Arc<TokioMutex<HashSet<Ipv4Addr>>>,
    }

    #[async_trait]
    impl WgBackend for AddressApplyingBackend {
        fn kind(&self) -> BackendKind {
            BackendKind::Kernel
        }

        async fn up(&self, _params: BackendBringUp) -> WgResult<()> {
            Ok(())
        }

        async fn down(&self) -> WgResult<()> {
            Ok(())
        }

        async fn is_running(&self) -> bool {
            true
        }

        async fn add_or_update_peer(&self, _peer: BackendPeer) -> WgResult<()> {
            Ok(())
        }

        async fn remove_peer(&self, _public_key: &[u8; 32]) -> WgResult<()> {
            Ok(())
        }

        fn supports_secondary_address(&self) -> bool {
            true
        }

        async fn add_secondary_address(&self, addr: Ipv4Addr, _prefix: u8) -> WgResult<()> {
            self.available.lock().await.insert(addr);
            Ok(())
        }

        async fn list_peer_stats(&self) -> WgResult<Vec<BackendPeerStats>> {
            Ok(Vec::new())
        }

        fn availability(&self) -> BackendAvailability {
            BackendAvailability::ok()
        }
    }

    #[derive(Debug)]
    struct AvailabilityCheckingSpawner {
        available: Arc<TokioMutex<HashSet<Ipv4Addr>>>,
        fail_after_available: bool,
    }

    impl ListenerSpawner for AvailabilityCheckingSpawner {
        fn spawn(&self, listener: ServerListener) -> ListenerSpawnFuture<'_> {
            Box::pin(async move {
                if let IpAddr::V4(v4) = listener.bind.ip() {
                    if !v4.is_loopback() && !self.available.lock().await.contains(&v4) {
                        return Err(DnsError::Io(std::io::Error::from(
                            std::io::ErrorKind::AddrNotAvailable,
                        )));
                    }
                    if !v4.is_loopback() && self.fail_after_available {
                        return Err(DnsError::Io(std::io::Error::from(
                            std::io::ErrorKind::AddrInUse,
                        )));
                    }
                }
                let udp = tokio::spawn(std::future::pending::<()>());
                let tcp = tokio::spawn(std::future::pending::<()>());
                Ok(SpawnedListener {
                    addresses: ListenerAddresses {
                        udp: listener.bind,
                        tcp: listener.bind,
                    },
                    udp_handle: udp,
                    tcp_handle: tcp,
                })
            })
        }
    }

    async fn wg_with_address_applying_backend(
        available: Arc<TokioMutex<HashSet<Ipv4Addr>>>,
    ) -> (tempfile::TempDir, WgDriver) {
        let (dir, pool) = pool().await;
        let backend = Arc::new(AddressApplyingBackend { available });
        let driver = WgDriver::with_backend(
            WgConfig {
                interface: "wg-dns-driver-test".into(),
                listen_port: 0,
                subnet: Some("10.66.66.0/24".parse().expect("test subnet")),
                endpoint_host: Some("127.0.0.1".into()),
                wan_interface: None,
                backend: BackendKind::Kernel,
            },
            pool,
            Arc::new(MasterKey::generate()),
            backend as Arc<dyn WgBackend>,
            ResolvedBackend {
                requested: BackendKind::Kernel,
                effective: BackendKind::Kernel,
            },
        );
        driver.spawn_real().await.expect("start wg");
        (dir, driver)
    }

    #[tokio::test]
    async fn dns_driver_disabled_returns_noop() {
        let cfg = DnsConfig::default();
        let driver = DnsDriver::spawn(&cfg, None).await.expect("spawn");
        assert_eq!(driver.listener_count().await, 0);
        driver.abort().await;
    }

    #[tokio::test]
    async fn enabled_without_upstreams_errors() {
        let cfg = DnsConfig {
            enabled: true,
            ..DnsConfig::default()
        };
        match DnsDriver::spawn(&cfg, None).await {
            Err(DnsError::InvalidUrl(msg)) => assert!(msg.contains("no upstreams")),
            other => panic!("expected InvalidUrl, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn wildcard_bind_rejected() {
        let cfg = DnsConfig {
            enabled: true,
            primary_bind: Some(IpAddr::from([0, 0, 0, 0])),
            secondary_bind: Some(IpAddr::from([127, 0, 0, 1])),
            primary_upstreams: vec![upstream("1.1.1.1")],
            ..DnsConfig::default()
        };
        match DnsDriver::spawn(&cfg, None).await {
            Err(DnsError::InvalidUrl(msg)) => assert!(msg.contains("wildcard")),
            other => panic!("expected wildcard rejection, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn unset_bind_without_wg_errors() {
        let cfg = DnsConfig {
            enabled: true,
            primary_bind: None,
            secondary_bind: Some(IpAddr::from([127, 0, 0, 2])),
            primary_upstreams: vec![upstream("1.1.1.1")],
            ..DnsConfig::default()
        };
        match DnsDriver::spawn(&cfg, None).await {
            Err(DnsError::InvalidUrl(msg)) => assert!(msg.contains("wg disabled")),
            other => panic!("expected wg-disabled error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn primary_only_config_without_secondary_bind_spawns_one_listener() {
        let bind = ephemeral_loopback().await;
        let port = pick_listener_port(bind).await;
        let cfg = DnsConfig {
            enabled: true,
            port: Some(port),
            primary_bind: Some(IpAddr::V4(bind)),
            secondary_bind: None,
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            secondary_upstreams: Vec::new(),
            ..DnsConfig::default()
        };

        let driver = DnsDriver::spawn(&cfg, None)
            .await
            .expect("primary-only spawn");
        assert_eq!(driver.listener_count().await, 1);
        {
            let inner = driver.inner.lock().await;
            assert_eq!(
                inner.listeners[0].bind,
                SocketAddr::new(IpAddr::V4(bind), port)
            );
        }
        driver.abort().await;
    }

    #[tokio::test]
    async fn secondary_only_config_without_primary_bind_spawns_one_listener() {
        let bind = ephemeral_loopback().await;
        let port = pick_listener_port(bind).await;
        let cfg = DnsConfig {
            enabled: true,
            port: Some(port),
            primary_bind: None,
            secondary_bind: Some(IpAddr::V4(bind)),
            primary_upstreams: Vec::new(),
            secondary_upstreams: vec![upstream("udp://9.9.9.9:53")],
            ..DnsConfig::default()
        };

        let driver = DnsDriver::spawn(&cfg, None)
            .await
            .expect("secondary-only spawn");
        assert_eq!(driver.listener_count().await, 1);
        {
            let inner = driver.inner.lock().await;
            assert_eq!(
                inner.listeners[0].bind,
                SocketAddr::new(IpAddr::V4(bind), port)
            );
        }
        driver.abort().await;
    }

    #[tokio::test]
    async fn wg_derived_secondary_bind_is_reserved_before_listener_spawn() {
        let available = Arc::new(TokioMutex::new(HashSet::new()));
        let (_dir, wg) = wg_with_address_applying_backend(available.clone()).await;
        let spawner = Arc::new(AvailabilityCheckingSpawner {
            available: available.clone(),
            fail_after_available: false,
        });
        let secondary_bind: Ipv4Addr = "10.66.66.2".parse().unwrap();
        assert!(
            !available.lock().await.contains(&secondary_bind),
            "test must start with the derived secondary address unavailable"
        );

        let cfg = DnsConfig {
            enabled: true,
            port: Some(15353),
            primary_bind: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            secondary_bind: None,
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            secondary_upstreams: vec![upstream("udp://9.9.9.9:53")],
            ..DnsConfig::default()
        };
        let driver = DnsDriver::spawn_with_spawner(&cfg, Some(&wg), spawner)
            .await
            .expect("derived secondary must be reserved before listener spawn");

        assert_eq!(driver.listener_count().await, 2);
        assert_eq!(wg.current_dns_secondary().await, Some(secondary_bind));
        assert!(
            available.lock().await.contains(&secondary_bind),
            "WG backend add must make the derived address available before bind"
        );

        driver.abort().await;
    }

    #[tokio::test]
    async fn wg_secondary_reservation_is_retained_when_later_listener_bind_fails() {
        let available = Arc::new(TokioMutex::new(HashSet::new()));
        let (_dir, wg) = wg_with_address_applying_backend(available.clone()).await;
        let spawner = Arc::new(AvailabilityCheckingSpawner {
            available: available.clone(),
            fail_after_available: true,
        });
        let secondary_bind: Ipv4Addr = "10.66.66.2".parse().unwrap();

        let cfg = DnsConfig {
            enabled: true,
            port: Some(15354),
            primary_bind: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            secondary_bind: None,
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            secondary_upstreams: vec![upstream("udp://9.9.9.9:53")],
            ..DnsConfig::default()
        };
        let err = DnsDriver::spawn_with_spawner(&cfg, Some(&wg), spawner)
            .await
            .expect_err("secondary listener bind should fail after WG add");

        assert!(matches!(err, DnsError::Io(_)), "got {err:?}");
        assert_eq!(
            wg.current_dns_secondary().await,
            Some(secondary_bind),
            "runtime WG reservation is intentionally retained without a release path"
        );
        assert!(
            available.lock().await.contains(&secondary_bind),
            "backend-applied address is retained for an idempotent retry"
        );
    }

    #[test]
    fn validate_rejects_bad_tls_files_and_host_names() {
        let tls = |files: [Option<&str>; 3]| DnsConfig {
            enabled: true,
            primary_upstreams: vec![DnsUpstream {
                url: "tls://dns.example".into(),
                tls_ca: files[0].map(str::to_owned),
                tls_client_cert: files[1].map(str::to_owned),
                tls_client_key: files[2].map(str::to_owned),
                ..DnsUpstream::default()
            }],
            ..DnsConfig::default()
        };
        let missing = "/nonexistent/nsp-dns-test.pem";

        assert!(validate(&tls([Some(missing), None, None])).is_err());
        assert!(validate(&tls([None, Some(missing), None])).is_err());
        let on_udp = DnsConfig {
            enabled: true,
            primary_upstreams: vec![DnsUpstream {
                url: "udp://1.1.1.1".into(),
                tls_ca: Some(missing.into()),
                ..DnsUpstream::default()
            }],
            ..DnsConfig::default()
        };
        assert!(validate(&on_udp).is_err());

        let mut hosts = DnsConfig {
            enabled: true,
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            ..DnsConfig::default()
        };
        hosts
            .hosts
            .insert("k.cloud.com".into(), Ipv4Addr::new(22, 0, 0, 1));
        validate(&hosts).expect("valid host name");
        hosts
            .hosts
            .insert("bad name!".into(), Ipv4Addr::new(22, 0, 0, 1));
        assert!(validate(&hosts).is_err());
    }

    #[test]
    fn validate_rejects_enabled_empty_upstreams() {
        let cfg = DnsConfig {
            enabled: true,
            ..DnsConfig::default()
        };
        assert!(matches!(validate(&cfg), Err(DnsError::InvalidUrl(_))));
    }

    #[test]
    fn validate_wants_a_main_upstream_beside_fallback_ones() {
        let backup = DnsUpstream {
            fallback: true,
            ..upstream("1.1.1.1")
        };
        let only_backups = DnsConfig {
            enabled: true,
            primary_upstreams: vec![upstream("9.9.9.9")],
            secondary_upstreams: vec![backup.clone()],
            ..DnsConfig::default()
        };
        let err = validate(&only_backups).expect_err("secondary has no main upstream");
        assert!(err.to_string().contains("secondary_upstreams"), "{err}");

        let with_main = DnsConfig {
            secondary_upstreams: vec![upstream("8.8.8.8"), backup],
            ..only_backups
        };
        validate(&with_main).expect("main and backup upstreams");
    }

    #[test]
    fn build_set_splits_main_and_fallback_upstreams() {
        let backup = DnsUpstream {
            fallback: true,
            ..upstream("1.1.1.1")
        };
        let set = build_set(
            &[upstream("8.8.8.8"), backup],
            Duration::from_secs(1),
            &Arc::default(),
        )
        .unwrap();
        assert_eq!(set.upstreams.len(), 1);
        assert_eq!(set.upstreams[0].addr, "8.8.8.8:53");
        assert_eq!(set.fallback.len(), 1);
        assert_eq!(set.fallback[0].addr, "1.1.1.1:53");
    }

    #[test]
    fn validate_accepts_disabled_even_with_empty_upstreams() {
        let cfg = DnsConfig::default();
        validate(&cfg).expect("disabled config is valid");
    }

    #[test]
    fn validate_accepts_independent_port_zero_listeners() {
        let mut cfg = DnsConfig {
            enabled: true,
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            ..DnsConfig::default()
        };

        cfg.port = Some(0);
        validate(&cfg).expect("port zero lets each transport select its own bound address");

        cfg.port = None;
        validate(&cfg).expect("None defaults to port 53");

        cfg.port = Some(53);
        validate(&cfg).expect("explicit port 53 is valid");
    }

    #[test]
    fn validate_rejects_unparseable_upstream_url() {
        // `tls://` with no host: parser returns InvalidUrl. validate
        // must propagate so the API rejects before save_dns_settings.
        let cfg = DnsConfig {
            enabled: true,
            primary_upstreams: vec![upstream("tls://")],
            ..DnsConfig::default()
        };
        assert!(matches!(validate(&cfg), Err(DnsError::InvalidUrl(_))));

        // Unknown scheme on a secondary upstream must surface too.
        let cfg = DnsConfig {
            enabled: true,
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            secondary_upstreams: vec![upstream("doh://example.com")],
            ..DnsConfig::default()
        };
        assert!(matches!(
            validate(&cfg),
            Err(DnsError::UnsupportedScheme(s)) if s == "doh"
        ));
    }

    #[test]
    fn validate_rejects_tls_with_ip_literal_and_no_server_name() {
        fn tls(url: &str, tls_insecure: bool, sni: Option<&str>) -> DnsUpstream {
            DnsUpstream {
                url: url.into(),
                tls_insecure,
                tls_server_name: sni.map(str::to_owned),
                ..DnsUpstream::default()
            }
        }
        fn cfg_with(u: DnsUpstream) -> DnsConfig {
            DnsConfig {
                enabled: true,
                primary_upstreams: vec![u],
                ..DnsConfig::default()
            }
        }

        // bare IP, no override, secure → reject.
        match validate(&cfg_with(tls("tls://1.1.1.1", false, None))) {
            Err(DnsError::InvalidUrl(msg)) => {
                assert!(msg.contains("DoT SNI"), "unexpected message: {msg}");
            }
            other => panic!("expected InvalidUrl, got {other:?}"),
        }

        // bare IPv6 (bracketed in URL), no override, secure → reject.
        assert!(matches!(
            validate(&cfg_with(tls("tls://[2606:4700:4700::1111]", false, None))),
            Err(DnsError::InvalidUrl(_))
        ));

        // tls_insecure flips the rule off.
        validate(&cfg_with(tls("tls://1.1.1.1", true, None)))
            .expect("tls_insecure permits IP-literal SNI");

        // Explicit hostname SNI override is enough.
        validate(&cfg_with(tls(
            "tls://1.1.1.1",
            false,
            Some("cloudflare-dns.com"),
        )))
        .expect("explicit SNI permits IP-literal host");

        // Hostname URL needs no override.
        validate(&cfg_with(tls("tls://cloudflare-dns.com", false, None)))
            .expect("hostname needs no override");
    }

    #[test]
    fn validate_rejects_wildcard_primary_bind() {
        let cfg = DnsConfig {
            enabled: true,
            primary_bind: Some(IpAddr::from([0, 0, 0, 0])),
            primary_upstreams: vec![upstream("1.1.1.1")],
            ..DnsConfig::default()
        };
        assert!(matches!(validate(&cfg), Err(DnsError::InvalidUrl(_))));
    }

    /// apply() with the same (bind, port) but new upstreams keeps the
    /// existing listener task and atomically swaps the upstream Arc.
    #[tokio::test]
    async fn apply_hot_swap_keeps_existing_listener() {
        let bind1 = ephemeral_loopback().await;
        let (port_a, _port_b) = pick_two_ports().await;

        let cfg_initial = DnsConfig {
            enabled: true,
            port: Some(port_a),
            primary_bind: Some(IpAddr::V4(bind1)),
            secondary_bind: Some(IpAddr::V4(bind1)),
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            ..DnsConfig::default()
        };
        let driver = DnsDriver::spawn(&cfg_initial, None)
            .await
            .expect("initial spawn");
        // Two bind tuples requested but secondary_bind == primary_bind ==
        // same (ip, port) — secondary collapses into the same listener.
        // Only the primary group is built; secondary upstreams are empty.
        assert_eq!(driver.listener_count().await, 1);

        // Capture identity of the existing listener — the JoinHandle's
        // raw address pointer is opaque, so we use the slot pointer
        // instead. After hot swap the slot must remain the same Arc but
        // point at a new UpstreamSet snapshot.
        let pre_slot_ptr = {
            let g = driver.inner.lock().await;
            Arc::as_ptr(&g.listeners[0].upstreams) as usize
        };
        let pre_set_ptr = {
            let g = driver.inner.lock().await;
            Arc::as_ptr(&g.listeners[0].upstreams.load_full()) as usize
        };

        let cfg_new = DnsConfig {
            enabled: true,
            port: Some(port_a),
            primary_bind: Some(IpAddr::V4(bind1)),
            secondary_bind: Some(IpAddr::V4(bind1)),
            primary_upstreams: vec![upstream("udp://9.9.9.9:53")],
            ..DnsConfig::default()
        };
        driver.apply(&cfg_new).await.expect("hot-swap apply");
        assert_eq!(driver.listener_count().await, 1);

        let post_slot_ptr = {
            let g = driver.inner.lock().await;
            Arc::as_ptr(&g.listeners[0].upstreams) as usize
        };
        let post_set_ptr = {
            let g = driver.inner.lock().await;
            Arc::as_ptr(&g.listeners[0].upstreams.load_full()) as usize
        };
        assert_eq!(
            pre_slot_ptr, post_slot_ptr,
            "slot Arc identity must be preserved across hot swap",
        );
        assert_ne!(
            pre_set_ptr, post_set_ptr,
            "inner UpstreamSet Arc must change after hot swap",
        );

        driver.abort().await;
    }

    /// apply() with a different port for the same bind IP must abort
    /// the old listener and spawn a fresh one.
    #[tokio::test]
    async fn apply_rebind_when_port_changes() {
        let bind = ephemeral_loopback().await;
        let (port_a, port_b) = pick_two_ports().await;

        let cfg_initial = DnsConfig {
            enabled: true,
            port: Some(port_a),
            primary_bind: Some(IpAddr::V4(bind)),
            secondary_bind: Some(IpAddr::V4(bind)),
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            ..DnsConfig::default()
        };
        let driver = DnsDriver::spawn(&cfg_initial, None)
            .await
            .expect("initial spawn");
        assert_eq!(driver.listener_count().await, 1);
        let initial_bind = driver.inner.lock().await.listeners[0].bind;
        assert_eq!(initial_bind.port(), port_a);

        let cfg_rebound = DnsConfig {
            enabled: true,
            port: Some(port_b),
            primary_bind: Some(IpAddr::V4(bind)),
            secondary_bind: Some(IpAddr::V4(bind)),
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            ..DnsConfig::default()
        };
        driver.apply(&cfg_rebound).await.expect("rebind apply");
        let post = driver.inner.lock().await;
        assert_eq!(post.listeners.len(), 1);
        assert_eq!(post.listeners[0].bind.port(), port_b);
        drop(post);

        driver.clone().abort().await;
    }

    /// apply() with `enabled = true` but no upstreams must reject the
    /// new config and leave existing listeners untouched.
    #[tokio::test]
    async fn apply_validation_rejects_empty_upstreams() {
        let bind = ephemeral_loopback().await;
        let (port_a, _) = pick_two_ports().await;
        let cfg_initial = DnsConfig {
            enabled: true,
            port: Some(port_a),
            primary_bind: Some(IpAddr::V4(bind)),
            secondary_bind: Some(IpAddr::V4(bind)),
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            ..DnsConfig::default()
        };
        let driver = DnsDriver::spawn(&cfg_initial, None).await.expect("spawn");
        assert_eq!(driver.listener_count().await, 1);

        let bad = DnsConfig {
            enabled: true,
            primary_bind: Some(IpAddr::V4(bind)),
            secondary_bind: Some(IpAddr::V4(bind)),
            ..DnsConfig::default()
        };
        let err = driver.apply(&bad).await.expect_err("expect validation err");
        assert!(matches!(err, DnsError::InvalidUrl(ref msg) if msg.contains("no upstreams")));
        assert_eq!(
            driver.listener_count().await,
            1,
            "validation failure must not mutate state"
        );

        driver.abort().await;
    }

    /// apply() must surface a bind failure (e.g. EADDRINUSE) instead of
    /// burying it inside the spawned listener task, and must leave
    /// pre-existing listeners alive so the next retry has something to
    /// fall back on.
    #[tokio::test]
    async fn apply_bind_conflict_preserves_existing_listeners() {
        let bind = ephemeral_loopback().await;
        let (port_existing, port_blocked) = pick_two_ports().await;

        let cfg_initial = DnsConfig {
            enabled: true,
            port: Some(port_existing),
            primary_bind: Some(IpAddr::V4(bind)),
            secondary_bind: Some(IpAddr::V4(bind)),
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            ..DnsConfig::default()
        };
        let driver = DnsDriver::spawn(&cfg_initial, None)
            .await
            .expect("initial spawn");
        assert_eq!(driver.listener_count().await, 1);

        // Hold a TCP listener on port_blocked so the next apply's TCP
        // bind hits EADDRINUSE. UDP bind on the same port still
        // succeeds (different protocol family), which is the exact
        // partial-failure path ServerListener::spawn rolls back.
        let blocker = TcpListener::bind(SocketAddr::new(IpAddr::V4(bind), port_blocked))
            .await
            .expect("blocker bind");

        let cfg_blocked = DnsConfig {
            enabled: true,
            port: Some(port_blocked),
            primary_bind: Some(IpAddr::V4(bind)),
            secondary_bind: Some(IpAddr::V4(bind)),
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            ..DnsConfig::default()
        };
        let err = driver
            .apply(&cfg_blocked)
            .await
            .expect_err("expected bind err");
        assert!(matches!(err, DnsError::Io(_)), "got {err:?}");

        // The pre-existing listener must still be alive on its original
        // port — rollback preserves what was working.
        assert_eq!(driver.listener_count().await, 1);
        {
            let post = driver.inner.lock().await;
            assert_eq!(post.listeners[0].bind.port(), port_existing);
        }

        drop(blocker);
        driver.abort().await;
    }

    /// When a NEW bind in `apply` fails, the upstream slot on every
    /// pre-existing (KEPT) listener must still point at its original
    /// `UpstreamSet`. The pre-P1.7 implementation interleaved hot-swap
    /// and new-bind: it swapped the kept listener's upstream `Arc`
    /// immediately, then attempted the new bind, and if the bind
    /// failed only freed the freshly-spawned listeners — the swap was
    /// already committed with no rollback path. The two-phase design
    /// closes that window.
    ///
    /// Shape: one KEPT listener at 127.0.0.1:port + one NEW listener
    /// at 127.0.0.2:port that fails because we hold the port first.
    /// The bug only manifests when at least one listener stays KEPT
    /// and at least one NEW bind fails in the same apply call, which
    /// requires two binds sharing the same port (DnsConfig.port is a
    /// single field) on different IPs.
    #[tokio::test]
    async fn apply_failed_new_bind_does_not_swap_existing_upstreams() {
        let (port, _) = pick_two_ports().await;
        let bind_kept: Ipv4Addr = "127.0.0.1".parse().unwrap();
        let bind_blocked: Ipv4Addr = "127.0.0.2".parse().unwrap();

        // Initial state: ONE listener at bind_kept:port with upstream U0.
        let cfg_initial = DnsConfig {
            enabled: true,
            port: Some(port),
            primary_bind: Some(IpAddr::V4(bind_kept)),
            secondary_bind: Some(IpAddr::V4(bind_kept)),
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            ..DnsConfig::default()
        };
        let driver = DnsDriver::spawn(&cfg_initial, None)
            .await
            .expect("initial spawn");
        assert_eq!(driver.listener_count().await, 1);

        // Snapshot the published `Arc<UpstreamSet>` on the kept listener
        // so we can prove phase 1 never swapped it.
        let pre_set_arc: Arc<UpstreamSet> = {
            let g = driver.inner.lock().await;
            g.listeners[0].upstreams.load_full()
        };
        let pre_set_ptr = Arc::as_ptr(&pre_set_arc) as usize;

        // Hold bind_blocked:port so the NEW bind in the next apply
        // fails. TCP bind is synchronous in ServerListener::spawn, so
        // the error surfaces as DnsError::Io directly.
        let blocker = TcpListener::bind(SocketAddr::new(IpAddr::V4(bind_blocked), port))
            .await
            .expect("blocker bind on bind_blocked:port");

        // Apply a config that:
        //   - keeps bind_kept:port with DIFFERENT upstreams (would hot-swap), and
        //   - adds bind_blocked:port (will fail to bind on TCP).
        let cfg_bad = DnsConfig {
            enabled: true,
            port: Some(port),
            primary_bind: Some(IpAddr::V4(bind_kept)),
            secondary_bind: Some(IpAddr::V4(bind_blocked)),
            primary_upstreams: vec![upstream("udp://9.9.9.9:53")], // CHANGED
            secondary_upstreams: vec![upstream("udp://9.9.9.9:53")],
            ..DnsConfig::default()
        };

        let err = driver
            .apply(&cfg_bad)
            .await
            .expect_err("expected bind err on bind_blocked:port");
        assert!(matches!(err, DnsError::Io(_)), "got {err:?}");

        // The kept listener's upstream slot must still hold the ORIGINAL
        // Arc — proof that phase 1 staged the hot-swap without committing
        // it, and that phase 2 was never reached because phase 1 errored.
        let post_set_arc: Arc<UpstreamSet> = {
            let g = driver.inner.lock().await;
            assert_eq!(g.listeners.len(), 1, "kept listener must still be present");
            assert_eq!(
                g.listeners[0].bind,
                SocketAddr::new(IpAddr::V4(bind_kept), port),
            );
            g.listeners[0].upstreams.load_full()
        };
        let post_set_ptr = Arc::as_ptr(&post_set_arc) as usize;
        assert_eq!(
            pre_set_ptr, post_set_ptr,
            "failed new-bind must NOT swap the kept listener's upstream set",
        );

        drop(blocker);
        driver.abort().await;
    }

    /// A phase-1 failure on the WG plumbing path (here: `secondary_bind`
    /// unset while WG is disabled, so `resolve_bind` errors before any
    /// commit) must leave existing listeners — and the upstream `Arc`
    /// they publish — untouched. Guards the P1.9 reordering where WG
    /// reservation is the last fallible step in phase 1: an error there
    /// (or any earlier in phase 1) must not reach phase 2.
    #[tokio::test]
    async fn apply_wg_reservation_failure_does_not_swap_listeners() {
        let bind = ephemeral_loopback().await;
        let (port_a, _) = pick_two_ports().await;
        let cfg_initial = DnsConfig {
            enabled: true,
            port: Some(port_a),
            primary_bind: Some(IpAddr::V4(bind)),
            secondary_bind: Some(IpAddr::V4(bind)),
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            ..DnsConfig::default()
        };
        let driver = DnsDriver::spawn(&cfg_initial, None)
            .await
            .expect("initial spawn");
        assert_eq!(driver.listener_count().await, 1);

        let pre_set_ptr: usize = {
            let g = driver.inner.lock().await;
            Arc::as_ptr(&g.listeners[0].upstreams.load_full()) as usize
        };

        // secondary_upstreams non-empty + secondary_bind unset + wg=None
        // means the secondary listener would spawn but cannot resolve a
        // bind. This is a phase-1 failure on a WG-adjacent path; phase 2
        // must not run.
        let cfg_bad = DnsConfig {
            enabled: true,
            port: Some(port_a),
            primary_bind: Some(IpAddr::V4(bind)),
            secondary_bind: None,
            primary_upstreams: vec![upstream("udp://9.9.9.9:53")],
            secondary_upstreams: vec![upstream("udp://9.9.9.9:53")],
            ..DnsConfig::default()
        };
        let err = driver
            .apply(&cfg_bad)
            .await
            .expect_err("expected wg-disabled error");
        assert!(
            matches!(err, DnsError::InvalidUrl(ref m) if m.contains("wg disabled")),
            "got {err:?}",
        );

        assert_eq!(
            driver.listener_count().await,
            1,
            "listener count must be unchanged"
        );
        let post_set_ptr: usize = {
            let g = driver.inner.lock().await;
            Arc::as_ptr(&g.listeners[0].upstreams.load_full()) as usize
        };
        assert_eq!(
            pre_set_ptr, post_set_ptr,
            "kept listener's UpstreamSet Arc must be unchanged when phase 1 fails",
        );

        driver.abort().await;
    }

    /// A driver built via `DnsDriver::disabled` (P2.8 boot-failure fallback)
    /// holds zero listeners but `apply()` can later promote it to an enabled
    /// configuration — operator recovers without a process restart.
    #[tokio::test]
    async fn disabled_driver_apply_can_promote_to_enabled() {
        let driver = DnsDriver::disabled(None);
        assert_eq!(driver.listener_count().await, 0);

        // Apply a disabled config — still a no-op, no listeners spawned.
        driver
            .apply(&DnsConfig::default())
            .await
            .expect("disabled apply is a no-op");
        assert_eq!(driver.listener_count().await, 0);

        // Apply a fully-valid enabled config with explicit binds (no WG
        // needed). After this, the disabled placeholder has been
        // promoted to an active driver with at least one listener.
        let bind = ephemeral_loopback().await;
        let (port_a, _) = pick_two_ports().await;
        let cfg = DnsConfig {
            enabled: true,
            port: Some(port_a),
            primary_bind: Some(IpAddr::V4(bind)),
            secondary_bind: Some(IpAddr::V4(bind)),
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            ..DnsConfig::default()
        };
        driver
            .apply(&cfg)
            .await
            .expect("promotion to enabled must succeed");
        assert!(
            driver.listener_count().await >= 1,
            "promotion must spawn at least one listener",
        );

        driver.abort().await;
    }

    /// Once a config goes disabled, every listener is torn down.
    #[tokio::test]
    async fn apply_disable_drops_all_listeners() {
        let bind = ephemeral_loopback().await;
        let (port_a, _) = pick_two_ports().await;
        let cfg_initial = DnsConfig {
            enabled: true,
            port: Some(port_a),
            primary_bind: Some(IpAddr::V4(bind)),
            secondary_bind: Some(IpAddr::V4(bind)),
            primary_upstreams: vec![upstream("udp://1.1.1.1:53")],
            ..DnsConfig::default()
        };
        let driver = DnsDriver::spawn(&cfg_initial, None).await.expect("spawn");
        assert_eq!(driver.listener_count().await, 1);

        let disabled = DnsConfig::default();
        driver.apply(&disabled).await.expect("disable apply");
        assert_eq!(driver.listener_count().await, 0);

        driver.abort().await;
    }
}
