//! Live Shadowsocks driver embedding `shadowsocks-service`.
//!
//! The driver owns a tokio task that runs `shadowsocks_service::run_server`
//! with a freshly built `Config`. Every mutation (add / remove / rotate
//! user) sends a tick to the apply loop; the loop debounces bursts within
//! `SsDriverConfig::debounce` into a single swap. A swap cancels the old
//! task via `CancellationToken`, awaits its drop, and spawns a new task
//! against the updated user set.

#[cfg(test)]
use std::sync::{Mutex as StdMutex, OnceLock as StdOnceLock};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fmt, io,
    net::{IpAddr, SocketAddr},
    os::fd::AsFd,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    task::{Context as TaskContext, Poll},
    time::{Duration, Instant},
};

/// Preflight precondition report. `available == false` means the driver
/// cannot be (re)started right now; `reason` holds a short explanation.
#[derive(Debug, Clone)]
pub struct Availability {
    pub available: bool,
    pub reason: Option<String>,
}

const AVAILABILITY_TTL: Duration = Duration::from_secs(10);

#[cfg(test)]
fn default_route_interface_override() -> &'static StdMutex<Option<Option<String>>> {
    static OVERRIDE: StdOnceLock<StdMutex<Option<Option<String>>>> = StdOnceLock::new();
    OVERRIDE.get_or_init(|| StdMutex::new(None))
}

use crate::half_close::{HalfCloseIdle, HALF_CLOSED_IDLE_TIMEOUT};
use crate::shaper::RatedStream;
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use nsp_core::{
    config::{PortRange, ProxyConfig},
    crypto::MasterKey,
    driver::{Driver, DriverStatus, ProtocolKind},
    reconciler::ReconcileTarget,
    Result as CoreResult,
};
use nsp_db::{Pool, ServerConfigRepo, SsRepo, SsTrafficRepo, SsTrafficSample, SsTrafficSummary};
use nsp_netctl::{DesiredClass, Direction, FilterSpec, TcOwner};
use nsp_split_driver::{apply_so_mark, NoopMarker, SplitMarker};
use rand::{rngs::OsRng, RngCore};
use secrecy::{ExposeSecret, SecretString};
use shadowsocks_service::{
    config::{Config as SsServiceConfig, ConfigType, ServerInstanceConfig},
    net::{FlowStat, MonProxyStream},
    server::{context::ServiceContext, ServerBuilder},
    shadowsocks::{
        config::{
            Mode, ReplayAttackPolicy, ServerAddr, ServerConfig, ServerType, ServerUser,
            ServerUserManager,
        },
        context::{Context, SharedContext},
        crypto::CipherKind,
        net::{AcceptOpts, ConnectOpts, UdpSocket as SsUdpSocket, UdpSocketOpts},
        relay::{
            socks5::Address,
            tcprelay::{
                proxy_stream::ProxyServerStream, utils::copy_encrypted_bidirectional, ProxyListener,
            },
            udprelay::MAXIMUM_UDP_PAYLOAD_SIZE,
        },
    },
};
use tokio::net::TcpStream as TokioTcpStream;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpSocket,
    sync::{mpsc, oneshot, Mutex, Notify, RwLock},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{
    error::SsError,
    shaper::{InProcessShaperRegistry, PortLimiter, ShaperBackend, TcManagerHandle},
    url::{build_legacy_ss_url, build_ss_qr_png, build_ss_url, ClientConfig},
    METRIC_SS_ACTIVE_USERS, METRIC_SS_RX_BYTES, METRIC_SS_TX_BYTES,
};

/// Default server PSK storage key in `server_config`.
const SERVER_PSK_KEY: &str = "ss_server_psk";

/// Pre-shared key length in bytes. Matches AEAD-2022 AES-128-GCM.
/// Displayed to operators as lowercase hex (`PSK_LEN * 2 = 32` chars).
pub const PSK_LEN: usize = 16;

/// Default debounce window for coalescing apply bursts.
pub const DEFAULT_APPLY_DEBOUNCE_MS: u64 = 500;

/// Cadence at which the traffic flusher polls the embedded
/// `shadowsocks-service` flow counter and persists hour-bucketed deltas
/// to `ss_user_traffic_samples`. Mirrors `proxy-driver`'s 5 s window.
const TRAFFIC_FLUSH_INTERVAL: Duration = Duration::from_secs(5);
const TC_ACTIVITY_REFRESH_INTERVAL: Duration = Duration::from_secs(15);

/// TCP keepalive upstream's `shadowsocks_service::server::run` applies
/// when no explicit value is configured. nsp does not set a custom
/// keepalive, so we mirror that default to keep the inbound socket
/// behaviour byte-for-byte identical to the working `run_server`
/// code path.
const SERVER_DEFAULT_KEEPALIVE: Duration = Duration::from_secs(15);
const SS_UDP_ASSOCIATION_TTL: Duration = Duration::from_secs(5 * 60);
#[cfg(not(test))]
const MAX_UDP_PROXY_ASSOCIATIONS: usize = 4096;
#[cfg(test)]
const MAX_UDP_PROXY_ASSOCIATIONS: usize = 32;
const UDP_PROXY_SEND_CHANNEL_SIZE: usize = 1024;

/// Bounded retry budget for the post-cancel rebind in `do_swap`. The
/// upstream `Server::run()` spawns the TCP accept task via
/// `tokio::spawn`, then wraps the handle in a `ServerHandle` whose
/// `Drop` calls `abort()` — fire-and-forget. The parent
/// `JoinHandle::await` resolves as soon as the parent future returns
/// (via our `CancellationToken` arm), but the spawned child task only
/// drops its listener fd at its next poll. The new bind races that
/// drop and intermittently fails with `EADDRINUSE`. `SO_REUSEADDR` is
/// already set by shadowsocks-rust 1.24 (`net/tcp.rs:146`) but does
/// not cover this case because the old socket is still in `LISTEN`,
/// not `TIME_WAIT`. `SO_REUSEPORT` would, but upstream sets neither
/// flag and `ServerBuilder` does not accept a pre-bound listener, so
/// patching the bind path would require forking shadowsocks-rust.
/// A tight retry loop is the surgical alternative: 12 × 100 ms covers
/// the worst case we see in practice (~50 ms typical, ≤ 600 ms in CI
/// under load) without prolonging a genuine port conflict.
#[cfg(not(test))]
const REBIND_RETRY_ATTEMPTS: u32 = 12;
#[cfg(not(test))]
const REBIND_RETRY_BACKOFF: Duration = Duration::from_millis(100);

/// Static parameters the driver needs at construction time.
#[derive(Clone)]
pub struct SsDriverConfig {
    pub outline_metrics: Option<crate::OutlineMetrics>,
    pub tc_active_only: bool,
    pub tc_active_window_secs: u64,
    pub limit_upload: bool,
    pub dns_server: Option<SocketAddr>,
    pub bind: IpAddr,
    pub port: u16,
    pub port_range: PortRange,
    pub public_host: String,
    pub method: CipherKind,
    pub managed: bool,
    pub debounce: Duration,
    pub ingress_devs: Vec<String>,
    pub wan_interface: Option<String>,
    pub tc_manager: Option<TcManagerHandle>,
}

impl fmt::Debug for SsDriverConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SsDriverConfig")
            .field("outline_compat", &self.outline_metrics.is_some())
            .field("bind", &self.bind)
            .field("port", &self.port)
            .field("port_range", &self.port_range)
            .field("public_host", &self.public_host)
            .field("method", &format_args!("{}", self.method))
            .field("debounce", &self.debounce)
            .field("ingress_devs", &self.ingress_devs)
            .field("wan_interface", &self.wan_interface)
            .field("tc_manager", &self.tc_manager.is_some())
            .finish()
    }
}

impl SsDriverConfig {
    /// Convenience builder that picks sensible defaults for the AEAD-2022
    /// cipher and the configured listen port.
    pub fn new(bind: IpAddr, port: u16, public_host: String, debounce_ms: u64) -> Self {
        let method: CipherKind = "2022-blake3-aes-128-gcm"
            .parse()
            .expect("builtin cipher name must parse");
        Self {
            outline_metrics: None,
            tc_active_only: false,
            tc_active_window_secs: 120,
            limit_upload: true,
            dns_server: None,
            bind,
            port,
            port_range: PortRange::default(),
            public_host,
            method,
            managed: false,
            debounce: Duration::from_millis(debounce_ms),
            ingress_devs: Vec::new(),
            wan_interface: None,
            tc_manager: None,
        }
    }

    pub fn from_proxy_config(config: &ProxyConfig) -> Self {
        let domain = config
            .http
            .domain
            .clone()
            .unwrap_or_else(|| config.shadowsocks.bind.to_string());
        let mut driver = Self::new(
            config.shadowsocks.bind,
            config.shadowsocks.port,
            domain,
            config.shadowsocks.apply_debounce_ms,
        )
        .with_port_range(config.shadowsocks.port_range)
        .with_ingress_devs(config.shadowsocks.ingress_devs.clone())
        .with_wan_interface(config.wireguard.wan_interface.clone());
        driver.tc_active_only = config.shadowsocks.tc_active_only;
        driver.tc_active_window_secs = config.shadowsocks.tc_active_window_secs;
        driver.limit_upload = config.shadowsocks.limit_upload;
        driver.dns_server = config.shadowsocks.dns_server;
        driver.managed = config.control.enabled;
        driver
    }

    pub fn with_port_range(mut self, port_range: PortRange) -> Self {
        self.port_range = port_range;
        self
    }

    pub fn with_ingress_devs(mut self, ingress_devs: Vec<String>) -> Self {
        self.ingress_devs = ingress_devs;
        self
    }

    pub fn with_wan_interface(mut self, wan_interface: Option<String>) -> Self {
        self.wan_interface = wan_interface;
        self
    }

    pub fn with_tc_manager(mut self, tc_manager: TcManagerHandle) -> Self {
        self.tc_manager = Some(tc_manager);
        self
    }
}

/// Driver-level counters surfaced to the HTTP status endpoint and, in a
/// future task, to Prometheus.
#[derive(Default)]
pub struct Metrics {
    pub reload_count: AtomicU64,
    pub active_users: AtomicU64,
    pub last_swap_ms: AtomicU64,
}

/// Snapshot returned by `SsDriver::status`.
#[derive(Debug, Clone)]
pub struct SsSnapshot {
    pub running: bool,
    pub listen_port: u16,
    pub public_host: String,
    pub method: String,
    pub users: u64,
    pub reload_count: u64,
    pub last_swap_ms: u64,
    pub slots: Vec<SsSlotSnapshot>,
    pub udp_enabled: bool,
    pub udp_disabled_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsSlotSnapshot {
    pub port: u16,
    pub users: Vec<String>,
    pub rate_kbps: u32,
    pub shaper_backend: &'static str,
}

/// Client material returned for display / download.
///
/// The `psk_hex`, `server_psk_hex`, and `url` fields contain secret
/// material: redact before logging and only return to the owner of the
/// user record. The hex form is a convenience for operators copying
/// keys out of the UI; the `ss://` URL embeds the same PSKs as base64
/// per the SIP002/SIP022 specs. `server_psk_hex` is the shared uPSK
/// (same for every user of this server); `psk_hex` is the per-user
/// iPSK. For legacy AEAD, `psk_hex` encodes the imported password bytes
/// and `server_psk_hex` is empty.
#[derive(Debug, Clone)]
pub struct SsClientMaterial {
    pub method: String,
    pub id: String,
    pub name: String,
    pub psk_hex: String,
    pub server_psk_hex: String,
    pub url: String,
}

/// One imported key on a dedicated listener.
#[derive(Clone, Debug)]
pub struct LegacyUserSpec {
    pub user_id: String,
    pub name: String,
    pub port: u16,
    pub method: String,
    pub password: SecretString,
    pub rate_kbps: u32,
    pub expires_at: Option<i64>,
}

#[derive(Clone, PartialEq, Eq)]
enum SlotAuth {
    Eih {
        server_psk: [u8; PSK_LEN],
        users: Vec<(String, [u8; PSK_LEN])>,
    },
    Legacy {
        method: CipherKind,
        user_id: String,
        password: String,
    },
}

impl fmt::Debug for SlotAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eih { users, .. } => f
                .debug_struct("Eih")
                .field("users", &users.len())
                .finish_non_exhaustive(),
            Self::Legacy {
                method, user_id, ..
            } => f
                .debug_struct("Legacy")
                .field("method", method)
                .field("user_id", user_id)
                .finish_non_exhaustive(),
        }
    }
}

/// Listing entry; does NOT include PSK material.
#[derive(Debug, Clone)]
pub struct SsUserListing {
    pub id: String,
    pub name: String,
    pub created_at: i64,
    pub note: Option<String>,
}

#[derive(Clone, Debug)]
struct Listen {
    bind: IpAddr,
    port: u16,
    public_host: String,
}

type ActivityEntries = HashMap<(String, u16, IpAddr), Instant>;

/// The lazy tc refresh period: a connection carrying data stays active.
const TCP_ACTIVITY_REFRESH: Duration = Duration::from_secs(15);

#[derive(Clone, Default)]
struct ClientActivity(Arc<std::sync::Mutex<ActivityEntries>>);

impl ClientActivity {
    fn record(&self, user: &str, port: u16, ip: IpAddr, at: Instant) {
        let mut entries = self.0.lock().unwrap_or_else(|e| e.into_inner());
        entries.retain(|_, seen| at.saturating_duration_since(*seen) < Duration::from_secs(300));
        entries.insert((user.to_owned(), port, ip), at);
    }

    fn snapshot(&self, window: Duration) -> Vec<(String, u16, IpAddr, Instant)> {
        let now = Instant::now();
        let mut entries = self.0.lock().unwrap_or_else(|e| e.into_inner());
        entries.retain(|_, seen| now.saturating_duration_since(*seen) < Duration::from_secs(300));
        entries
            .iter()
            .filter(|(_, seen)| now.saturating_duration_since(**seen) < window)
            .map(|((user, port, ip), seen)| (user.clone(), *port, *ip, *seen))
            .collect()
    }
}

/// A relayed TCP client stream that records its user's activity while data
/// passes in either direction, at most once per `every`. The handshake
/// records only the start of a connection, which then may carry traffic for
/// hours. Without a user it only relays.
struct ActiveStream<S> {
    inner: S,
    activity: ClientActivity,
    /// The user and when its activity was last recorded.
    user: Option<(String, Instant)>,
    port: u16,
    ip: IpAddr,
    every: Duration,
}

impl<S> ActiveStream<S> {
    fn new(inner: S, runtime: &SlotRuntime, ip: IpAddr, user: Option<(String, Instant)>) -> Self {
        Self {
            inner,
            activity: runtime.activity.clone(),
            user,
            port: runtime.port,
            ip,
            every: runtime.activity_refresh,
        }
    }

    fn touch(&mut self) {
        let Some((user, last)) = &mut self.user else {
            return;
        };
        let now = Instant::now();
        if now.saturating_duration_since(*last) >= self.every {
            *last = now;
            self.activity.record(user, self.port, self.ip, now);
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ActiveStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let filled = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) && buf.filled().len() > filled {
            self.touch();
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ActiveStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            self.touch();
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Clone)]
struct SlotRuntime {
    activity: ClientActivity,
    /// How often data relayed on a TCP connection refreshes its activity.
    activity_refresh: Duration,
    user_id: Option<String>,
    port: u16,
    limit_upload: bool,
    dns_server: Option<SocketAddr>,
}

impl Default for SlotRuntime {
    fn default() -> Self {
        Self {
            activity: ClientActivity::default(),
            activity_refresh: TCP_ACTIVITY_REFRESH,
            user_id: None,
            port: 0,
            limit_upload: true,
            dns_server: None,
        }
    }
}

struct Inner {
    outline_metrics: Option<crate::OutlineMetrics>,
    activity: ClientActivity,
    tc_active_window: Option<Duration>,
    limit_upload: bool,
    dns_server: Option<SocketAddr>,
    db: Pool,
    master_key: Arc<MasterKey>,
    /// Live listener settings. Guarded by an `RwLock` so
    /// [`SsDriver::set_listen`] can rotate bind / port / public_host and
    /// trigger a hot swap without tearing down the driver handle.
    listen: RwLock<Listen>,
    port_range: PortRange,
    ingress_devs: Vec<String>,
    wan_interface: Option<String>,
    tc_manager: Option<TcManagerHandle>,
    method: CipherKind,
    managed: bool,
    legacy_context: SharedContext,
    debounce: Duration,
    lifecycle: Mutex<()>,
    state: RwLock<RunState>,
    // `start` / `stop` rebuild this channel pair, so the slot holds the
    // current sender alongside the receiver that `spawn_apply_loop` takes.
    apply_ch: RwLock<ApplyChannel>,
    metrics: Metrics,
    availability_cache: RwLock<Option<(Instant, Availability)>>,
    reconcile_notify: RwLock<Option<Arc<Notify>>>,
    marker: Arc<dyn SplitMarker>,
}

/// One apply tick. Carries an optional `done` oneshot so callers that
/// need the swap to actually land before returning can wait for it
/// ([`SsDriver::apply_all_blocking`]). Fire-and-forget callers (the
/// reconciler periodic tick) leave it `None`.
///
/// Multiple ticks within a debounce window are coalesced into a single
/// `do_swap` call; all their `done` senders are notified together once
/// that swap completes — the payload carries the swap's success or
/// the stringified failure, so a synchronous API caller can fail 5xx
/// instead of returning 200 with stale runtime state.
struct ApplyTick {
    done: Option<oneshot::Sender<Result<(), String>>>,
    previous_listen: Option<Listen>,
}

struct ApplyChannel {
    tx: mpsc::UnboundedSender<ApplyTick>,
    rx: Option<mpsc::UnboundedReceiver<ApplyTick>>,
}

impl ApplyChannel {
    fn fresh() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self { tx, rx: Some(rx) }
    }
}

/// One SS-enabled user known to the live swap. The flusher uses this
/// view to attribute global-FlowStat deltas to a per-user prom counter
/// + database row.
#[derive(Clone, Debug)]
pub(crate) struct ActiveUser {
    pub(crate) user_id: String,
    pub(crate) user_name: Arc<str>,
}

/// Materialised fingerprint of the SS state we last successfully
/// applied. Used by `do_swap` to short-circuit "nothing changed"
/// rebuilds (typical reconciler-tick path), eliminating the brief
/// listener-rebind window when no user mutation actually happened.
///
/// PSK bytes are sensitive: same exposure as the running `Server`
/// instance, which already holds them. Cleared on `stop()`.
#[derive(Clone, PartialEq, Eq)]
struct AppliedSlotState {
    bind: IpAddr,
    port: u16,
    udp_relay_mark: Option<u32>,
    rate_kbps: u32,
    auth: SlotAuth,
}

impl AppliedSlotState {
    fn same_runtime_except_rate(&self, other: &Self) -> bool {
        self.bind == other.bind
            && self.port == other.port
            && self.udp_relay_mark == other.udp_relay_mark
            && self.auth == other.auth
    }
}

#[derive(Clone)]
struct SlotDesired {
    port: u16,
    bind: IpAddr,
    udp_relay_mark: Option<u32>,
    rate_kbps: u32,
    auth: SlotAuth,
}

type DesiredSlots = BTreeMap<u16, SlotDesired>;
type ActiveUsersByPort = BTreeMap<u16, Vec<ActiveUser>>;

impl SlotDesired {
    fn applied(&self) -> AppliedSlotState {
        AppliedSlotState {
            bind: self.bind,
            port: self.port,
            udp_relay_mark: self.udp_relay_mark,
            rate_kbps: self.rate_kbps,
            auth: self.auth.clone(),
        }
    }
}

struct ServerSlot {
    managed_sessions: Arc<ManagedSsSessions>,
    port: u16,
    task: JoinHandle<std::io::Result<()>>,
    cancel: CancellationToken,
    flow_stat: SlotFlowStat,
    users: Vec<ActiveUser>,
    applied: AppliedSlotState,
    last_rx: u64,
    last_tx: u64,
}

#[derive(Clone)]
struct SlotFlowStat {
    parts: Vec<Arc<FlowStat>>,
    udp: Option<Arc<std::sync::Mutex<UdpFlowStat>>>,
}

struct UdpFlowStat {
    current: Arc<FlowStat>,
    retired_rx: u64,
    retired_tx: u64,
}

impl SlotFlowStat {
    #[cfg(test)]
    fn single(flow_stat: Arc<FlowStat>) -> Self {
        Self {
            parts: vec![flow_stat],
            udp: None,
        }
    }

    fn rx(&self) -> u64 {
        self.parts.iter().map(|flow| flow.rx()).sum::<u64>()
            + self.udp.as_ref().map_or(0, |flow| {
                let flow = flow.lock().expect("UDP flow lock poisoned");
                flow.retired_rx + flow.current.rx()
            })
    }

    fn tx(&self) -> u64 {
        self.parts.iter().map(|flow| flow.tx()).sum::<u64>()
            + self.udp.as_ref().map_or(0, |flow| {
                let flow = flow.lock().expect("UDP flow lock poisoned");
                flow.retired_tx + flow.current.tx()
            })
    }
}

struct RunState {
    tc_active_ports: Option<BTreeSet<u16>>,
    limit_upload: bool,
    server_psk: Option<[u8; PSK_LEN]>,
    slots: HashMap<u16, ServerSlot>,
    retired_sessions: Vec<std::sync::Weak<ManagedSsSessions>>,
    class_ids: SsClassIdAllocator,
    apply_task: Option<JoinHandle<()>>,
    traffic_task: Option<JoinHandle<()>>,
    marker_watch_task: Option<JoinHandle<()>>,
    running: bool,
    active_users: u64,
    /// Last cumulative rx/tx observed off the live FlowStat. Reset
    /// to zero whenever the slot set changes or a slot is rebuilt.
    last_rx: u64,
    last_tx: u64,
    available_devs: Vec<String>,
    shaper: ShaperBackend,
}

impl Default for RunState {
    fn default() -> Self {
        Self {
            tc_active_ports: None,
            limit_upload: true,
            server_psk: None,
            slots: HashMap::new(),
            retired_sessions: Vec::new(),
            class_ids: SsClassIdAllocator::default(),
            apply_task: None,
            traffic_task: None,
            marker_watch_task: None,
            running: false,
            active_users: 0,
            last_rx: 0,
            last_tx: 0,
            available_devs: Vec::new(),
            shaper: ShaperBackend::InProcess(InProcessShaperRegistry::default()),
        }
    }
}

#[derive(Clone, Default)]
struct SsClassIdAllocator {
    by_port: BTreeMap<u16, u32>,
    used: BTreeSet<u32>,
}

impl SsClassIdAllocator {
    fn class_id_for_port(&mut self, port: u16) -> Result<u32, SsError> {
        if let Some(class_id) = self.by_port.get(&port) {
            return Ok(*class_id);
        }

        let ranges = TcOwner::SsDriver.ranges();
        let preferred = ss_preferred_class_id_for_port(port);
        let class_id = if self.used.contains(&preferred) {
            (0..ranges.capacity())
                .map(|offset| ranges.class_min + offset)
                .find(|candidate| !self.used.contains(candidate))
                .ok_or_else(|| {
                    SsError::Apply(format!(
                        "ss tc class-id allocator exhausted; owner range supports {}",
                        ranges.capacity()
                    ))
                })?
        } else {
            preferred
        };

        self.by_port.insert(port, class_id);
        self.used.insert(class_id);
        Ok(class_id)
    }

    fn release_unreferenced<I>(&mut self, referenced_ports: I)
    where
        I: IntoIterator<Item = u16>,
    {
        let referenced_ports = referenced_ports.into_iter().collect::<BTreeSet<_>>();
        self.by_port
            .retain(|port, _| referenced_ports.contains(port));
        self.used = self.by_port.values().copied().collect();
    }
}

fn slot_shaper_backend_name(shaper: &ShaperBackend, rate_kbps: u32) -> &'static str {
    match (shaper, rate_kbps) {
        (ShaperBackend::Tc(_), rate_kbps) if rate_kbps > 0 => "tc",
        _ => "in-process",
    }
}

/// Embedded Shadowsocks driver.
///
/// Clone-cheap: backed by an `Arc<Inner>`.
#[derive(Clone)]
pub struct SsDriver {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for SsDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsDriver")
            .field("method", &format_args!("{}", self.inner.method))
            .field("debounce_ms", &self.inner.debounce.as_millis())
            .finish()
    }
}

impl SsDriver {
    pub fn new(config: SsDriverConfig, db: Pool, master_key: Arc<MasterKey>) -> Self {
        Self::with_marker(config, db, master_key, Arc::new(NoopMarker))
    }

    pub fn with_marker(
        config: SsDriverConfig,
        db: Pool,
        master_key: Arc<MasterKey>,
        marker: Arc<dyn SplitMarker>,
    ) -> Self {
        let mut legacy_context = Context::new(ServerType::Server);
        legacy_context.set_replay_attack_policy(ReplayAttackPolicy::Reject);
        let inner = Arc::new(Inner {
            outline_metrics: config.outline_metrics,
            activity: ClientActivity::default(),
            tc_active_window: config
                .tc_active_only
                .then(|| Duration::from_secs(config.tc_active_window_secs)),
            limit_upload: config.limit_upload,
            dns_server: config.dns_server,
            db,
            master_key,
            listen: RwLock::new(Listen {
                bind: config.bind,
                port: config.port,
                public_host: config.public_host,
            }),
            port_range: config.port_range,
            ingress_devs: config.ingress_devs,
            wan_interface: config.wan_interface,
            tc_manager: config.tc_manager,
            method: config.method,
            managed: config.managed,
            legacy_context: Arc::new(legacy_context),
            debounce: config.debounce,
            lifecycle: Mutex::new(()),
            state: RwLock::new(RunState {
                tc_active_ports: config.tc_active_only.then(BTreeSet::new),
                limit_upload: config.limit_upload,
                ..RunState::default()
            }),
            apply_ch: RwLock::new(ApplyChannel::fresh()),
            metrics: Metrics::default(),
            availability_cache: RwLock::new(None),
            reconcile_notify: RwLock::new(None),
            marker,
        });
        Self { inner }
    }

    /// Recent TCP handshakes and UDP arrivals; UDP is observed before authentication.
    pub fn client_activity(&self, window: Duration) -> Vec<(String, u16, IpAddr, Instant)> {
        self.inner.activity.snapshot(window)
    }

    pub async fn listen_port(&self) -> u16 {
        self.inner.listen.read().await.port
    }

    pub async fn listen_bind(&self) -> IpAddr {
        self.inner.listen.read().await.bind
    }

    pub fn port_range(&self) -> PortRange {
        self.inner.port_range
    }

    pub async fn public_host(&self) -> String {
        self.inner.listen.read().await.public_host.clone()
    }

    pub async fn available_devs(&self) -> Vec<String> {
        self.inner.state.read().await.available_devs.clone()
    }

    pub async fn shaper_backend(&self) -> ShaperBackend {
        self.inner.state.read().await.shaper.clone()
    }

    /// Update the live listener. Any change (bind / port / public_host)
    /// triggers a swap so the server rebinds; unchanged settings are a
    /// no-op. Callers pass `None` to leave a given field untouched.
    pub async fn set_listen(
        &self,
        bind: Option<IpAddr>,
        port: Option<u16>,
        public_host: Option<String>,
    ) -> Result<(), SsError> {
        if let Some(p) = port {
            if p < self.inner.port_range.low || p > self.inner.port_range.high {
                return Err(SsError::Invalid(format!(
                    "shadowsocks port {} is outside port_range {}",
                    p, self.inner.port_range
                )));
            }
        }

        let mut changed = false;
        let mut previous_listen = None;
        {
            let mut l = self.inner.listen.write().await;
            let before = l.clone();
            if let Some(b) = bind {
                if l.bind != b {
                    l.bind = b;
                    changed = true;
                }
            }
            if let Some(p) = port {
                if l.port != p {
                    l.port = p;
                    changed = true;
                }
            }
            if let Some(h) = public_host {
                if l.public_host != h {
                    l.public_host = h;
                    changed = true;
                }
            }
            if changed {
                previous_listen = Some(before);
            }
        }
        // Invalidate the cached availability probe so the next caller
        // re-checks the new port.
        *self.inner.availability_cache.write().await = None;
        // Only the bind / port change requires a rebind; public_host
        // only affects client URLs. An apply tick is cheap either way
        // and keeps the code path uniform.
        if changed && self.is_running().await {
            self.apply_all_blocking_with_previous_listen(previous_listen)
                .await?;
        }
        Ok(())
    }

    /// Emit an apply tick; the debounced loop consumes it. Returns
    /// immediately — see [`Self::apply_all_blocking`] when the caller
    /// needs the swap to have actually landed (e.g. a user mutation
    /// API whose client is about to use the new state).
    pub async fn apply_all(&self) -> Result<(), SsError> {
        let tx = { self.inner.apply_ch.read().await.tx.clone() };
        tx.send(ApplyTick {
            done: None,
            previous_listen: None,
        })
        .map_err(|e| SsError::Task(format!("apply channel closed: {e}")))
    }

    /// Emit an apply tick and await its completion. Multiple
    /// concurrent callers debounce-coalesce into a single swap; each
    /// gets notified together once that swap finishes. The swap's
    /// success or failure is propagated back through the oneshot so
    /// the caller can fail a synchronous API mutation with a 5xx
    /// rather than reporting 200 + new credential while the running
    /// server still embodies the old user set.
    ///
    /// If the completion sender is dropped before reporting a result
    /// (driver stopped, apply loop exited mid-shutdown), the caller
    /// receives [`SsError::ApplyAborted`] rather than a false success.
    pub async fn apply_all_blocking(&self) -> Result<(), SsError> {
        self.apply_all_blocking_with_previous_listen(None).await
    }

    async fn apply_all_blocking_with_previous_listen(
        &self,
        previous_listen: Option<Listen>,
    ) -> Result<(), SsError> {
        let (done_tx, done_rx) = oneshot::channel();
        {
            let tx = self.inner.apply_ch.read().await.tx.clone();
            tx.send(ApplyTick {
                done: Some(done_tx),
                previous_listen,
            })
            .map_err(|e| SsError::Task(format!("apply channel closed: {e}")))?;
        }
        match done_rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(msg)) => Err(SsError::Apply(msg)),
            Err(_) => {
                // Sender dropped without notifying us; the runtime
                // state may not reflect the caller's DB mutation.
                tracing::debug!(
                    target: "nsp::ss",
                    "apply_all_blocking: swap completion channel dropped (driver stopping?)",
                );
                Err(SsError::ApplyAborted)
            }
        }
    }

    /// Register the reconciler wake handle. Called once at wiring time
    /// by `nsp::main` so the driver can wake the reconciler after a
    /// successful `start`.
    pub async fn set_reconcile_notify(&self, notify: Arc<Notify>) {
        *self.inner.reconcile_notify.write().await = Some(notify);
    }

    async fn notify_reconciler(&self) {
        if let Some(n) = self.inner.reconcile_notify.read().await.as_ref() {
            n.notify_one();
        }
    }

    /// Load the stored server PSK, or generate+persist a fresh one on
    /// first use. Safe to call without `start()` — useful for rendering
    /// client URLs while the driver is stopped.
    pub async fn ensure_server_psk(&self) -> Result<[u8; PSK_LEN], SsError> {
        {
            let s = self.inner.state.read().await;
            if let Some(psk) = s.server_psk {
                return Ok(psk);
            }
        }
        let psk = self.load_or_generate_server_psk().await?;
        self.inner.state.write().await.server_psk = Some(psk);
        Ok(psk)
    }

    /// Idempotent converge-toward-DB. Routes through the apply loop
    /// (the sole writer to the running SS user set) and blocks until
    /// the resulting swap completes so that the caller learns about
    /// any failure. No-op when the driver is stopped — `start()`
    /// rebuilds from DB on the next boot.
    pub async fn sync_from_db(&self) -> Result<(), SsError> {
        if !self.is_running().await {
            return Ok(());
        }
        self.apply_all_blocking().await
    }

    /// Remove managed access and await the authenticated user's TCP sessions.
    pub async fn revoke_managed_sessions(&self, user_id: &str) -> Result<(), SsError> {
        let mut state = self.inner.state.write().await;
        state
            .retired_sessions
            .retain(|sessions| sessions.strong_count() > 0);
        for sessions in state
            .retired_sessions
            .iter()
            .filter_map(std::sync::Weak::upgrade)
        {
            let keys: Vec<_> = sessions
                .users
                .lock()
                .await
                .iter()
                .filter(|(_, sessions)| sessions.user.name() == user_id)
                .map(|(key, _)| key.clone())
                .collect();
            for key in keys {
                sessions.cancel_user(&key).await;
            }
        }
        for slot in state.slots.values_mut() {
            if !slot.users.iter().any(|user| user.user_id == user_id) {
                continue;
            }
            let SlotAuth::Eih { users, .. } = &mut slot.applied.auth else {
                continue;
            };
            let keys: Vec<_> = users
                .iter()
                .filter(|(identity, _)| identity == user_id)
                .map(|(_, key)| key.to_vec())
                .collect();
            if keys.is_empty() {
                return Err(SsError::Apply("live user has no authentication key".into()));
            }
            for key in keys {
                slot.managed_sessions.cancel_user(&key).await;
            }
            slot.managed_sessions.restart_udp().await?;
            slot.users.retain(|user| user.user_id != user_id);
            users.retain(|(identity, _)| identity != user_id);
        }
        let active_users = refresh_run_state_after_diff(&mut state, false);
        emit_active_user_gauges(&state, std::iter::empty());
        drop(state);
        self.inner
            .metrics
            .active_users
            .store(active_users, Ordering::Relaxed);
        Ok(())
    }

    /// Real encrypted client used by cross-protocol acceptance tests in debug builds.
    #[cfg(debug_assertions)]
    pub async fn connect_acceptance_client(
        &self,
        user_id: &str,
        target: SocketAddr,
    ) -> io::Result<
        shadowsocks_service::shadowsocks::relay::tcprelay::ProxyClientStream<
            shadowsocks_service::shadowsocks::net::TcpStream,
        >,
    > {
        let material = self
            .user_client_material(user_id)
            .await
            .map_err(|error| io::Error::other(error.to_string()))?;
        Self::connect_acceptance_client_url(&material.url, target).await
    }

    /// Connect with captured client credentials to verify revocation over the real protocol.
    #[cfg(debug_assertions)]
    pub async fn connect_acceptance_client_url(
        url: &str,
        target: SocketAddr,
    ) -> io::Result<
        shadowsocks_service::shadowsocks::relay::tcprelay::ProxyClientStream<
            shadowsocks_service::shadowsocks::net::TcpStream,
        >,
    > {
        use shadowsocks_service::shadowsocks::{
            config::ServerType, context::Context, relay::tcprelay::ProxyClientStream,
        };
        let config =
            ServerConfig::from_url(url).map_err(|error| io::Error::other(error.to_string()))?;
        ProxyClientStream::connect(Context::new_shared(ServerType::Local), &config, target).await
    }

    /// Create fresh protocol session data for a new encrypted UDP acceptance client.
    #[cfg(debug_assertions)]
    pub fn acceptance_udp_control(
    ) -> shadowsocks_service::shadowsocks::relay::udprelay::options::UdpSocketControlData {
        let mut control =
            shadowsocks_service::shadowsocks::relay::udprelay::options::UdpSocketControlData::default();
        control.client_session_id = OsRng.next_u64();
        control.packet_id = 1;
        control
    }

    /// Connect a real UDP client with captured credentials for revocation acceptance tests.
    #[cfg(debug_assertions)]
    pub async fn connect_acceptance_udp_client_url(
        url: &str,
    ) -> io::Result<
        shadowsocks_service::shadowsocks::relay::udprelay::ProxySocket<
            shadowsocks_service::shadowsocks::net::UdpSocket,
        >,
    > {
        use shadowsocks_service::shadowsocks::{
            config::ServerType, context::Context, relay::udprelay::ProxySocket,
        };
        let config =
            ServerConfig::from_url(url).map_err(|error| io::Error::other(error.to_string()))?;
        ProxySocket::connect(Context::new_shared(ServerType::Local), &config)
            .await
            .map_err(Into::into)
    }

    /// Acquire the same per-user mutation lock used by enable, disable,
    /// remove, and rotate operations.
    pub async fn lock_user_mutation(&self, user_id: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let mutation_lock = self.user_mutation_lock(user_id).await;
        mutation_lock.lock_owned().await
    }

    /// Enable SS for an existing `user_id`. Generates a fresh 32-byte
    /// PSK, persists it under the user, and — if the driver is running
    /// — schedules an apply. The reconciler is woken in both cases so
    /// the desired state eventually converges.
    ///
    /// Idempotent against repeated enables: the credential row is upserted.
    pub async fn enable_user(&self, user_id: &str) -> Result<SsClientMaterial, SsError> {
        #[cfg(debug_assertions)]
        nsp_db::UsersRepo::new(&self.inner.db).standalone_issuance_count(true);
        let mutation_lock = self.user_mutation_lock(user_id).await;
        let _mutation_guard = mutation_lock.lock().await;

        let users = nsp_db::UsersRepo::new(&self.inner.db);
        if users.get(user_id).await?.is_none() {
            return Err(SsError::NotFound);
        }

        let mut psk = [0u8; PSK_LEN];
        OsRng.fill_bytes(&mut psk);
        let dk = self.inner.master_key.data_key();
        let enc = dk.seal(&psk)?;

        let repo = SsRepo::new(&self.inner.db);
        repo.enable_user(user_id, &enc).await?;
        let row = repo.get_user(user_id).await?.ok_or(SsError::NotFound)?;

        if self.is_running().await {
            self.apply_all_blocking().await?;
        }
        self.notify_reconciler().await;

        let server_psk = self.ensure_server_psk().await?;
        let material = self.client_material_for_row(row, psk, server_psk).await?;
        tracing::info!(target: "nsp::ss", %user_id, "ss enable_user");
        Ok(material)
    }

    /// Disable SS for `user_id`. Removes the credential row, flips
    /// `users.ss_enabled=0`, and schedules an apply if running.
    /// Returns `true` when the user existed.
    pub async fn disable_user(&self, user_id: &str) -> Result<bool, SsError> {
        let mutation_lock = self.user_mutation_lock(user_id).await;
        let _mutation_guard = mutation_lock.lock().await;

        let repo = SsRepo::new(&self.inner.db);
        let removed = repo.disable_user(user_id).await?;
        if self.is_running().await {
            self.apply_all_blocking().await?;
        }
        self.notify_reconciler().await;
        if removed {
            tracing::info!(target: "nsp::ss", %user_id, "ss disable_user");
        }
        Ok(removed)
    }

    /// Bring the driver up: load/generate server PSK, start the apply loop,
    /// and perform an initial swap against the current DB state.
    ///
    /// The runtime lifecycle is decoupled from boot-time config. The config
    /// `enabled` flag only dictates whether this is called at boot; after
    /// that, `start` / `stop` are API-driven and survive until process exit.
    /// Safe to re-call after a prior `stop()` — the apply channel is
    /// rebuilt as part of `stop`.
    pub async fn start(&self) -> Result<(), SsError> {
        let _lifecycle = self.inner.lifecycle.lock().await;
        if self.is_running().await {
            return Ok(());
        }
        self.probe_shaper_backend().await;
        let psk = self.load_or_generate_server_psk().await?;
        {
            let mut s = self.inner.state.write().await;
            s.server_psk = Some(psk);
            // Synchronously record the desire to run so subsequent
            // `is_running()` / `start()` calls observe the new state
            // without waiting for the debounced swap to complete.
            s.running = true;
        }
        self.spawn_apply_loop().await?;
        self.spawn_traffic_flusher().await?;
        self.spawn_marker_udp_mode_watcher().await;
        // Prime the loop so the server comes up even with zero users.
        // Block so `start()` returns only after the listener is bound;
        // this matches the prior contract that `is_running() == true`
        // implies the SS port is accepting connections.
        self.apply_all_blocking().await?;
        // Wake the reconciler so any enablements queued while we were
        // down get applied through the normal sync path.
        self.notify_reconciler().await;
        Ok(())
    }

    /// Cumulative byte totals for one SS-enabled user, or `None` when
    /// no traffic has been recorded yet.
    pub async fn traffic_summary(
        &self,
        user_id: &str,
    ) -> Result<Option<SsTrafficSummary>, SsError> {
        Ok(SsTrafficRepo::new(&self.inner.db).get(user_id).await?)
    }

    /// Hour-bucketed byte deltas for one SS-enabled user. `since` is an
    /// inclusive epoch-second lower bound; `limit` caps the returned
    /// series (defaults applied by the repo when `<= 0`).
    pub async fn traffic_samples(
        &self,
        user_id: &str,
        since: i64,
        limit: i64,
    ) -> Result<Vec<SsTrafficSample>, SsError> {
        Ok(SsTrafficRepo::new(&self.inner.db)
            .list_samples(user_id, since, limit)
            .await?)
    }

    /// Add a new SS user with a random 32-byte PSK.
    ///
    /// Returns the generated base64-encoded PSK once; callers must not
    /// persist the plaintext value — it is only safe to hand back to the
    /// owner immediately.
    pub async fn add_user(
        &self,
        name: &str,
        note: Option<&str>,
    ) -> Result<SsClientMaterial, SsError> {
        #[cfg(debug_assertions)]
        nsp_db::UsersRepo::new(&self.inner.db).standalone_issuance_count(true);
        validate_name(name)?;
        let mut psk = [0u8; PSK_LEN];
        OsRng.fill_bytes(&mut psk);
        let dk = self.inner.master_key.data_key();
        let enc = dk.seal(&psk)?;
        let id = Uuid::now_v7().to_string();
        let repo = SsRepo::new(&self.inner.db);
        repo.create_user(&id, name, &enc, note).await?;
        if self.is_running().await {
            self.apply_all_blocking().await?;
        }
        let server_psk = self.server_psk().await?;
        let listen = self.inner.listen.read().await.clone();
        let url = build_ss_url(&ClientConfig {
            name,
            host: &listen.public_host,
            port: listen.port,
            method: self.inner.method,
            server_psk: &server_psk,
            user_psk: &psk,
        })?;
        tracing::info!(target: "nsp::ss", user_id = %id, "ss add_user");
        Ok(SsClientMaterial {
            method: self.inner.method.to_string(),
            id,
            name: name.to_owned(),
            psk_hex: hex::encode(psk),
            server_psk_hex: hex::encode(server_psk),
            url,
        })
    }

    /// Validate a dedicated port for both imports and admin mutations.
    pub async fn validate_user_port(&self, user_id: &str, port: u16) -> Result<(), SsError> {
        let listen = self.inner.listen.read().await.clone();
        if port == 0 || port < self.inner.port_range.low || port > self.inner.port_range.high {
            return Err(SsError::Invalid(
                "port outside shadowsocks.port_range".into(),
            ));
        }
        if port == listen.port {
            return Err(SsError::Invalid(
                "use null to share the default port".into(),
            ));
        }
        let repo = SsRepo::new(&self.inner.db);
        if repo.get_port(user_id).await? == Some(port) {
            return Ok(());
        }
        if repo.port_in_use(port).await? {
            return Err(nsp_db::DbError::Invalid("ss port already in use".into()).into());
        }
        validate_port_bind(listen.bind, port)?;
        Ok(())
    }

    /// Validate an import batch without changing users or checking current port ownership.
    /// Callers moving ports can preflight before deleting the previous holders.
    pub async fn validate_legacy_users(&self, specs: &[LegacyUserSpec]) -> Result<(), SsError> {
        if self.inner.managed {
            return Err(SsError::Invalid(
                "legacy SS keys are forbidden in managed mode".into(),
            ));
        }
        let listen = self.inner.listen.read().await;
        let mut ids = BTreeSet::new();
        let mut ports = BTreeSet::new();
        for spec in specs {
            validate_name(&spec.name)?;
            legacy_method(&spec.method)?;
            if spec.user_id.is_empty() || !ids.insert(&spec.user_id) || !ports.insert(spec.port) {
                return Err(SsError::Invalid(
                    "duplicate SS user or port, or empty user ID".into(),
                ));
            }
            if spec.port == 0
                || spec.port < self.inner.port_range.low
                || spec.port > self.inner.port_range.high
                || spec.port == listen.port
            {
                return Err(SsError::Invalid("invalid dedicated SS port".into()));
            }
            if spec.rate_kbps > 1_000_000 {
                return Err(SsError::Invalid(
                    "SS rate must be between 0 and 1000000 kbit/s".into(),
                ));
            }
        }
        Ok(())
    }

    /// Import a batch atomically, then apply once. Unchanged credentials retain their ciphertext.
    pub async fn apply_legacy_users(&self, specs: &[LegacyUserSpec]) -> Result<(), SsError> {
        self.validate_legacy_users(specs).await?;
        let ids: BTreeSet<_> = specs.iter().map(|spec| spec.user_id.as_str()).collect();
        let mut guards = Vec::with_capacity(ids.len());
        for id in ids {
            guards.push(self.lock_user_mutation(id).await);
        }
        for spec in specs {
            self.validate_user_port(&spec.user_id, spec.port).await?;
        }
        let dk = self.inner.master_key.data_key();
        let mut tx = self
            .inner
            .db
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(nsp_db::DbError::from)?;
        for spec in specs {
            let old: Option<Vec<u8>> =
                sqlx::query_scalar("SELECT psk_enc FROM ss_credentials WHERE user_id = ?")
                    .bind(&spec.user_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(nsp_db::DbError::from)?;
            let password = spec.password.expose_secret().as_bytes();
            let enc = match old {
                Some(enc) if dk.open(&enc)? == password => enc,
                _ => dk.seal(password)?,
            };
            sqlx::query(
                "INSERT INTO users(id,name,created_at,source,expires_at)
                 VALUES(?,?,unixepoch(),'local',?)
                 ON CONFLICT(id) DO UPDATE SET name=excluded.name, expires_at=excluded.expires_at",
            )
            .bind(&spec.user_id)
            .bind(&spec.name)
            .bind(spec.expires_at)
            .execute(&mut *tx)
            .await
            .map_err(nsp_db::DbError::from)?;
            SsRepo::upsert_legacy_in(
                &mut tx,
                &spec.user_id,
                &spec.method,
                &enc,
                spec.port,
                spec.rate_kbps,
            )
            .await?;
        }
        tx.commit().await.map_err(nsp_db::DbError::from)?;
        self.sync_from_db().await?;
        self.notify_reconciler().await;
        Ok(())
    }

    /// Delete a batch of SS users atomically, including their credentials; absent IDs are harmless.
    pub async fn remove_users(&self, ids: &[String]) -> Result<(), SsError> {
        let mut guards = Vec::new();
        let ids: BTreeSet<_> = ids.iter().collect();
        for id in &ids {
            guards.push(self.lock_user_mutation(id).await);
        }
        let mut tx = self
            .inner
            .db
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(nsp_db::DbError::from)?;
        for id in ids {
            sqlx::query("DELETE FROM users WHERE id = ?")
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(nsp_db::DbError::from)?;
        }
        tx.commit().await.map_err(nsp_db::DbError::from)?;
        self.sync_from_db().await?;
        self.notify_reconciler().await;
        Ok(())
    }

    pub async fn remove_user(&self, id: &str) -> Result<(), SsError> {
        let mutation_lock = self.user_mutation_lock(id).await;
        let _mutation_guard = mutation_lock.lock().await;

        let repo = SsRepo::new(&self.inner.db);
        let removed = repo.delete_user(id).await?;
        if !removed {
            return Err(SsError::NotFound);
        }
        tracing::info!(target: "nsp::ss", user_id = %id, "ss remove_user");
        if self.is_running().await {
            self.apply_all_blocking().await?;
        }
        Ok(())
    }

    pub async fn rotate_user(&self, id: &str) -> Result<SsClientMaterial, SsError> {
        #[cfg(debug_assertions)]
        nsp_db::UsersRepo::new(&self.inner.db).standalone_issuance_count(true);
        let mutation_lock = self.user_mutation_lock(id).await;
        let _mutation_guard = mutation_lock.lock().await;

        let mut psk = [0u8; PSK_LEN];
        OsRng.fill_bytes(&mut psk);
        let dk = self.inner.master_key.data_key();
        let enc = dk.seal(&psk)?;
        let repo = SsRepo::new(&self.inner.db);
        let row = repo.get_user(id).await?.ok_or(SsError::NotFound)?;
        if row.method != "2022-blake3-aes-128-gcm" {
            return Err(SsError::Invalid(
                "legacy SS passwords cannot be rotated".into(),
            ));
        }
        let updated = repo.update_psk(id, &enc).await?;
        if !updated {
            return Err(SsError::NotFound);
        }
        let row = repo.get_user(id).await?.ok_or(SsError::NotFound)?;
        if self.is_running().await {
            self.apply_all_blocking().await?;
        }
        let server_psk = self.server_psk().await?;
        let material = self.client_material_for_row(row, psk, server_psk).await?;
        tracing::info!(target: "nsp::ss", user_id = %id, "ss rotate_user");
        Ok(material)
    }

    pub async fn list_users(&self) -> Result<Vec<SsUserListing>, SsError> {
        let repo = SsRepo::new(&self.inner.db);
        let rows = repo.list_users().await?;
        Ok(rows
            .into_iter()
            .map(|r| SsUserListing {
                id: r.id,
                name: r.name,
                created_at: r.created_at,
                note: r.note,
            })
            .collect())
    }

    /// Re-render the client config for an existing user. Decrypts the stored
    /// PSK; callers should restrict this to the user owner.
    pub async fn user_client_material(&self, id: &str) -> Result<SsClientMaterial, SsError> {
        let repo = SsRepo::new(&self.inner.db);
        let row = repo.get_user(id).await?.ok_or(SsError::NotFound)?;
        let dk = self.inner.master_key.data_key();
        let plain = dk.open(&row.psk_enc)?;
        if row.method != "2022-blake3-aes-128-gcm" {
            let password = std::str::from_utf8(&plain)
                .map_err(|_| SsError::Config("legacy SS password is not UTF-8".into()))?;
            let listen = self.inner.listen.read().await;
            let port = row
                .port
                .ok_or_else(|| SsError::Config("legacy SS key requires a port".into()))?;
            let url =
                build_legacy_ss_url(&row.name, &listen.public_host, port, &row.method, password)?;
            return Ok(SsClientMaterial {
                method: row.method,
                id: row.id,
                name: row.name,
                psk_hex: hex::encode(&plain),
                server_psk_hex: String::new(),
                url,
            });
        }
        let user_psk = psk_array(&plain, "user_psk")?;
        let server_psk = self.server_psk().await?;
        self.client_material_for_row(row, user_psk, server_psk)
            .await
    }

    async fn client_material_for_row(
        &self,
        row: nsp_db::SsUserRow,
        user_psk: [u8; PSK_LEN],
        server_psk: [u8; PSK_LEN],
    ) -> Result<SsClientMaterial, SsError> {
        let listen = self.inner.listen.read().await.clone();
        let port = effective_user_port(&row, &listen);
        let url = build_ss_url(&ClientConfig {
            name: &row.name,
            host: &listen.public_host,
            port,
            method: self.inner.method,
            server_psk: &server_psk,
            user_psk: &user_psk,
        })?;
        Ok(SsClientMaterial {
            method: row.method,
            id: row.id,
            name: row.name,
            psk_hex: hex::encode(user_psk),
            server_psk_hex: hex::encode(server_psk),
            url,
        })
    }

    pub async fn user_qr_png(&self, id: &str) -> Result<Vec<u8>, SsError> {
        let material = self.user_client_material(id).await?;
        build_ss_qr_png(&material.url)
    }

    pub async fn status(&self) -> SsSnapshot {
        let (running, users) = {
            let s = self.inner.state.read().await;
            (s.running, s.active_users)
        };
        let listen = self.inner.listen.read().await.clone();
        let slots = self.slots_snapshot().await;
        SsSnapshot {
            running,
            listen_port: listen.port,
            public_host: listen.public_host,
            method: self.inner.method.to_string(),
            users,
            reload_count: self.inner.metrics.reload_count.load(Ordering::Relaxed),
            last_swap_ms: self.inner.metrics.last_swap_ms.load(Ordering::Relaxed),
            slots,
            udp_enabled: true,
            udp_disabled_reason: None,
        }
    }

    pub async fn slots_snapshot(&self) -> Vec<SsSlotSnapshot> {
        let mut slots = {
            let s = self.inner.state.read().await;
            s.slots
                .iter()
                .map(|(&port, slot)| {
                    let mut users = slot
                        .users
                        .iter()
                        .map(|user| user.user_name.to_string())
                        .collect::<Vec<_>>();
                    users.sort();
                    SsSlotSnapshot {
                        port,
                        users,
                        rate_kbps: slot.applied.rate_kbps,
                        shaper_backend: slot_shaper_backend_name(&s.shaper, slot.applied.rate_kbps),
                    }
                })
                .collect::<Vec<_>>()
        };
        slots.sort_by_key(|slot| slot.port);
        slots
    }

    /// Quick running check without allocating a full snapshot. The runtime
    /// lifecycle is decoupled from config: config `enabled` decides the
    /// initial boot state; from then on `is_running` tracks the most recent
    /// API-driven `start` / `stop`.
    pub async fn is_running(&self) -> bool {
        self.inner.state.read().await.running
    }

    /// Cached precondition probe. If the driver is currently running the
    /// port is obviously bindable (we own it); otherwise we attempt a
    /// best-effort TCP bind on the configured listen port to surface
    /// "address already in use" conditions to the UI.
    pub async fn availability(&self) -> Availability {
        {
            let cache = self.inner.availability_cache.read().await;
            if let Some((at, cached)) = cache.as_ref() {
                if at.elapsed() < AVAILABILITY_TTL {
                    return cached.clone();
                }
            }
        }
        let fresh = if self.is_running().await {
            Availability {
                available: true,
                reason: None,
            }
        } else {
            let listen = self.inner.listen.read().await.clone();
            probe_port_bindable(listen.bind, listen.port)
        };
        *self.inner.availability_cache.write().await = Some((Instant::now(), fresh.clone()));
        fresh
    }

    /// Cancel the running server task and drop the apply loop. Idempotent:
    /// repeated calls on an already-stopped driver are a no-op.
    pub async fn stop(&self) -> Result<(), SsError> {
        let _lifecycle = self.inner.lifecycle.lock().await;
        let (slots, sessions, apply_task, traffic_task, marker_watch_task) = {
            let mut s = self.inner.state.write().await;
            s.running = false;
            // Prevent a queued apply from installing another listener during teardown.
            if let Some(task) = s.apply_task.as_ref() {
                task.abort();
            }
            s.active_users = 0;
            s.last_rx = 0;
            s.last_tx = 0;
            let retired: Vec<_> = s
                .slots
                .values()
                .map(|slot| Arc::downgrade(&slot.managed_sessions))
                .collect();
            s.retired_sessions.extend(retired);
            let sessions = s
                .retired_sessions
                .iter()
                .filter_map(std::sync::Weak::upgrade)
                .collect::<Vec<_>>();
            // Listener replacement preserves streams; stopping cancels every generation.
            for generation in &sessions {
                generation.cancel.cancel();
            }
            // Drop the applied fingerprint so a subsequent `start()`
            // does a real swap (the server task is gone — no
            // short-circuit possible) regardless of whether the
            // desired state happens to match.
            (
                s.slots.drain().map(|(_, slot)| slot).collect::<Vec<_>>(),
                sessions,
                s.apply_task.take(),
                s.traffic_task.take(),
                s.marker_watch_task.take(),
            )
        };
        for slot in &slots {
            clear_active_user_gauge(slot.port);
            slot.cancel.cancel();
        }
        for slot in slots {
            let _ = slot.task.await;
        }
        // Joining listeners first prevents new task registrations after the barrier.
        for generation in sessions {
            generation.tasks.close();
            generation.tasks.wait().await;
        }
        if let Some(t) = apply_task {
            t.abort();
            let _ = t.await;
        }
        if let Some(t) = traffic_task {
            t.abort();
            let _ = t.await;
        }
        if let Some(t) = marker_watch_task {
            t.abort();
            let _ = t.await;
        }
        self.inner
            .state
            .write()
            .await
            .class_ids
            .release_unreferenced(std::iter::empty::<u16>());
        // Replace the apply channel with a fresh pair so a subsequent
        // `start` can take a new receiver.
        *self.inner.apply_ch.write().await = ApplyChannel::fresh();
        self.inner.metrics.active_users.store(0, Ordering::Relaxed);
        if let Err(err) = remove_ss_tc_owner(self.inner.tc_manager.as_ref()).await {
            tracing::warn!(
                target: "nsp::ss",
                error = %err,
                "failed to clear ss tc rules during stop"
            );
        }
        Ok(())
    }

    // ------- internals -------

    async fn probe_shaper_backend(&self) {
        let candidate_devs = resolve_ingress_devs(
            &self.inner.ingress_devs,
            self.inner.wan_interface.as_deref(),
        );
        let mut available_devs = Vec::new();

        if let Some(tc_manager) = self.inner.tc_manager.as_ref() {
            if candidate_devs.is_empty() {
                tracing::warn!(
                    target: "nsp::ss",
                    "SS rate caps unavailable — no shapeable WAN device"
                );
            }
            for dev in &candidate_devs {
                match tc_manager.ensure_dev_root(dev).await {
                    Ok(true) => available_devs.push(dev.clone()),
                    Ok(false) => {
                        tracing::warn!(
                            target: "nsp::ss",
                            dev,
                            "tc shaper unavailable for ingress device"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            target: "nsp::ss",
                            dev,
                            error = %err,
                            "tc shaper probe failed"
                        );
                    }
                }
            }
        }

        let shaper = match (&self.inner.tc_manager, available_devs.is_empty()) {
            (Some(tc_manager), false) => ShaperBackend::Tc(tc_manager.clone()),
            _ => ShaperBackend::InProcess(InProcessShaperRegistry::default()),
        };

        let mut state = self.inner.state.write().await;
        state.available_devs = available_devs;
        state.shaper = shaper;
    }

    /// Drain the global SS `FlowStat` every [`TRAFFIC_FLUSH_INTERVAL`],
    /// attribute the delta to the single active user (when exactly one
    /// is enabled — see the wiring strategy at the top of
    /// `counting.rs`), and persist deltas to `ss_user_traffic_samples`.
    /// The task exits when the driver stops (state.slots drained
    /// and the handle is aborted).
    async fn spawn_traffic_flusher(&self) -> Result<(), SsError> {
        let inner = self.inner.clone();
        let handle = tokio::spawn(async move {
            let mut tick = tokio::time::interval(TRAFFIC_FLUSH_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                flush_ss_traffic(&inner).await;
            }
        });
        self.inner.state.write().await.traffic_task = Some(handle);
        Ok(())
    }

    async fn spawn_apply_loop(&self) -> Result<(), SsError> {
        let mut rx = {
            let mut ch = self.inner.apply_ch.write().await;
            ch.rx
                .take()
                .ok_or_else(|| SsError::Task("apply loop already started".to_owned()))?
        };
        let inner = self.inner.clone();
        let handle = tokio::spawn(async move {
            let mut refresh = tokio::time::interval_at(
                tokio::time::Instant::now() + TC_ACTIVITY_REFRESH_INTERVAL,
                TC_ACTIVITY_REFRESH_INTERVAL,
            );
            refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                let first = tokio::select! {
                    tick = rx.recv() => {
                        let Some(tick) = tick else { break };
                        tick
                    }
                    _ = refresh.tick(), if inner.tc_active_window.is_some() => {
                        if let Err(err) = refresh_ss_tc_activity(&inner).await {
                            tracing::warn!(target: "nsp::ss", error = %err, "ss tc activity refresh failed");
                        }
                        continue;
                    }
                };
                let mut waiters: Vec<oneshot::Sender<Result<(), String>>> =
                    first.done.into_iter().collect();
                let mut previous_listen = first.previous_listen;
                // Debounce: absorb additional ticks until `deadline`,
                // collecting their `done` senders so the single swap
                // we run notifies every caller that contributed a
                // tick.
                let deadline = tokio::time::Instant::now() + inner.debounce;
                loop {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        break;
                    }
                    tokio::select! {
                        _ = tokio::time::sleep_until(deadline) => break,
                        r = rx.recv() => {
                            match r {
                                Some(tick) => {
                                    if let Some(tx) = tick.done {
                                        waiters.push(tx);
                                    }
                                    if previous_listen.is_none() {
                                        previous_listen = tick.previous_listen;
                                    }
                                }
                                None => return,
                            }
                        }
                    }
                }
                // Capture the swap outcome so every waiter sees the
                // same Ok/Err. The apply loop is the sole writer to
                // the running SS user set post-`start()`, so a stale
                // reconciler call serialized through here cannot
                // overwrite a fresh admin mutation: the latest DB
                // read wins for every waiter in the batch.
                let outcome = Box::pin(do_swap_with_previous_listen(&inner, previous_listen))
                    .await
                    .map_err(|e| e.to_string());
                if let Err(err) = &outcome {
                    tracing::warn!(target: "nsp::ss", error = %err, "ss swap failed");
                }
                for tx in std::mem::take(&mut waiters) {
                    let _ = tx.send(outcome.clone());
                }
            }
        });
        self.inner.state.write().await.apply_task = Some(handle);
        Ok(())
    }

    async fn spawn_marker_udp_mode_watcher(&self) {
        let Some(mut changes) = self.inner.marker.subscribe_udp_mode_changes() else {
            return;
        };
        let inner = self.inner.clone();
        let handle = tokio::spawn(async move {
            loop {
                let tx = { inner.apply_ch.read().await.tx.clone() };
                if tx
                    .send(ApplyTick {
                        done: None,
                        previous_listen: None,
                    })
                    .is_err()
                {
                    break;
                }
                if changes.changed().await.is_err() {
                    break;
                }
            }
        });
        self.inner.state.write().await.marker_watch_task = Some(handle);
    }

    async fn load_or_generate_server_psk(&self) -> Result<[u8; PSK_LEN], SsError> {
        let repo = ServerConfigRepo::new(&self.inner.db);
        let dk = self.inner.master_key.data_key();
        if let Some(blob) = repo.get(SERVER_PSK_KEY).await? {
            let plain = dk.open(&blob)?;
            return psk_array(&plain, "server_psk");
        }
        let mut buf = [0u8; PSK_LEN];
        OsRng.fill_bytes(&mut buf);
        let enc = dk.seal(&buf)?;
        repo.set(SERVER_PSK_KEY, &enc).await?;
        tracing::info!(target: "nsp::ss", "generated fresh SS server PSK");
        Ok(buf)
    }

    async fn server_psk(&self) -> Result<[u8; PSK_LEN], SsError> {
        let s = self.inner.state.read().await;
        s.server_psk.ok_or(SsError::NotRunning)
    }

    async fn user_mutation_lock(&self, user_id: &str) -> Arc<Mutex<()>> {
        nsp_db::UsersRepo::new(&self.inner.db).mutation_mutex(Some(user_id))
    }
}

/// Re-apply state: group users by resolved port, diff the desired slots
/// against the running slots, then add, remove, or rebuild only the
/// ports that changed. If a rebuild bind fails after an existing task
/// was cancelled, the previous listener is rebound before the error is
/// returned. Successful swaps emit a `tracing::info` with the duration,
/// update the `Metrics` counters, refresh the active-user attribution
/// set used by the traffic flusher, and store the new `FlowStat` handles.
#[cfg(test)]
async fn do_swap(inner: &Arc<Inner>) -> Result<(), SsError> {
    do_swap_with_previous_listen(inner, None).await
}

async fn do_swap_with_previous_listen(
    inner: &Arc<Inner>,
    previous_listen: Option<Listen>,
) -> Result<(), SsError> {
    let started = Instant::now();
    // Serialize the storage snapshot with live removal so a stale snapshot cannot restore access.
    let mut state = inner.state.write().await;
    let server_psk = state.server_psk.ok_or(SsError::NotRunning)?;
    let dk = inner.master_key.data_key();
    let repo = SsRepo::new(&inner.db);
    let rows = repo.list_with_ports().await?;
    if inner.managed
        && rows
            .iter()
            .any(|row| row.method != "2022-blake3-aes-128-gcm")
    {
        return Err(SsError::Invalid(
            "legacy SS keys are forbidden in managed mode".into(),
        ));
    }
    let listen = inner.listen.read().await.clone();
    let udp_relay_mark = inner.marker.udp_relay_mark();
    let (desired, desired_active_users) =
        build_desired_slots(rows, &dk, &listen, server_psk, udp_relay_mark)?;
    let desired_user_count = desired_active_users
        .values()
        .map(|users| users.len() as u64)
        .sum::<u64>();

    state
        .retired_sessions
        .retain(|sessions| sessions.strong_count() > 0);
    let current_ports: BTreeSet<u16> = state.slots.keys().copied().collect();
    let desired_ports: BTreeSet<u16> = desired.keys().copied().collect();
    let mut changed = false;
    let mut reset_traffic = false;
    let precommit_tc_shaping = build_precommit_ss_tc_shaping_plan(&mut state, &desired)?;
    let previous_tc_shaping = if precommit_tc_shaping.is_some() {
        build_current_ss_tc_shaping_plan(&mut state)?
    } else {
        None
    };
    if let Some(shaping) = precommit_tc_shaping.as_ref() {
        apply_ss_shaping_plan(shaping).await?;
    }

    for port in desired_ports.difference(&current_ports).copied() {
        let desired_slot = desired.get(&port).expect("desired port exists");
        let active_users = desired_active_users.get(&port).cloned().unwrap_or_default();
        let slot = match Box::pin(spawn_slot(
            inner,
            &state.shaper,
            desired_slot,
            active_users,
            inner.marker.clone(),
        ))
        .await
        {
            Ok(slot) => slot,
            Err(err) => {
                tracing::warn!(
                    target: "nsp::ss",
                    port,
                    error = %err,
                    "ss slot add failed"
                );
                if port == listen.port {
                    restore_listen_to_previous_listen(inner, previous_listen.as_ref(), &listen)
                        .await;
                }
                let active_users = refresh_run_state_after_diff(&mut state, reset_traffic);
                emit_active_user_gauges(&state, std::iter::empty());
                drop(state);
                inner
                    .metrics
                    .active_users
                    .store(active_users, Ordering::Relaxed);
                return Err(rollback_precommit_ss_shaping(previous_tc_shaping.as_ref(), err).await);
            }
        };
        state.slots.insert(port, slot);
        changed = true;
        reset_traffic = true;
        tracing::info!(target: "nsp::ss", port, "ss slot added");
    }

    let removed_ports = current_ports
        .difference(&desired_ports)
        .copied()
        .collect::<BTreeSet<_>>();
    for &port in &removed_ports {
        let Some(slot) = state.slots.remove(&port) else {
            continue;
        };
        state
            .retired_sessions
            .push(Arc::downgrade(&slot.managed_sessions));
        shutdown_slot(slot, "remove").await;
        changed = true;
        reset_traffic = true;
        tracing::info!(target: "nsp::ss", port, "ss slot removed");
    }
    if !removed_ports.is_empty() {
        let active_ports = state.slots.keys().copied().collect::<Vec<_>>();
        state.class_ids.release_unreferenced(active_ports);
    }

    for &port in current_ports.intersection(&desired_ports) {
        let desired_slot = desired.get(&port).expect("desired port exists");
        let desired_applied = desired_slot.applied();
        if let Some(slot) = state.slots.get_mut(&port) {
            if slot.applied == desired_applied && !slot.managed_sessions.cancel.is_cancelled() {
                slot.users = desired_active_users.get(&port).cloned().unwrap_or_default();
                continue;
            }
            if slot.applied.same_runtime_except_rate(&desired_applied)
                && !slot.managed_sessions.cancel.is_cancelled()
            {
                slot.applied.rate_kbps = desired_applied.rate_kbps;
                slot.users = desired_active_users.get(&port).cloned().unwrap_or_default();
                continue;
            }
        }

        let Some(prev) = state.slots.remove(&port) else {
            continue;
        };
        state
            .retired_sessions
            .push(Arc::downgrade(&prev.managed_sessions));
        let ServerSlot {
            managed_sessions: _,
            port,
            task,
            cancel,
            flow_stat: _,
            users: previous_users,
            applied: previous,
            last_rx: _,
            last_tx: _,
        } = prev;
        cancel.cancel();
        await_slot_task(port, task, "rebuild").await;
        // Awaiting the parent JoinHandle resolves the `tokio::select!`
        // arm but does not await the TCP accept task that `Server::run`
        // spawned and only aborts in `ServerHandle::drop`. Yield once
        // before rebinding the same port; the retry loop covers the
        // residual listener-drop race.
        tokio::task::yield_now().await;

        let active_users = desired_active_users.get(&port).cloned().unwrap_or_default();
        match Box::pin(spawn_slot(
            inner,
            &state.shaper,
            desired_slot,
            active_users,
            inner.marker.clone(),
        ))
        .await
        {
            Ok(slot) => {
                state.slots.insert(port, slot);
                changed = true;
                reset_traffic = true;
                tracing::info!(target: "nsp::ss", port, "ss slot rebuilt");
            }
            Err(err) => {
                tracing::warn!(
                    target: "nsp::ss",
                    port,
                    error = %err,
                    "ss slot rebuild failed; restoring previous slot"
                );
                match Box::pin(restore_previous_server(
                    inner,
                    &state.shaper,
                    previous,
                    previous_users,
                    inner.marker.clone(),
                ))
                .await
                {
                    Ok(restored) => {
                        let restored_applied = restored.applied.clone();
                        state.slots.insert(port, restored);
                        if port == listen.port {
                            restore_listen_to_applied(inner, &restored_applied, &listen).await;
                        }
                        reset_traffic = true;
                    }
                    Err(restore_err) => {
                        let active_users = refresh_run_state_after_diff(&mut state, reset_traffic);
                        emit_active_user_gauges(&state, removed_ports.iter().copied());
                        drop(state);
                        inner
                            .metrics
                            .active_users
                            .store(active_users, Ordering::Relaxed);
                        let err = SsError::Config(format!(
                            "{err}; failed to restore previous ss slot on port {port}: {restore_err}"
                        ));
                        return Err(rollback_precommit_ss_shaping(
                            previous_tc_shaping.as_ref(),
                            err,
                        )
                        .await);
                    }
                }
                let active_users = refresh_run_state_after_diff(&mut state, reset_traffic);
                emit_active_user_gauges(&state, removed_ports.iter().copied());
                drop(state);
                inner
                    .metrics
                    .active_users
                    .store(active_users, Ordering::Relaxed);
                return Err(rollback_precommit_ss_shaping(previous_tc_shaping.as_ref(), err).await);
            }
        }
    }

    let postcommit_shaping = if precommit_tc_shaping.is_none() {
        Some(build_ss_shaping_plan(
            inner.tc_manager.clone(),
            &mut state,
            &desired,
            &removed_ports,
        )?)
    } else {
        None
    };

    if !changed {
        drop(state);
        if let Some(shaping) = postcommit_shaping.as_ref() {
            apply_ss_shaping_plan(shaping).await?;
        }
        tracing::debug!(
            target: "nsp::ss",
            active_users = desired_user_count,
            "ss swap skipped: state unchanged"
        );
        return Ok(());
    }

    let active_users = refresh_run_state_after_diff(&mut state, reset_traffic);
    emit_active_user_gauges(&state, removed_ports.iter().copied());
    drop(state);
    if let Some(shaping) = postcommit_shaping.as_ref() {
        apply_ss_shaping_plan(shaping).await?;
    }

    inner.metrics.reload_count.fetch_add(1, Ordering::Relaxed);
    inner
        .metrics
        .active_users
        .store(active_users, Ordering::Relaxed);
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    inner
        .metrics
        .last_swap_ms
        .store(elapsed_ms, Ordering::Relaxed);
    tracing::info!(
        target: "nsp::ss",
        active_users,
        elapsed_ms,
        "ss task swap complete"
    );
    Ok(())
}

fn build_desired_slots(
    rows: Vec<nsp_db::SsUserRow>,
    dk: &nsp_core::crypto::DataKey,
    listen: &Listen,
    server_psk: [u8; PSK_LEN],
    udp_relay_mark: Option<u32>,
) -> Result<(DesiredSlots, ActiveUsersByPort), SsError> {
    let mut desired: DesiredSlots = BTreeMap::new();
    let mut active_users: ActiveUsersByPort = BTreeMap::new();

    for row in rows {
        let port = effective_user_port(&row, listen);
        let plain = dk.open(&row.psk_enc)?;
        let legacy = row.method != "2022-blake3-aes-128-gcm";
        if legacy && (row.port.is_none() || port == listen.port || desired.contains_key(&port)) {
            return Err(SsError::Invalid(format!(
                "legacy SS key {} requires an exclusive port",
                row.id
            )));
        }
        let auth = if legacy {
            SlotAuth::Legacy {
                method: legacy_method(&row.method)?,
                user_id: row.id.clone(),
                password: String::from_utf8(plain)
                    .map_err(|_| SsError::Config("legacy SS password is not UTF-8".into()))?,
            }
        } else {
            SlotAuth::Eih {
                server_psk,
                users: vec![(row.id.clone(), psk_array(&plain, &row.name)?)],
            }
        };
        let rate_kbps = row.rate_kbps;
        let id = row.id;
        let name = row.name;

        if let Some(slot) = desired.get_mut(&port) {
            match (&mut slot.auth, auth) {
                (SlotAuth::Eih { users, .. }, SlotAuth::Eih { users: next, .. }) => {
                    slot.rate_kbps = merge_shared_slot_rate(slot.rate_kbps, rate_kbps);
                    users.extend(next);
                }
                _ => return Err(SsError::Invalid(format!("SS port {port} is not exclusive"))),
            }
        } else {
            desired.insert(
                port,
                SlotDesired {
                    port,
                    bind: listen.bind,
                    udp_relay_mark,
                    rate_kbps,
                    auth,
                },
            );
        }
        active_users.entry(port).or_default().push(ActiveUser {
            user_id: id,
            user_name: Arc::from(name.as_str()),
        });
    }

    for slot in desired.values_mut() {
        if let SlotAuth::Eih { users, .. } = &mut slot.auth {
            users.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        }
    }
    if desired.is_empty() {
        desired.insert(
            listen.port,
            SlotDesired {
                port: listen.port,
                bind: listen.bind,
                udp_relay_mark,
                rate_kbps: 0,
                auth: SlotAuth::Eih {
                    server_psk,
                    users: Vec::new(),
                },
            },
        );
    }

    Ok((desired, active_users))
}

async fn restore_listen_to_previous_listen(
    inner: &Arc<Inner>,
    previous: Option<&Listen>,
    failed_listen: &Listen,
) {
    let Some(previous) = previous else {
        return;
    };
    let mut listen = inner.listen.write().await;
    if listen.bind == failed_listen.bind && listen.port == failed_listen.port {
        *listen = previous.clone();
    }
}

async fn restore_listen_to_applied(
    inner: &Arc<Inner>,
    previous: &AppliedSlotState,
    failed_listen: &Listen,
) {
    let mut listen = inner.listen.write().await;
    if listen.bind == failed_listen.bind && listen.port == failed_listen.port {
        listen.bind = previous.bind;
        listen.port = previous.port;
    }
}

fn refresh_run_state_after_diff(state: &mut RunState, reset_traffic: bool) -> u64 {
    let active_users = state
        .slots
        .values()
        .map(|slot| slot.users.len() as u64)
        .sum();
    state.running = true;
    state.active_users = active_users;
    if reset_traffic {
        state.last_rx = 0;
        state.last_tx = 0;
    }
    active_users
}

fn emit_active_user_gauges<I>(state: &RunState, removed_ports: I)
where
    I: IntoIterator<Item = u16>,
{
    for port in removed_ports {
        clear_active_user_gauge(port);
    }
    for (&port, slot) in &state.slots {
        set_active_user_gauge(port, slot.users.len() as u64);
    }
}

#[derive(Clone)]
struct SsShapingPlan {
    tc_manager: Option<TcManagerHandle>,
    tc_desired: Vec<DesiredClass>,
}

#[derive(Clone, Copy)]
struct SsTcSlotRate {
    port: u16,
    rate_kbps: u32,
    udp_enabled: bool,
}

async fn refresh_ss_tc_activity(inner: &Inner) -> Result<(), SsError> {
    let Some(window) = inner.tc_active_window else {
        return Ok(());
    };
    let mut state = inner.state.write().await;
    if !state.running || !matches!(state.shaper, ShaperBackend::Tc(_)) {
        return Ok(());
    }
    let active_ports = inner
        .activity
        .snapshot(window)
        .into_iter()
        .map(|(_, port, _, _)| port)
        .collect();
    if state.tc_active_ports.as_ref() == Some(&active_ports) {
        return Ok(());
    }
    let previous_ports = state.tc_active_ports.replace(active_ports);
    let previous_ids = state.class_ids.clone();
    let result = match build_current_ss_tc_shaping_plan(&mut state) {
        Ok(Some(plan)) => apply_ss_shaping_plan(&plan).await,
        Ok(None) => Ok(()),
        Err(err) => Err(err),
    };
    if result.is_err() {
        state.tc_active_ports = previous_ports;
        state.class_ids = previous_ids;
    }
    result
}

fn build_precommit_ss_tc_shaping_plan(
    state: &mut RunState,
    desired: &DesiredSlots,
) -> Result<Option<SsShapingPlan>, SsError> {
    let ShaperBackend::Tc(tc_manager) = state.shaper.clone() else {
        return Ok(None);
    };
    let tc_desired = build_ss_tc_desired_set(state, desired)?;
    Ok(Some(SsShapingPlan {
        tc_manager: Some(tc_manager),
        tc_desired,
    }))
}

fn build_current_ss_tc_shaping_plan(
    state: &mut RunState,
) -> Result<Option<SsShapingPlan>, SsError> {
    let ShaperBackend::Tc(tc_manager) = state.shaper.clone() else {
        return Ok(None);
    };
    let slots = state
        .slots
        .values()
        .map(|slot| SsTcSlotRate {
            port: slot.port,
            rate_kbps: slot.applied.rate_kbps,
            udp_enabled: true,
        })
        .collect::<Vec<_>>();
    let tc_desired = build_ss_tc_desired_set_for_rates(
        &state.available_devs,
        &mut state.class_ids,
        slots,
        state.limit_upload,
        state.tc_active_ports.as_ref(),
    )?;
    Ok(Some(SsShapingPlan {
        tc_manager: Some(tc_manager),
        tc_desired,
    }))
}

fn build_ss_shaping_plan(
    configured_tc_manager: Option<TcManagerHandle>,
    state: &mut RunState,
    desired: &DesiredSlots,
    removed_ports: &BTreeSet<u16>,
) -> Result<SsShapingPlan, SsError> {
    match state.shaper.clone() {
        ShaperBackend::Tc(tc_manager) => Ok(SsShapingPlan {
            tc_manager: Some(tc_manager),
            tc_desired: build_ss_tc_desired_set(state, desired)?,
        }),
        ShaperBackend::InProcess(registry) => {
            for port in removed_ports {
                registry.remove(*port);
            }
            for slot in desired.values() {
                if !state.slots.contains_key(&slot.port) {
                    continue;
                }
                registry.install(slot.port, slot.rate_kbps);
            }
            Ok(SsShapingPlan {
                tc_manager: configured_tc_manager,
                tc_desired: Vec::new(),
            })
        }
    }
}

async fn apply_ss_shaping_plan(plan: &SsShapingPlan) -> Result<(), SsError> {
    if let Some(tc_manager) = plan.tc_manager.as_ref() {
        tc_manager
            .apply(TcOwner::SsDriver, plan.tc_desired.clone())
            .await
            .map_err(|e| SsError::Apply(format!("apply ss tc desired set: {e}")))?;
    }
    Ok(())
}

async fn rollback_precommit_ss_shaping(
    previous: Option<&SsShapingPlan>,
    cause: SsError,
) -> SsError {
    let Some(previous) = previous else {
        return cause;
    };
    if let Err(rollback_err) = apply_ss_shaping_plan(previous).await {
        tracing::warn!(
            target: "nsp::ss",
            error = %rollback_err,
            cause = %cause,
            "failed to restore previous ss tc desired set after slot swap failure"
        );
        return SsError::Apply(format!(
            "{cause}; failed to restore previous ss tc desired set: {rollback_err}"
        ));
    }
    cause
}

fn build_ss_tc_desired_set(
    state: &mut RunState,
    desired: &DesiredSlots,
) -> Result<Vec<DesiredClass>, SsError> {
    let slots = desired
        .values()
        .map(|slot| SsTcSlotRate {
            port: slot.port,
            rate_kbps: slot.rate_kbps,
            udp_enabled: true,
        })
        .collect::<Vec<_>>();
    build_ss_tc_desired_set_for_rates(
        &state.available_devs,
        &mut state.class_ids,
        slots,
        state.limit_upload,
        state.tc_active_ports.as_ref(),
    )
}

fn build_ss_tc_desired_set_for_rates<I>(
    available_devs: &[String],
    class_ids: &mut SsClassIdAllocator,
    slots: I,
    limit_upload: bool,
    active_ports: Option<&BTreeSet<u16>>,
) -> Result<Vec<DesiredClass>, SsError>
where
    I: IntoIterator<Item = SsTcSlotRate>,
{
    let rated_slots = slots
        .into_iter()
        .filter(|slot| slot.rate_kbps > 0)
        .filter(|slot| active_ports.is_none_or(|ports| ports.contains(&slot.port)))
        .collect::<Vec<_>>();
    let capacity = usize::try_from(TcOwner::SsDriver.ranges().capacity()).unwrap_or(usize::MAX);
    if rated_slots.len() > capacity {
        return Err(SsError::Apply(format!(
            "ss tc desired set has {} rated slots; owner range supports {capacity}",
            rated_slots.len()
        )));
    }

    let Some(listener_dev) = available_devs.first() else {
        return Ok(Vec::new());
    };
    let mut classes = Vec::with_capacity(rated_slots.len() * (1 + available_devs.len()) * 2);
    let mut next_class_ids = class_ids.clone();
    if active_ports.is_some() {
        next_class_ids.release_unreferenced(rated_slots.iter().map(|slot| slot.port));
    }

    for slot in rated_slots {
        let port = slot.port;
        let rate_kbps = slot.rate_kbps;
        let class_id = next_class_ids.class_id_for_port(port)?;
        classes.push(DesiredClass {
            class_dev: listener_dev.clone(),
            redirect_from: None,
            direction: Direction::Egress,
            class_id,
            rate_kbps: u64::from(rate_kbps),
            filter: FilterSpec::TcpSrcPort(port),
        });
        if slot.udp_enabled {
            classes.push(DesiredClass {
                class_dev: listener_dev.clone(),
                redirect_from: None,
                direction: Direction::Egress,
                class_id,
                rate_kbps: u64::from(rate_kbps),
                filter: FilterSpec::UdpSrcPort(port),
            });
        }
        for ingress_dev in available_devs.iter().filter(|_| limit_upload) {
            classes.push(DesiredClass {
                class_dev: format!("nsp-ifb-{ingress_dev}"),
                redirect_from: Some(ingress_dev.clone()),
                direction: Direction::Ingress,
                class_id,
                rate_kbps: u64::from(rate_kbps),
                filter: FilterSpec::TcpDstPort(port),
            });
            if slot.udp_enabled {
                classes.push(DesiredClass {
                    class_dev: format!("nsp-ifb-{ingress_dev}"),
                    redirect_from: Some(ingress_dev.clone()),
                    direction: Direction::Ingress,
                    class_id,
                    rate_kbps: u64::from(rate_kbps),
                    filter: FilterSpec::UdpDstPort(port),
                });
            }
        }
    }
    *class_ids = next_class_ids;
    Ok(classes)
}

async fn remove_ss_tc_owner(tc_manager: Option<&TcManagerHandle>) -> Result<(), SsError> {
    if let Some(tc_manager) = tc_manager {
        tc_manager
            .remove_owner(TcOwner::SsDriver)
            .await
            .map_err(|e| SsError::Apply(format!("remove ss tc owner: {e}")))?;
    }
    Ok(())
}

fn ss_preferred_class_id_for_port(port: u16) -> u32 {
    let ranges = TcOwner::SsDriver.ranges();
    let mask = ranges.capacity() - 1;
    ranges.class_min + (u32::from(port) & mask)
}

fn merge_shared_slot_rate(current: u32, next: u32) -> u32 {
    if current != 0 || next != 0 {
        debug_assert!(false, "rate_kbps>0 with NULL port — DB invariant violated");
    }
    0
}

fn set_active_user_gauge(port: u16, users: u64) {
    let labels = [("port", port.to_string())];
    metrics::gauge!(METRIC_SS_ACTIVE_USERS, &labels).set(users as f64);
}

fn clear_active_user_gauge(port: u16) {
    set_active_user_gauge(port, 0);
}

fn effective_user_port(row: &nsp_db::SsUserRow, listen: &Listen) -> u16 {
    row.port.unwrap_or(listen.port)
}

async fn restore_previous_server(
    inner: &Inner,
    shaper: &ShaperBackend,
    previous: AppliedSlotState,
    previous_user_set: Vec<ActiveUser>,
    marker: Arc<dyn SplitMarker>,
) -> Result<ServerSlot, SsError> {
    let desired = SlotDesired {
        port: previous.port,
        bind: previous.bind,
        udp_relay_mark: marker.udp_relay_mark(),
        rate_kbps: previous.rate_kbps,
        auth: previous.auth,
    };
    Box::pin(spawn_slot(
        inner,
        shaper,
        &desired,
        previous_user_set,
        marker,
    ))
    .await
}

struct SlotMarker {
    outbound: Arc<dyn SplitMarker>,
    udp_relay_mark: Option<u32>,
}

impl SplitMarker for SlotMarker {
    fn mark_for(&self, dst: IpAddr) -> Option<u32> {
        self.outbound.mark_for(dst)
    }

    fn udp_relay_mark(&self) -> Option<u32> {
        self.udp_relay_mark
    }
}

async fn spawn_slot(
    inner: &Inner,
    shaper: &ShaperBackend,
    desired: &SlotDesired,
    users: Vec<ActiveUser>,
    marker: Arc<dyn SplitMarker>,
) -> Result<ServerSlot, SsError> {
    let limiter = slot_in_process_limiter(shaper, desired);
    let config = build_service_config(desired.bind, desired.port, inner.method, &desired.auth)?;
    let spawned = Box::pin(spawn_server_from_config(
        config,
        Arc::new(SlotMarker {
            outbound: marker,
            udp_relay_mark: desired.udp_relay_mark,
        }),
        limiter,
        inner.legacy_context.clone(),
        SlotRuntime {
            activity: inner.activity.clone(),
            activity_refresh: TCP_ACTIVITY_REFRESH,
            user_id: (users.len() == 1).then(|| users[0].user_id.clone()),
            port: desired.port,
            limit_upload: inner.limit_upload,
            dns_server: inner.dns_server,
        },
    ))
    .await?;
    Ok(ServerSlot {
        managed_sessions: spawned.managed_sessions,
        port: desired.port,
        task: spawned.task,
        cancel: spawned.cancel,
        flow_stat: spawned.flow_stat,
        users,
        applied: desired.applied(),
        last_rx: 0,
        last_tx: 0,
    })
}

fn slot_in_process_limiter(shaper: &ShaperBackend, desired: &SlotDesired) -> Option<PortLimiter> {
    let ShaperBackend::InProcess(registry) = shaper else {
        return None;
    };
    registry.install(desired.port, desired.rate_kbps);
    registry.get(desired.port)
}

async fn shutdown_slot(slot: ServerSlot, reason: &'static str) {
    let ServerSlot {
        managed_sessions: _,
        port,
        task,
        cancel,
        flow_stat: _,
        users: _,
        applied: _,
        last_rx: _,
        last_tx: _,
    } = slot;
    cancel.cancel();
    await_slot_task(port, task, reason).await;
}

async fn await_slot_task(port: u16, task: JoinHandle<std::io::Result<()>>, reason: &'static str) {
    match task.await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            tracing::warn!(
                target: "nsp::ss",
                port,
                reason,
                error = %err,
                "ss slot task returned error during shutdown"
            );
        }
        Err(err) => {
            tracing::warn!(
                target: "nsp::ss",
                port,
                reason,
                error = %err,
                "ss slot task join failed during shutdown"
            );
        }
    }
}

struct SpawnedServer {
    managed_sessions: Arc<ManagedSsSessions>,
    flow_stat: SlotFlowStat,
    task: JoinHandle<std::io::Result<()>>,
    cancel: CancellationToken,
}

#[cfg(not(test))]
async fn spawn_server_from_config(
    config: SsServiceConfig,
    marker: Arc<dyn SplitMarker>,
    limiter: Option<PortLimiter>,
    legacy_context: SharedContext,
    runtime: SlotRuntime,
) -> Result<SpawnedServer, SsError> {
    let (flow_stat, server) =
        build_single_server_with_retry(config, marker, limiter, legacy_context, runtime).await?;
    let managed_sessions = server.managed_sessions.clone();
    let cancel = CancellationToken::new();
    let child = cancel.clone();
    let task = tokio::spawn(async move {
        tokio::select! {
            res = server.run() => res,
            _ = child.cancelled() => Ok(()),
        }
    });
    Ok(SpawnedServer {
        managed_sessions,
        flow_stat,
        task,
        cancel,
    })
}

#[cfg(test)]
async fn spawn_server_from_config(
    config: SsServiceConfig,
    _marker: Arc<dyn SplitMarker>,
    limiter: Option<PortLimiter>,
    legacy_context: SharedContext,
    runtime: SlotRuntime,
) -> Result<SpawnedServer, SsError> {
    let _ = (legacy_context, runtime);
    tests::spawn_server_from_config(config, limiter).await
}

#[cfg(test)]
type RatedServerFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send>>;

#[cfg(test)]
async fn run_rated_server_futures(
    mut tcp: RatedServerFuture,
    mut udp: Option<RatedServerFuture>,
    cancel: CancellationToken,
) -> io::Result<()> {
    if let Some(udp) = udp.as_mut() {
        tokio::select! {
            res = tcp.as_mut() => res,
            res = udp.as_mut() => res,
            _ = cancel.cancelled() => Ok(()),
        }
    } else {
        tokio::select! {
            res = tcp.as_mut() => res,
            _ = cancel.cancelled() => Ok(()),
        }
    }
}

#[derive(Default)]
struct ManagedSsSessions {
    managed_authentication: bool,
    cancel: CancellationToken,
    tasks: tokio_util::task::TaskTracker,
    users: Mutex<HashMap<Vec<u8>, Arc<ManagedSsUserSessions>>>,
    udp_updates: Mutex<Option<mpsc::Sender<UdpUpdate>>>,
}

struct ManagedSsUserSessions {
    user: ServerUser,
    cancel: CancellationToken,
    tasks: tokio_util::task::TaskTracker,
}

impl ManagedSsSessions {
    fn from_config(config: &ServerConfig) -> Self {
        let users = config
            .user_manager()
            .map(|manager| {
                manager
                    .users_iter()
                    .map(|user| {
                        (
                            user.key().to_vec(),
                            Arc::new(ManagedSsUserSessions {
                                user: user.clone(),
                                cancel: CancellationToken::new(),
                                tasks: tokio_util::task::TaskTracker::new(),
                            }),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self {
            managed_authentication: config.user_manager().is_some(),
            users: Mutex::new(users),
            ..Self::default()
        }
    }

    async fn cancel_user(&self, key: &[u8]) {
        let sessions = self.users.lock().await.remove(key);
        if let Some(sessions) = sessions {
            sessions.cancel.cancel();
            sessions.tasks.close();
            sessions.tasks.wait().await;
        }
    }

    async fn restart_udp(&self) -> Result<(), SsError> {
        let updates = self.udp_updates.lock().await.clone();
        if let Some(updates) = updates {
            let manager = self.user_manager().await;
            let (done, result) = oneshot::channel();
            updates
                .send(UdpUpdate { manager, done })
                .await
                .map_err(|_| SsError::Apply("UDP update channel closed".into()))?;
            result
                .await
                .map_err(|_| SsError::Apply("UDP update acknowledgement dropped".into()))?
                .map_err(SsError::Apply)?;
        }
        Ok(())
    }

    async fn user_manager(&self) -> Arc<ServerUserManager> {
        let users = self.users.lock().await;
        let mut manager = ServerUserManager::new();
        for sessions in users.values() {
            manager.add_user(sessions.user.clone());
        }
        Arc::new(manager)
    }
}

#[cfg_attr(test, allow(dead_code))]
struct MarkedServer {
    managed_sessions: Arc<ManagedSsSessions>,
    tcp: Option<Box<MarkedTcpServer>>,
    udp: Option<Box<MarkedUdpServer>>,
}

#[cfg_attr(test, allow(dead_code))]
impl MarkedServer {
    async fn run(self) -> io::Result<()> {
        match (self.tcp, self.udp) {
            (Some(tcp), Some(udp)) => {
                let mut tcp = Box::pin((*tcp).run());
                let mut udp = Box::pin((*udp).run());
                tokio::select! {
                    res = tcp.as_mut() => res,
                    res = udp.as_mut() => res,
                }
            }
            (Some(tcp), None) => Box::pin((*tcp).run()).await,
            (None, Some(udp)) => Box::pin((*udp).run()).await,
            (None, None) => Err(io::Error::other("ss server has no enabled protocol")),
        }
    }
}

#[cfg_attr(test, allow(dead_code))]
struct MarkedTcpServer {
    managed_sessions: Arc<ManagedSsSessions>,
    context: Arc<ServiceContext>,
    svr_cfg: ServerConfig,
    listener: ProxyListener,
    crypto_context: SharedContext,
    runtime: SlotRuntime,
    marker: Arc<dyn SplitMarker>,
    limiter: Option<PortLimiter>,
}

#[cfg_attr(test, allow(dead_code))]
impl MarkedTcpServer {
    async fn new(
        context: Arc<ServiceContext>,
        svr_cfg: ServerConfig,
        accept_opts: AcceptOpts,
        marker: Arc<dyn SplitMarker>,
        limiter: Option<PortLimiter>,
        managed_sessions: Arc<ManagedSsSessions>,
        crypto_context: SharedContext,
    ) -> io::Result<Self> {
        let listener =
            ProxyListener::bind_with_opts(crypto_context.clone(), &svr_cfg, accept_opts).await?;
        Ok(Self {
            managed_sessions,
            context,
            svr_cfg,
            listener,
            crypto_context,
            runtime: SlotRuntime::default(),
            marker,
            limiter,
        })
    }

    async fn run(self) -> io::Result<()> {
        tracing::info!(
            target: "nsp::ss",
            listen = %self.listener.local_addr().expect("listener.local_addr"),
            inbound = %self.svr_cfg.addr(),
            "shadowsocks tcp server listening"
        );

        loop {
            let flow_stat = self.context.flow_stat();
            let limiter = self.limiter.clone();
            let (local_stream, peer_addr) = match self.listener.get_ref().accept().await {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(target: "nsp::ss", %err, "ss tcp accept failed");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
            let local_stream = MonProxyStream::from_stream(
                RatedStream::new(local_stream, limiter)
                    .with_limit_upload(self.runtime.limit_upload),
                flow_stat,
            );
            let local_stream = ProxyServerStream::from_stream_with_user_manager(
                self.crypto_context.clone(),
                local_stream,
                self.svr_cfg.method(),
                self.svr_cfg.key(),
                if self.managed_sessions.managed_authentication {
                    Some(self.managed_sessions.user_manager().await)
                } else {
                    None
                },
            );

            if self.context.check_client_blocked(&peer_addr) {
                tracing::warn!(
                    target: "nsp::ss",
                    %peer_addr,
                    "ss client blocked by ACL rules"
                );
                continue;
            }

            let client = MarkedTcpServerClient {
                context: self.context.clone(),
                method: self.svr_cfg.method(),
                peer_addr,
                runtime: self.runtime.clone(),
                stream: local_stream,
                timeout: self.svr_cfg.timeout(),
                marker: self.marker.clone(),
                managed_sessions: self.managed_sessions.clone(),
            };

            let sessions = self.managed_sessions.clone();
            self.managed_sessions.tasks.spawn(async move {
                let result = tokio::select! {
                    biased;
                    _ = sessions.cancel.cancelled() => Ok(()),
                    result = client.serve() => result,
                };
                if let Err(err) = result {
                    tracing::debug!(target: "nsp::ss", %err, "ss tcp stream aborted");
                }
            });
        }
    }
}

struct UdpUpdate {
    manager: Arc<ServerUserManager>,
    done: oneshot::Sender<Result<(), String>>,
}

struct MarkedUdpServer {
    upstream: shadowsocks_service::server::Server,
    proxy: MarkedUdpProxy,
    config: ServerConfig,
    accept_opts: AcceptOpts,
    connect_opts: ConnectOpts,
    dns_resolver: Option<Arc<shadowsocks_service::shadowsocks::dns_resolver::DnsResolver>>,
    updates: mpsc::Receiver<UdpUpdate>,
    flow: Arc<std::sync::Mutex<UdpFlowStat>>,
}

impl MarkedUdpServer {
    async fn run(mut self) -> io::Result<()> {
        let mut upstream = Box::pin(self.upstream.run());
        let mut stop = CancellationToken::new();
        let mut proxy = Box::pin(self.proxy.run_until(stop.clone()));
        loop {
            tokio::select! {
                result = upstream.as_mut() => return result,
                result = proxy.as_mut() => return result.map(|_| ()),
                update = self.updates.recv() => {
                    let Some(update) = update else { return Ok(()) };
                    let mut config = self.config.clone();
                    config.set_user_manager((*update.manager).clone());
                    let mut builder = ServerBuilder::new(config);
                    if let Some(resolver) = &self.dns_resolver { builder.set_dns_resolver(resolver.clone()); }
                    builder.set_accept_opts(self.accept_opts.clone());
                    builder.set_connect_opts(self.connect_opts.clone());
                    let flow = builder.flow_stat();
                    let server = match builder.build().await {
                        Ok(server) => server,
                        Err(error) => {
                            let _ = update.done.send(Err(error.to_string()));
                            continue;
                        }
                    };
                    let addr = server.udp_server()
                        .ok_or_else(|| io::Error::other("UDP upstream missing"))?.local_addr()?;
                    stop.cancel();
                    let mut recovered = proxy.await?;
                    // Await every forwarding task before acknowledging removal.
                    let mut failure = None;
                    for (_, mut entry) in recovered.associations.drain() {
                        entry.assoc.handle.abort();
                        if let Err(error) = (&mut entry.assoc.handle).await {
                            if !error.is_cancelled() {
                                failure = Some(error.to_string());
                            }
                        }
                    }
                    drop(upstream);
                    {
                        let mut previous = self.flow.lock().expect("UDP flow lock poisoned");
                        previous.retired_rx += previous.current.rx();
                        previous.retired_tx += previous.current.tx();
                        previous.current = flow;
                    }
                    recovered.upstream_addr = addr;
                    upstream = Box::pin(server.run());
                    stop = CancellationToken::new();
                    proxy = Box::pin(recovered.run_until(stop.clone()));
                    let _ = update.done.send(failure.map_or(Ok(()), Err));
                }
            }
        }
    }
}

struct MarkedUdpProxy {
    runtime: SlotRuntime,
    listener: Arc<SsUdpSocket>,
    upstream_addr: SocketAddr,
    limiter: Option<PortLimiter>,
    associations: HashMap<SocketAddr, MarkedUdpProxyAssociationEntry>,
    tasks: tokio_util::task::TaskTracker,
}

impl MarkedUdpProxy {
    async fn bind(
        listen_addr: SocketAddr,
        upstream_addr: SocketAddr,
        accept_opts: AcceptOpts,
        limiter: Option<PortLimiter>,
        tasks: tokio_util::task::TaskTracker,
    ) -> io::Result<Self> {
        let listener = Arc::new(SsUdpSocket::listen_with_opts(&listen_addr, accept_opts).await?);
        tracing::info!(
            target: "nsp::ss",
            listen = %listener.local_addr()?,
            upstream = %upstream_addr,
            "shadowsocks udp rate proxy listening"
        );
        Ok(Self {
            runtime: SlotRuntime::default(),
            listener,
            upstream_addr,
            limiter,
            associations: HashMap::new(),
            tasks,
        })
    }

    #[cfg(test)]
    async fn run(self) -> io::Result<()> {
        self.run_until(CancellationToken::new()).await.map(|_| ())
    }

    async fn run_until(mut self, stop: CancellationToken) -> io::Result<Self> {
        let mut cleanup_timer = tokio::time::interval(SS_UDP_ASSOCIATION_TTL);
        let mut buffer = vec![0u8; MAXIMUM_UDP_PAYLOAD_SIZE];
        loop {
            tokio::select! {
                biased;
                _ = stop.cancelled() => return Ok(self),
                _ = cleanup_timer.tick() => {
                    let now = Instant::now();
                    self.associations.retain(|_, entry| {
                        now.duration_since(entry.last_seen) < SS_UDP_ASSOCIATION_TTL
                    });
                }
                packet = self.listener.recv_from(&mut buffer) => {
                    let (n, peer_addr) = packet?;
                    if let Some(limiter) = self.limiter.as_ref().filter(|_| self.runtime.limit_upload) {
                        limiter.acquire_datagram(n).await;
                    }
                    self.send_to_upstream(peer_addr, buffer[..n].to_vec()).await?;
                }
            }
        }
    }

    async fn send_to_upstream(&mut self, peer_addr: SocketAddr, data: Vec<u8>) -> io::Result<()> {
        if let Some(user) = &self.runtime.user_id {
            self.runtime
                .activity
                .record(user, self.runtime.port, peer_addr.ip(), Instant::now());
        }
        if !self.associations.contains_key(&peer_addr) {
            if self.associations.len() >= MAX_UDP_PROXY_ASSOCIATIONS {
                self.evict_lru_association();
            }
            let assoc = match MarkedUdpProxyAssociation::new(
                peer_addr,
                self.upstream_addr,
                self.listener.clone(),
                self.limiter.clone(),
                &self.tasks,
            )
            .await
            {
                Ok(assoc) => assoc,
                Err(err) => {
                    tracing::debug!(
                        target: "nsp::ss",
                        peer = %peer_addr,
                        error = %err,
                        "ss udp proxy association creation failed; dropping packet"
                    );
                    return Ok(());
                }
            };
            self.associations.insert(
                peer_addr,
                MarkedUdpProxyAssociationEntry {
                    last_seen: Instant::now(),
                    assoc,
                },
            );
        }
        let send_result = {
            let entry = self.associations.get_mut(&peer_addr).expect("association");
            entry.last_seen = Instant::now();
            entry.assoc.try_send(data)
        };
        match send_result {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                tracing::debug!(
                    target: "nsp::ss",
                    peer = %peer_addr,
                    "ss udp proxy association channel full; dropping packet"
                );
                Ok(())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                tracing::debug!(
                    target: "nsp::ss",
                    peer = %peer_addr,
                    "ss udp proxy association channel closed; dropping association"
                );
                self.associations.remove(&peer_addr);
                Ok(())
            }
        }
    }

    fn evict_lru_association(&mut self) {
        if let Some(peer_addr) = self
            .associations
            .iter()
            .min_by_key(|(_, entry)| entry.last_seen)
            .map(|(peer_addr, _)| *peer_addr)
        {
            self.associations.remove(&peer_addr);
            tracing::debug!(
                target: "nsp::ss",
                peer = %peer_addr,
                "ss udp proxy association cap reached; evicted least-recently-active peer"
            );
        }
    }
}

struct MarkedUdpProxyAssociationEntry {
    last_seen: Instant,
    assoc: MarkedUdpProxyAssociation,
}

struct MarkedUdpProxyAssociation {
    handle: JoinHandle<()>,
    tx: mpsc::Sender<Vec<u8>>,
}

impl Drop for MarkedUdpProxyAssociation {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MarkedUdpProxyAssociation {
    async fn new(
        peer_addr: SocketAddr,
        upstream_addr: SocketAddr,
        listener: Arc<SsUdpSocket>,
        limiter: Option<PortLimiter>,
        tasks: &tokio_util::task::TaskTracker,
    ) -> io::Result<Self> {
        let socket = tokio::net::UdpSocket::bind(loopback_any(upstream_addr)).await?;
        socket.connect(upstream_addr).await?;
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(UDP_PROXY_SEND_CHANNEL_SIZE);
        let handle = tasks.spawn(async move {
            let mut buffer = vec![0u8; MAXIMUM_UDP_PAYLOAD_SIZE];
            loop {
                tokio::select! {
                    data = rx.recv() => {
                        let Some(data) = data else { break };
                        if let Err(err) = socket.send(&data).await {
                            tracing::debug!(target: "nsp::ss", peer = %peer_addr, error = %err, "ss udp proxy upstream send failed");
                            break;
                        }
                    }
                    packet = socket.recv(&mut buffer) => {
                        let n = match packet {
                            Ok(n) => n,
                            Err(err) => {
                                tracing::debug!(target: "nsp::ss", peer = %peer_addr, error = %err, "ss udp proxy upstream recv failed");
                                break;
                            }
                        };
                        if let Some(limiter) = limiter.as_ref() {
                            limiter.acquire_datagram(n).await;
                        }
                        if let Err(err) = listener.send_to(&buffer[..n], peer_addr).await {
                            tracing::debug!(target: "nsp::ss", peer = %peer_addr, error = %err, "ss udp proxy client send failed");
                            break;
                        }
                    }
                }
            }
        });
        Ok(Self { handle, tx })
    }

    fn try_send(&self, data: Vec<u8>) -> Result<(), mpsc::error::TrySendError<Vec<u8>>> {
        self.tx.try_send(data)
    }
}

async fn custom_dns_resolver(
    server: SocketAddr,
) -> io::Result<shadowsocks_service::shadowsocks::dns_resolver::DnsResolver> {
    use shadowsocks_service::{config::DnsConfig, shadowsocks::dns_resolver::DnsResolver};
    let mut config = SsServiceConfig::new(ConfigType::Server);
    config
        .set_dns_formatted(&server.to_string())
        .map_err(io::Error::other)?;
    let DnsConfig::HickoryDns(dns) = config.dns else {
        return Err(io::Error::other(
            "custom DNS configuration did not select hickory",
        ));
    };
    DnsResolver::hickory_resolver(dns, None, ConnectOpts::default()).await
}

fn loopback_any(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(_) => SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
        SocketAddr::V6(_) => SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0)),
    }
}

fn server_config_socket_addr(svr_cfg: &ServerConfig) -> io::Result<SocketAddr> {
    match svr_cfg.addr() {
        ServerAddr::SocketAddr(addr) => Ok(*addr),
        ServerAddr::DomainName(..) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ss server bind address must be a socket address",
        )),
    }
}

#[cfg_attr(test, allow(dead_code))]
struct MarkedTcpServerClient {
    context: Arc<ServiceContext>,
    method: CipherKind,
    peer_addr: SocketAddr,
    runtime: SlotRuntime,
    stream: ProxyServerStream<MonProxyStream<RatedStream<TokioTcpStream>>>,
    managed_sessions: Arc<ManagedSsSessions>,
    timeout: Option<Duration>,
    marker: Arc<dyn SplitMarker>,
}

#[cfg_attr(test, allow(dead_code))]
async fn timeout_fut<F, R>(duration: Option<Duration>, f: F) -> io::Result<R>
where
    F: std::future::Future<Output = io::Result<R>>,
{
    match duration {
        None => f.await,
        Some(d) => match tokio::time::timeout(d, f).await {
            Ok(result) => result,
            Err(_) => Err(io::ErrorKind::TimedOut.into()),
        },
    }
}

#[cfg_attr(test, allow(dead_code))]
impl MarkedTcpServerClient {
    async fn serve(mut self) -> io::Result<()> {
        let target_addr = match timeout_fut(self.timeout, self.stream.handshake()).await {
            Ok(a) => a,
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                tracing::debug!(
                    target: "nsp::ss",
                    peer = %self.peer_addr,
                    "ss tcp handshake ended before target address"
                );
                return Ok(());
            }
            Err(err) if err.kind() == io::ErrorKind::TimedOut => {
                tracing::debug!(
                    target: "nsp::ss",
                    peer = %self.peer_addr,
                    "ss tcp handshake timed out before target address"
                );
                return Ok(());
            }
            Err(err) => {
                tracing::warn!(
                    target: "nsp::ss",
                    peer = %self.peer_addr,
                    %err,
                    "ss tcp handshake failed"
                );
                return Ok(());
            }
        };

        if !self.managed_sessions.managed_authentication {
            let user = self.runtime.user_id.clone().map(|user| {
                let now = Instant::now();
                self.runtime
                    .activity
                    .record(&user, self.runtime.port, self.peer_addr.ip(), now);
                (user, now)
            });
            return self.relay(target_addr, user).await;
        }
        let key = self
            .stream
            .user_key()
            .ok_or_else(|| io::Error::other("missing authenticated user key"))?;
        let (sessions, registration) = {
            let users = self.managed_sessions.users.lock().await;
            let sessions = users
                .get(key)
                .cloned()
                .ok_or_else(|| io::Error::other("authenticated user access removed"))?;
            let registration = sessions.tasks.token();
            (sessions, registration)
        };
        let now = Instant::now();
        self.runtime.activity.record(
            sessions.user.name(),
            self.runtime.port,
            self.peer_addr.ip(),
            now,
        );
        let user = Some((sessions.user.name().to_owned(), now));
        let result = tokio::select! {
            biased;
            _ = sessions.cancel.cancelled() => Ok(()),
            result = self.relay(target_addr, user) => result,
        };
        drop(registration);
        result
    }

    /// `user` is the client's user and when the handshake recorded it.
    async fn relay(
        mut self,
        target_addr: Address,
        user: Option<(String, Instant)>,
    ) -> io::Result<()> {
        if self.context.check_outbound_blocked(&target_addr).await {
            tracing::warn!(
                target: "nsp::ss",
                peer = %self.peer_addr,
                outbound = %target_addr,
                "ss outbound blocked by ACL rules"
            );
            return Ok(());
        }

        let mut remote_stream = match timeout_fut(
            self.timeout,
            connect_ss_remote_with_marker(&self.context, &target_addr, self.marker.as_ref()),
        )
        .await
        {
            Ok(s) => s,
            Err(err) => {
                tracing::warn!(
                    target: "nsp::ss",
                    peer = %self.peer_addr,
                    outbound = %target_addr,
                    %err,
                    "ss outbound connect failed"
                );
                return Err(err);
            }
        };

        tracing::debug!(
            target: "nsp::ss",
            peer = %self.peer_addr,
            outbound = %target_addr,
            "ss tcp tunnel established"
        );

        let client = ActiveStream::new(&mut self.stream, &self.runtime, self.peer_addr.ip(), user);
        // A side that never closes after the other did would hold the
        // relay and both sockets forever.
        let mut client = HalfCloseIdle::new(client, HALF_CLOSED_IDLE_TIMEOUT);
        let mut remote = HalfCloseIdle::new(&mut remote_stream, HALF_CLOSED_IDLE_TIMEOUT);
        match copy_encrypted_bidirectional(self.method, &mut client, &mut remote).await {
            Ok((rn, wn)) => {
                tracing::trace!(
                    target: "nsp::ss",
                    peer = %self.peer_addr,
                    outbound = %target_addr,
                    l2r = rn,
                    r2l = wn,
                    "ss tcp tunnel closed"
                );
            }
            Err(err) => {
                tracing::trace!(
                    target: "nsp::ss",
                    peer = %self.peer_addr,
                    outbound = %target_addr,
                    %err,
                    "ss tcp tunnel closed with error"
                );
            }
        }

        Ok(())
    }
}

#[cfg_attr(test, allow(dead_code))]
async fn connect_ss_remote_with_marker(
    context: &ServiceContext,
    target_addr: &Address,
    marker: &dyn SplitMarker,
) -> io::Result<TokioTcpStream> {
    let addrs: Vec<SocketAddr> = match target_addr {
        Address::SocketAddress(addr) => vec![*addr],
        Address::DomainNameAddress(domain, port) => context
            .context_ref()
            .dns_resolve(domain, *port)
            .await?
            .collect(),
    };
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no addresses for {target_addr}"),
        ));
    }

    let mut last_err = None;
    for addr in addrs {
        match connect_ss_addr_with_marker(addr, marker).await {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("unknown connect failure")))
}

#[cfg_attr(test, allow(dead_code))]
async fn connect_ss_addr_with_marker(
    addr: SocketAddr,
    marker: &dyn SplitMarker,
) -> io::Result<TokioTcpStream> {
    let socket = match addr {
        SocketAddr::V4(..) => TcpSocket::new_v4()?,
        SocketAddr::V6(..) => TcpSocket::new_v6()?,
    };
    apply_ss_socket_mark_for_connect(&socket, addr.ip(), marker)?;
    socket.connect(addr).await
}

pub(crate) fn apply_ss_socket_mark_for_connect(
    socket: &TcpSocket,
    dst: IpAddr,
    marker: &dyn SplitMarker,
) -> io::Result<()> {
    let Some(mark) = marker.mark_for(dst) else {
        return Ok(());
    };
    match apply_so_mark(socket.as_fd(), mark) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            tracing::warn!(
                target: "nsp::ss",
                %dst,
                mark,
                error = %err,
                "SO_MARK denied; continuing without fwmark"
            );
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// Thin reimplementation of the single-server branch of
/// `shadowsocks_service::server::run`. We accept exactly one server
/// instance, pull the `ServerConfig` out of it (with `user_manager`
/// intact), and run TCP/UDP locally so nsp can apply split marking and
/// in-process rate limits on both relay paths.
///
/// Apart from `flow_stat()` capture and the marked TCP connect path,
/// the only deviation from a default `ServerBuilder` is the
/// `AcceptOpts.tcp.keepalive = Some(15s)` that upstream's `run`
/// applies when no explicit value is configured.
///
/// Returns the raw `io::Error` on failure so the caller can pattern
/// match on `ErrorKind::AddrInUse` (see
/// [`build_single_server_with_retry`]).
async fn build_single_server_with_marker(
    config: SsServiceConfig,
    marker: Arc<dyn SplitMarker>,
    limiter: Option<PortLimiter>,
    legacy_context: SharedContext,
    runtime: SlotRuntime,
) -> io::Result<(SlotFlowStat, MarkedServer)> {
    debug_assert_eq!(config.config_type, ConfigType::Server);
    let inst = config.server.into_iter().next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "ss service config has zero server instances",
        )
    })?;
    let svr_cfg = inst.config; // carries `ServerUserManager` when EIH is configured

    let mut accept_opts = AcceptOpts::default();
    accept_opts.tcp.keepalive = Some(SERVER_DEFAULT_KEEPALIVE);

    let dns_resolver = match runtime.dns_server {
        Some(server) => Some(Arc::new(custom_dns_resolver(server).await?)),
        None => None,
    };
    let mut context = ServiceContext::new();
    if let Some(resolver) = &dns_resolver {
        context.set_dns_resolver(resolver.clone());
    }
    let context = Arc::new(context);
    let flow_stat = context.flow_stat();
    let mode = svr_cfg.mode();
    let udp_relay_mark = marker.udp_relay_mark();
    let managed_sessions = Arc::new(ManagedSsSessions::from_config(&svr_cfg));

    let tcp = if mode.enable_tcp() {
        let mut tcp = MarkedTcpServer::new(
            context.clone(),
            svr_cfg.clone(),
            accept_opts.clone(),
            marker.clone(),
            limiter.clone(),
            managed_sessions.clone(),
            if svr_cfg.user_manager().is_none() {
                legacy_context
            } else {
                context.context()
            },
        )
        .await?;
        tcp.runtime = runtime.clone();
        Some(Box::new(tcp))
    } else {
        None
    };

    let parts = vec![flow_stat];
    let mut udp_flow = None;
    let udp = if mode.enable_udp() {
        let public_addr = server_config_socket_addr(&svr_cfg)?;
        let mut udp_svr_cfg = svr_cfg.clone();
        udp_svr_cfg.set_mode(Mode::UdpOnly);
        udp_svr_cfg.set_addr(loopback_any(public_addr));
        let mut builder = ServerBuilder::new(udp_svr_cfg.clone());
        if let Some(resolver) = &dns_resolver {
            builder.set_dns_resolver(resolver.clone());
        }
        builder.set_accept_opts(accept_opts.clone());
        let connect_opts = ConnectOpts {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            fwmark: udp_relay_mark,
            // The relay cannot pass "packet too big" back to the client, so
            // a datagram over the egress path MTU is fragmented by the
            // kernel instead of failing with EMSGSIZE.
            udp: UdpSocketOpts {
                allow_fragmentation: true,
                ..UdpSocketOpts::default()
            },
            ..ConnectOpts::default()
        };
        builder.set_connect_opts(connect_opts.clone());
        let udp_flow_stat = builder.flow_stat();
        let upstream = builder.build().await?;
        let upstream_addr = upstream
            .udp_server()
            .ok_or_else(|| io::Error::other("ss udp upstream missing"))?
            .local_addr()?;
        let mut proxy = MarkedUdpProxy::bind(
            public_addr,
            upstream_addr,
            accept_opts.clone(),
            limiter,
            managed_sessions.tasks.clone(),
        )
        .await?;
        proxy.runtime = runtime;
        let flow = Arc::new(std::sync::Mutex::new(UdpFlowStat {
            current: udp_flow_stat,
            retired_rx: 0,
            retired_tx: 0,
        }));
        udp_flow = Some(flow.clone());
        let (updates, receiver) = mpsc::channel(1);
        *managed_sessions.udp_updates.lock().await = Some(updates);
        Some(Box::new(MarkedUdpServer {
            upstream,
            proxy,
            config: udp_svr_cfg,
            accept_opts,
            connect_opts,
            dns_resolver,
            updates: receiver,
            flow,
        }))
    } else {
        None
    };

    Ok((
        SlotFlowStat {
            parts,
            udp: udp_flow,
        },
        MarkedServer {
            managed_sessions,
            tcp,
            udp,
        },
    ))
}

/// Bind retry shell over the marked single-server builder. Only retries
/// on `EADDRINUSE`; any other build error is surfaced immediately. The
/// retry budget ([`REBIND_RETRY_ATTEMPTS`] × [`REBIND_RETRY_BACKOFF`]) is
/// sized to ride out the post-cancel listener drop race documented at
/// the top of this file.
///
/// `ServerConfig` is `Clone` (the `ServerUserManager` lives behind an
/// `Arc` internally) so a fresh `SsServiceConfig` can be assembled
/// per attempt without rebuilding the user manager.
#[cfg(not(test))]
async fn build_single_server_with_retry(
    config: SsServiceConfig,
    marker: Arc<dyn SplitMarker>,
    limiter: Option<PortLimiter>,
    legacy_context: SharedContext,
    runtime: SlotRuntime,
) -> Result<(SlotFlowStat, MarkedServer), SsError> {
    let svr_cfg = config
        .server
        .into_iter()
        .next()
        .ok_or_else(|| SsError::Config("ss service config has zero server instances".to_owned()))?
        .config;
    let bind_addr = svr_cfg.addr().to_string();

    let mut last_err: Option<std::io::Error> = None;
    for attempt in 0..REBIND_RETRY_ATTEMPTS {
        let mut attempt_cfg = SsServiceConfig::new(ConfigType::Server);
        attempt_cfg
            .server
            .push(ServerInstanceConfig::with_server_config(svr_cfg.clone()));
        match build_single_server_with_marker(
            attempt_cfg,
            marker.clone(),
            limiter.clone(),
            legacy_context.clone(),
            runtime.clone(),
        )
        .await
        {
            Ok(pair) => {
                if attempt > 0 {
                    tracing::info!(
                        target: "nsp::ss",
                        attempts = attempt + 1,
                        bind_addr,
                        "ss rebind succeeded after retry"
                    );
                }
                return Ok(pair);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
                tracing::debug!(
                    target: "nsp::ss",
                    attempt,
                    bind_addr,
                    error = %err,
                    "ss rebind hit EADDRINUSE; the previous listener has not released the port yet"
                );
                last_err = Some(err);
                tokio::time::sleep(REBIND_RETRY_BACKOFF).await;
            }
            Err(err) => {
                return Err(SsError::Config(format!("build ss server: {err}")));
            }
        }
    }
    let err = last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::AddrInUse, "rebind retries exhausted")
    });
    Err(SsError::Config(format!(
        "build ss server: {err} (after {REBIND_RETRY_ATTEMPTS} EADDRINUSE retries at {bind_addr})"
    )))
}

/// Read the live FlowStat, advance the watermark, and — when exactly
/// one user is active — attribute the delta to that user and port via
/// the SS prom counter and the `ss_user_traffic_samples` table. The
/// watermark advances unconditionally so a transient multi-user period
/// does not produce one giant attribution when the set collapses back
/// to a single user.
async fn flush_ss_traffic(inner: &Arc<Inner>) {
    let attributions = {
        let mut s = inner.state.write().await;
        let mut attributions = Vec::new();
        for (&port, slot) in &mut s.slots {
            debug_assert_eq!(port, slot.port);
            let raw_rx = slot.flow_stat.rx();
            let raw_tx = slot.flow_stat.tx();
            let delta_rx = raw_rx.saturating_sub(slot.last_rx);
            let delta_tx = raw_tx.saturating_sub(slot.last_tx);
            slot.last_rx = raw_rx;
            slot.last_tx = raw_tx;
            if delta_rx == 0 && delta_tx == 0 {
                continue;
            }
            // Keep conservative attribution: multi-user slots share one FlowStat, so drop rather than guess.
            if slot.users.len() != 1 {
                tracing::debug!(
                    target: "nsp::ss",
                    port,
                    delta_rx,
                    delta_tx,
                    "dropping ss traffic delta: not exactly one active user (no per-user attribution from upstream FlowStat)"
                );
                continue;
            }
            attributions.push((port, slot.users[0].clone(), delta_rx, delta_tx));
        }
        attributions
    };
    if attributions.is_empty() {
        return;
    }
    // Bump per-user prom counters first so a slow DB write does not
    // delay metric visibility on /metrics. The flusher emits directly
    // (instead of routing through `ByteObserver`) because no
    // per-connection counter buffer exists here — the global FlowStat
    // is the only source.
    let now = chrono::Utc::now().timestamp();
    let repo = SsTrafficRepo::new(&inner.db);
    for (port, user, delta_rx, delta_tx) in attributions {
        if delta_rx > 0 {
            emit_ss_traffic_counter(METRIC_SS_RX_BYTES, user.user_name.as_ref(), port, delta_rx);
        }
        if delta_tx > 0 {
            emit_ss_traffic_counter(METRIC_SS_TX_BYTES, user.user_name.as_ref(), port, delta_tx);
        }
        if let Some(metrics) = &inner.outline_metrics {
            metrics.record(&user.user_name, delta_rx, delta_tx);
        }
        if let Err(err) = repo.record(&user.user_id, delta_rx, delta_tx, now).await {
            tracing::warn!(
                target: "nsp::ss",
                user_id = %user.user_id,
                error = %err,
                "ss traffic record failed"
            );
        }
    }
}

fn emit_ss_traffic_counter(metric: &'static str, user_name: &str, port: u16, value: u64) {
    let labels = [("user", user_name.to_owned()), ("port", port.to_string())];
    metrics::counter!(metric, &labels).increment(value);
}

fn build_service_config(
    bind: IpAddr,
    port: u16,
    method: CipherKind,
    auth: &SlotAuth,
) -> Result<SsServiceConfig, SsError> {
    let addr = SocketAddr::new(bind, port);
    let mut sc = match auth {
        SlotAuth::Eih { server_psk, .. } => ServerConfig::new(addr, B64.encode(server_psk), method),
        SlotAuth::Legacy {
            method, password, ..
        } => ServerConfig::new(addr, password, *method),
    }
    .map_err(|e| SsError::Config(format!("server config: {e}")))?;
    if let SlotAuth::Eih { users, .. } = auth {
        let mut mgr = ServerUserManager::new();
        for (name, psk) in users {
            mgr.add_user(ServerUser::new(name.clone(), psk.to_vec()));
        }
        sc.set_user_manager(mgr);
    }
    let inst = ServerInstanceConfig::with_server_config(sc);
    let mut cfg = SsServiceConfig::new(ConfigType::Server);
    cfg.server.push(inst);
    Ok(cfg)
}

fn legacy_method(method: &str) -> Result<CipherKind, SsError> {
    if !matches!(
        method,
        "chacha20-ietf-poly1305" | "aes-128-gcm" | "aes-256-gcm"
    ) {
        return Err(SsError::Invalid("unsupported legacy SS method".into()));
    }
    method
        .parse()
        .map_err(|_| SsError::Config("legacy SS cipher unavailable".into()))
}

fn psk_array(slice: &[u8], label: &str) -> Result<[u8; PSK_LEN], SsError> {
    slice.try_into().map_err(|_| {
        SsError::Config(format!(
            "{label} PSK has wrong length: {} bytes, expected {PSK_LEN}",
            slice.len()
        ))
    })
}

pub fn validate_port_bind(bind: IpAddr, port: u16) -> std::io::Result<()> {
    let addr = SocketAddr::new(bind, port);
    let tcp = std::net::TcpListener::bind(addr)?;
    let udp = std::net::UdpSocket::bind(addr)?;
    drop(udp);
    drop(tcp);
    Ok(())
}

fn probe_port_bindable(bind: IpAddr, port: u16) -> Availability {
    // A best-effort TCP+UDP bind: the port may still be bound in a few places
    // we don't see (e.g. another process after this probe). Good enough for a
    // status surface that caches the result briefly.
    match validate_port_bind(bind, port) {
        Ok(_) => Availability {
            available: true,
            reason: None,
        },
        Err(e) => Availability {
            available: false,
            reason: Some(format!("listen port {port} unavailable: {e}")),
        },
    }
}

fn validate_name(name: &str) -> Result<(), SsError> {
    // `[a-zA-Z0-9_-]{1,32}`.
    if name.is_empty() || name.len() > 32 {
        return Err(SsError::Invalid(format!(
            "user name length out of range: {}",
            name.len()
        )));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(SsError::Invalid(
            "user name must match [a-zA-Z0-9_-]".to_owned(),
        ));
    }
    Ok(())
}

fn resolve_ingress_devs(configured: &[String], wan_interface: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let source = if configured.is_empty() {
        match wan_interface.and_then(trim_non_empty) {
            Some(wan) => vec![wan.to_owned()],
            None => detected_default_route_interface()
                .and_then(|dev| trim_non_empty(&dev).map(str::to_owned))
                .into_iter()
                .collect(),
        }
    } else {
        configured.to_owned()
    };

    for dev in source {
        let Some(dev) = trim_non_empty(&dev) else {
            continue;
        };
        if seen.insert(dev.to_owned()) {
            out.push(dev.to_owned());
        }
    }
    out
}

fn detected_default_route_interface() -> Option<String> {
    #[cfg(test)]
    {
        if let Some(dev) = default_route_interface_override().lock().unwrap().clone() {
            return dev;
        }
    }
    detect_default_route_interface()
}

fn trim_non_empty(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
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

#[async_trait]
impl ReconcileTarget for SsDriver {
    fn name(&self) -> &'static str {
        "ss"
    }

    /// Route reconciler ticks through the apply loop instead of
    /// touching the swap path directly. The apply loop is the sole
    /// writer to the running SS user set once the driver is up, so a
    /// stale reconciler snapshot can no longer race a fresh admin
    /// mutation and resurrect rotated / removed PSKs.
    async fn sync_from_db(&self) -> std::result::Result<(), String> {
        SsDriver::sync_from_db(self)
            .await
            .map_err(|e| e.to_string())
    }
}

#[async_trait]
impl Driver for SsDriver {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Shadowsocks
    }

    async fn spawn(&self) -> CoreResult<()> {
        self.start().await.map_err(|e| match e {
            SsError::Core(c) => c,
            other => nsp_core::CoreError::Internal(other.to_string()),
        })
    }

    async fn status(&self) -> CoreResult<DriverStatus> {
        let snap = SsDriver::status(self).await;
        Ok(DriverStatus {
            protocol: ProtocolKind::Shadowsocks,
            running: snap.running,
            listen_port: Some(snap.listen_port),
            active_clients: snap.users,
        })
    }

    async fn shutdown(&self) -> CoreResult<()> {
        self.stop().await.map_err(|e| match e {
            SsError::Core(c) => c,
            other => nsp_core::CoreError::Internal(other.to_string()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use nsp_netctl::{
        DesiredClass, Direction, FilterSpec, NetctlError, OwnerRanges, ReconcileReport,
        Result as NetctlResult, TcManager, TcOwner,
    };
    use std::collections::BTreeMap;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::{Duration, Instant};

    #[derive(Default)]
    struct SpawnServerMock {
        calls_by_port: BTreeMap<u16, usize>,
        failures_by_port: BTreeMap<u16, usize>,
    }

    fn port_users(slots: Vec<SsSlotSnapshot>) -> Vec<(u16, Vec<String>)> {
        slots
            .into_iter()
            .map(|slot| (slot.port, slot.users))
            .collect()
    }

    #[test]
    fn client_activity_tracks_users_ports_and_prunes() {
        let activity = ClientActivity::default();
        let now = Instant::now();
        let ip = "198.51.100.1".parse().unwrap();
        activity.record("alice", 14001, ip, now - Duration::from_secs(301));
        activity.record("bob", 14002, ip, now - Duration::from_secs(119));
        activity.record("bob", 14002, ip, now);
        let active = activity.snapshot(Duration::from_secs(120));
        assert_eq!(active.len(), 1);
        assert_eq!(
            (&active[0].0, active[0].1, active[0].2),
            (&"bob".to_owned(), 14002, ip)
        );
        assert_eq!(activity.snapshot(Duration::from_secs(600)).len(), 1);
    }

    #[tokio::test]
    async fn custom_dns_resolver_uses_configured_server() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let method = "chacha20-ietf-poly1305".parse().unwrap();
        let cfg = build_service_config(
            "127.0.0.1".parse().unwrap(),
            0,
            method,
            &SlotAuth::Legacy {
                method,
                user_id: "alice".into(),
                password: "test-password".into(),
            },
        )
        .unwrap();
        let (_, server) = build_single_server_with_marker(
            cfg,
            Arc::new(NoopMarker),
            None,
            Context::new_shared(ServerType::Server),
            SlotRuntime {
                dns_server: Some(addr),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let context = server.tcp.as_ref().unwrap().context.clone();
        assert!(std::ptr::eq(
            context.dns_resolver(),
            server
                .udp
                .as_ref()
                .unwrap()
                .dns_resolver
                .as_ref()
                .unwrap()
                .as_ref()
        ));
        let query = tokio::spawn(async move {
            context
                .dns_resolver()
                .resolve("outline.example.com", 443)
                .await
                .map(|r| r.collect::<Vec<_>>())
        });
        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 12);
        assert!(buf[..n].windows(7).any(|w| w == b"outline"));
        query.abort();
    }

    #[tokio::test]
    async fn legacy_tcp_activity_and_flow_directions() {
        use shadowsocks_service::shadowsocks::relay::tcprelay::ProxyClientStream;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let activity = ClientActivity::default();
        let method = "chacha20-ietf-poly1305".parse().unwrap();
        let cfg = build_service_config(
            "127.0.0.1".parse().unwrap(),
            0,
            method,
            &SlotAuth::Legacy {
                method,
                user_id: "alice".into(),
                password: "test-password".into(),
            },
        )
        .unwrap();
        let (flow, server) = build_single_server_with_marker(
            cfg,
            Arc::new(NoopMarker),
            None,
            Context::new_shared(ServerType::Server),
            SlotRuntime {
                activity: activity.clone(),
                user_id: Some("alice".into()),
                port: 14519,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let addr = server.tcp.as_ref().unwrap().listener.local_addr().unwrap();
        let sessions = server.managed_sessions.clone();
        let server_task = tokio::spawn(server.run());
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let target_task = tokio::spawn(async move {
            let (mut stream, _) = target.accept().await.unwrap();
            let mut upload = [0; 4096];
            stream.read_exact(&mut upload).await.unwrap();
            assert_eq!(upload, [7; 4096]);
            stream.write_all(&[9; 128]).await.unwrap();
        });
        let config = ServerConfig::new(addr, "test-password", method).unwrap();
        let mut client = ProxyClientStream::connect(
            Context::new_shared(ServerType::Local),
            &config,
            target_addr,
        )
        .await
        .unwrap();
        client.write_all(&[7; 4096]).await.unwrap();
        let mut download = [0; 128];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut download))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(download, [9; 128]);
        assert!(flow.rx() >= 4096 && flow.tx() >= 128 && flow.rx() > flow.tx());
        let active = activity.snapshot(Duration::from_secs(120));
        assert_eq!(active.len(), 1);
        assert_eq!(
            (&active[0].0, active[0].1, active[0].2),
            (&"alice".to_owned(), 14519, "127.0.0.1".parse().unwrap())
        );
        target_task.await.unwrap();
        server_task.abort();
        let _ = server_task.await;
        sessions.cancel.cancel();
        sessions.tasks.close();
        sessions.tasks.wait().await;
    }

    #[tokio::test]
    async fn tcp_data_after_the_handshake_keeps_the_client_active() {
        use shadowsocks_service::shadowsocks::relay::tcprelay::ProxyClientStream;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let activity = ClientActivity::default();
        let method = "chacha20-ietf-poly1305".parse().unwrap();
        let cfg = build_service_config(
            "127.0.0.1".parse().unwrap(),
            0,
            method,
            &SlotAuth::Legacy {
                method,
                user_id: "alice".into(),
                password: "test-password".into(),
            },
        )
        .unwrap();
        let (_flow, server) = build_single_server_with_marker(
            cfg,
            Arc::new(NoopMarker),
            None,
            Context::new_shared(ServerType::Server),
            SlotRuntime {
                activity: activity.clone(),
                activity_refresh: Duration::ZERO,
                user_id: Some("alice".into()),
                port: 14519,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let addr = server.tcp.as_ref().unwrap().listener.local_addr().unwrap();
        let sessions = server.managed_sessions.clone();
        let server_task = tokio::spawn(server.run());
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let (more_tx, more_rx) = tokio::sync::oneshot::channel::<()>();
        let target_task = tokio::spawn(async move {
            let (mut stream, _) = target.accept().await.unwrap();
            let mut request = [0; 16];
            stream.read_exact(&mut request).await.unwrap();
            stream.write_all(&[9; 128]).await.unwrap();
            more_rx.await.unwrap();
            stream.write_all(&[9; 128]).await.unwrap();
        });
        let config = ServerConfig::new(addr, "test-password", method).unwrap();
        let mut client = ProxyClientStream::connect(
            Context::new_shared(ServerType::Local),
            &config,
            target_addr,
        )
        .await
        .unwrap();
        client.write_all(&[7; 16]).await.unwrap();
        let mut download = [0; 128];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut download))
            .await
            .unwrap()
            .unwrap();

        // The handshake's activity has aged out; the connection keeps
        // downloading without a new handshake.
        activity.0.lock().unwrap().clear();
        more_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut download))
            .await
            .unwrap()
            .unwrap();
        let active = activity.snapshot(Duration::from_secs(120));
        assert_eq!(
            active
                .iter()
                .map(|(user, port, ip, _)| (user.as_str(), *port, *ip))
                .collect::<Vec<_>>(),
            vec![("alice", 14519, "127.0.0.1".parse().unwrap())]
        );
        target_task.await.unwrap();
        server_task.abort();
        let _ = server_task.await;
        sessions.cancel.cancel();
        sessions.tasks.close();
        sessions.tasks.wait().await;
    }

    #[tokio::test]
    async fn download_only_udp_records_activity_without_shaping_upload() {
        let activity = ClientActivity::default();
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut proxy = MarkedUdpProxy::bind(
            "127.0.0.1:0".parse().unwrap(),
            upstream.local_addr().unwrap(),
            AcceptOpts::default(),
            Some(PortLimiter::new(1)),
            tokio_util::task::TaskTracker::new(),
        )
        .await
        .unwrap();
        let addr = proxy.listener.local_addr().unwrap();
        proxy.runtime = SlotRuntime {
            activity: activity.clone(),
            user_id: Some("alice".into()),
            port: 14519,
            limit_upload: false,
            ..Default::default()
        };
        let task = tokio::spawn(proxy.run());
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(&[7; 8192], addr).await.unwrap();
        let mut buf = [0; 8192];
        let (n, peer) = tokio::time::timeout(Duration::from_secs(1), upstream.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 8192);
        assert_eq!(buf, [7; 8192]);
        assert_eq!(activity.snapshot(Duration::from_secs(120)).len(), 1);
        upstream.send_to(&[9; 8192], peer).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), client.recv_from(&mut buf))
                .await
                .is_err()
        );
        task.abort();
        let _ = task.await;
    }

    #[test]
    fn download_only_tc_has_only_egress_filters() {
        let classes = build_ss_tc_desired_set_for_rates(
            &["eth0".into(), "eth1".into()],
            &mut SsClassIdAllocator::default(),
            [tc_slot(14519, 2000, true), tc_slot(14520, 8000, true)],
            false,
            None,
        )
        .unwrap();
        assert_eq!(classes.len(), 4);
        assert!(classes
            .iter()
            .all(|class| class.direction == Direction::Egress
                && class.class_dev == "eth0"
                && class.redirect_from.is_none()
                && matches!(
                    class.filter,
                    FilterSpec::TcpSrcPort(_) | FilterSpec::UdpSrcPort(_)
                )));
    }

    fn tc_slot(port: u16, rate_kbps: u32, udp_enabled: bool) -> SsTcSlotRate {
        SsTcSlotRate {
            port,
            rate_kbps,
            udp_enabled,
        }
    }

    #[derive(Default)]
    struct ProbeTcManager {
        availability: Mutex<BTreeMap<String, bool>>,
        probe_errors: Mutex<BTreeMap<String, String>>,
        apply_error: Mutex<Option<String>>,
        remove_owner_error: Mutex<Option<String>>,
        probes: Mutex<Vec<String>>,
        applies: Mutex<Vec<(TcOwner, Vec<DesiredClass>)>>,
        apply_notify: Notify,
        remove_owners: Mutex<Vec<TcOwner>>,
    }

    impl ProbeTcManager {
        fn set_available(&self, dev: &str, available: bool) {
            self.availability
                .lock()
                .unwrap()
                .insert(dev.to_owned(), available);
        }

        fn set_probe_error(&self, dev: &str, error: &str) {
            self.probe_errors
                .lock()
                .unwrap()
                .insert(dev.to_owned(), error.to_owned());
        }

        fn set_apply_error(&self, error: &str) {
            *self.apply_error.lock().unwrap() = Some(error.to_owned());
        }

        fn set_remove_owner_error(&self, error: &str) {
            *self.remove_owner_error.lock().unwrap() = Some(error.to_owned());
        }

        fn probes(&self) -> Vec<String> {
            self.probes.lock().unwrap().clone()
        }

        fn applies(&self) -> Vec<(TcOwner, Vec<DesiredClass>)> {
            self.applies.lock().unwrap().clone()
        }

        fn remove_owners(&self) -> Vec<TcOwner> {
            self.remove_owners.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl TcManager for ProbeTcManager {
        fn owner_ranges(owner: TcOwner) -> OwnerRanges
        where
            Self: Sized,
        {
            owner.ranges()
        }

        async fn apply(&self, owner: TcOwner, desired: Vec<DesiredClass>) -> NetctlResult<()> {
            if let Some(error) = self.apply_error.lock().unwrap().clone() {
                return Err(NetctlError::Backend(error));
            }
            self.applies.lock().unwrap().push((owner, desired));
            self.apply_notify.notify_one();
            Ok(())
        }

        async fn ensure_dev_root(&self, dev: &str) -> NetctlResult<bool> {
            self.probes.lock().unwrap().push(dev.to_owned());
            if let Some(error) = self.probe_errors.lock().unwrap().get(dev).cloned() {
                return Err(NetctlError::Backend(error));
            }
            Ok(self
                .availability
                .lock()
                .unwrap()
                .get(dev)
                .copied()
                .unwrap_or(false))
        }

        async fn reconcile(&self) -> NetctlResult<ReconcileReport> {
            Ok(ReconcileReport::default())
        }

        async fn remove_owner(&self, owner: TcOwner) -> NetctlResult<()> {
            self.remove_owners.lock().unwrap().push(owner);
            if let Some(error) = self.remove_owner_error.lock().unwrap().clone() {
                return Err(NetctlError::Backend(error));
            }
            Ok(())
        }
    }

    fn spawn_server_mock() -> &'static Mutex<SpawnServerMock> {
        static MOCK: OnceLock<Mutex<SpawnServerMock>> = OnceLock::new();
        MOCK.get_or_init(|| Mutex::new(SpawnServerMock::default()))
    }

    fn spawn_server_mock_lock() -> &'static tokio::sync::Mutex<()> {
        static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    fn default_route_override_lock() -> &'static tokio::sync::Mutex<()> {
        static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    struct DefaultRouteOverrideGuard;

    impl Drop for DefaultRouteOverrideGuard {
        fn drop(&mut self) {
            *default_route_interface_override().lock().unwrap() = None;
        }
    }

    fn install_default_route_interface_override(dev: Option<&str>) -> DefaultRouteOverrideGuard {
        *default_route_interface_override().lock().unwrap() = Some(dev.map(str::to_owned));
        DefaultRouteOverrideGuard
    }

    fn reset_spawn_server_mock() {
        *spawn_server_mock().lock().unwrap() = SpawnServerMock::default();
    }

    fn fail_next_spawn_for_port(port: u16) {
        spawn_server_mock()
            .lock()
            .unwrap()
            .failures_by_port
            .insert(port, 1);
    }

    fn spawn_call_count(port: u16) -> usize {
        spawn_server_mock()
            .lock()
            .unwrap()
            .calls_by_port
            .get(&port)
            .copied()
            .unwrap_or_default()
    }

    pub(super) async fn spawn_server_from_config(
        config: SsServiceConfig,
        _limiter: Option<PortLimiter>,
    ) -> Result<SpawnedServer, SsError> {
        let inst = config.server.first().ok_or_else(|| {
            SsError::Config("ss service config has zero server instances".to_owned())
        })?;
        if config.server.len() != 1 {
            return Err(SsError::Config(format!(
                "ss service config has {} server instances, expected 1",
                config.server.len()
            )));
        }
        let port = inst.config.addr().port();
        {
            let mut mock = spawn_server_mock().lock().unwrap();
            *mock.calls_by_port.entry(port).or_default() += 1;
            if let Some(remaining) = mock.failures_by_port.get_mut(&port) {
                if *remaining > 0 {
                    *remaining -= 1;
                    if *remaining == 0 {
                        mock.failures_by_port.remove(&port);
                    }
                    return Err(SsError::Config(format!(
                        "mock ss spawn failure on port {port}"
                    )));
                }
            }
        }

        let cancel = CancellationToken::new();
        let child = cancel.clone();
        let task = tokio::spawn(async move {
            child.cancelled().await;
            Ok(())
        });
        Ok(SpawnedServer {
            managed_sessions: Arc::new(ManagedSsSessions::from_config(&inst.config)),
            flow_stat: SlotFlowStat::single(Arc::new(FlowStat::new())),
            task,
            cancel,
        })
    }

    async fn wait_until_bindable(addr: SocketAddr, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            if validate_port_bind(addr.ip(), addr.port()).is_ok() {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {addr} to become bindable"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn rated_server_cancel_drops_bound_child_futures() {
        let addr = loop {
            let addr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), {
                let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                    .expect("reserve tcp port");
                let port = listener.local_addr().expect("reserved addr").port();
                drop(listener);
                port
            });
            if validate_port_bind(addr.ip(), addr.port()).is_ok() {
                break addr;
            }
        };
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let cancel = CancellationToken::new();
        let server: RatedServerFuture = Box::pin(async move {
            let tcp = std::net::TcpListener::bind(addr)?;
            let udp = std::net::UdpSocket::bind(addr)?;
            let _ = ready_tx.send(());
            std::future::pending::<()>().await;
            drop((tcp, udp));
            Ok(())
        });
        let child_cancel = cancel.clone();
        let task =
            tokio::spawn(async move { run_rated_server_futures(server, None, child_cancel).await });

        tokio::time::timeout(Duration::from_secs(1), ready_rx)
            .await
            .expect("server future bound port")
            .expect("server future stayed alive");
        assert!(
            validate_port_bind(addr.ip(), addr.port()).is_err(),
            "test server should hold {addr} before cancellation"
        );

        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("rated server task stopped")
            .expect("rated server task joined")
            .expect("rated server task result");
        wait_until_bindable(addr, Duration::from_millis(100)).await;
    }

    #[tokio::test]
    async fn udp_proxy_isolates_closed_peer_channel() {
        let any = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
        let listener = Arc::new(
            SsUdpSocket::listen_with_opts(&any, AcceptOpts::default())
                .await
                .expect("bind proxy listener"),
        );
        let proxy_addr = listener.local_addr().expect("proxy addr");
        let upstream = tokio::net::UdpSocket::bind(any)
            .await
            .expect("bind upstream");
        let upstream_addr = upstream.local_addr().expect("upstream addr");
        let closed_peer = tokio::net::UdpSocket::bind(any)
            .await
            .expect("bind closed peer");
        let closed_peer_addr = closed_peer.local_addr().expect("closed peer addr");
        let healthy_peer = tokio::net::UdpSocket::bind(any)
            .await
            .expect("bind healthy peer");

        let (tx, rx) = mpsc::channel::<Vec<u8>>(1);
        drop(rx);
        let mut proxy = MarkedUdpProxy {
            runtime: SlotRuntime::default(),
            listener,
            upstream_addr,
            limiter: None,
            associations: HashMap::new(),
            tasks: tokio_util::task::TaskTracker::new(),
        };
        proxy.associations.insert(
            closed_peer_addr,
            MarkedUdpProxyAssociationEntry {
                last_seen: Instant::now(),
                assoc: MarkedUdpProxyAssociation {
                    handle: tokio::spawn(async { std::future::pending::<()>().await }),
                    tx,
                },
            },
        );
        let proxy_task = tokio::spawn(proxy.run());

        closed_peer
            .send_to(b"drop", proxy_addr)
            .await
            .expect("send to closed association");
        tokio::time::sleep(Duration::from_millis(20)).await;

        healthy_peer
            .send_to(b"ok", proxy_addr)
            .await
            .expect("send healthy packet");
        let mut buffer = [0u8; 32];
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), upstream.recv_from(&mut buffer))
            .await
            .expect("healthy packet reached upstream")
            .expect("recv healthy packet");
        assert_eq!(&buffer[..n], b"ok");

        closed_peer
            .send_to(b"rebuilt", proxy_addr)
            .await
            .expect("send rebuilt packet");
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), upstream.recv_from(&mut buffer))
            .await
            .expect("rebuilt peer packet reached upstream")
            .expect("recv rebuilt packet");
        assert_eq!(&buffer[..n], b"rebuilt");
        proxy_task.abort();
        let _ = proxy_task.await;
    }

    #[tokio::test]
    async fn udp_proxy_caps_associations_and_stays_available() {
        let any = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
        let listener = Arc::new(
            SsUdpSocket::listen_with_opts(&any, AcceptOpts::default())
                .await
                .expect("bind proxy listener"),
        );
        let upstream = tokio::net::UdpSocket::bind(any)
            .await
            .expect("bind upstream");
        let upstream_addr = upstream.local_addr().expect("upstream addr");
        let known_peer = tokio::net::UdpSocket::bind(any)
            .await
            .expect("bind known peer");
        let known_peer_addr = known_peer.local_addr().expect("known peer addr");
        let mut proxy = MarkedUdpProxy {
            runtime: SlotRuntime::default(),
            listener,
            upstream_addr,
            limiter: None,
            associations: HashMap::new(),
            tasks: tokio_util::task::TaskTracker::new(),
        };

        for i in 0..(MAX_UDP_PROXY_ASSOCIATIONS + 8) {
            let peer = tokio::net::UdpSocket::bind(any)
                .await
                .expect("bind flood peer");
            proxy
                .send_to_upstream(peer.local_addr().expect("flood peer addr"), vec![i as u8])
                .await
                .expect("send flood packet");
        }

        assert_eq!(proxy.associations.len(), MAX_UDP_PROXY_ASSOCIATIONS);

        proxy
            .send_to_upstream(known_peer_addr, b"known-after-flood".to_vec())
            .await
            .expect("send known peer after flood");

        let mut buffer = [0u8; 64];
        let upstream_peer_addr = recv_udp_payload(
            &upstream,
            &mut buffer,
            b"known-after-flood",
            Duration::from_secs(1),
        )
        .await;
        upstream
            .send_to(b"known-ok", upstream_peer_addr)
            .await
            .expect("send upstream response");
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(1), known_peer.recv_from(&mut buffer))
                .await
                .expect("known peer received response")
                .expect("recv known peer response");

        assert_eq!(&buffer[..n], b"known-ok");
        assert_eq!(proxy.associations.len(), MAX_UDP_PROXY_ASSOCIATIONS);
    }

    async fn recv_udp_payload(
        socket: &tokio::net::UdpSocket,
        buffer: &mut [u8],
        expected: &[u8],
        timeout: Duration,
    ) -> SocketAddr {
        tokio::time::timeout(timeout, async {
            loop {
                let (n, addr) = socket.recv_from(buffer).await.expect("recv udp packet");
                if &buffer[..n] == expected {
                    break addr;
                }
            }
        })
        .await
        .expect("expected udp payload")
    }

    async fn start_probe_driver(config: SsDriverConfig) -> (SsDriver, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let pool = nsp_db::open(&dir.path().join("test.db"))
            .await
            .expect("open db");
        let driver = SsDriver::new(config, pool, Arc::new(MasterKey::disabled()));
        driver.start().await.expect("start driver");
        (driver, dir)
    }

    #[tokio::test]
    async fn relay_mark_watcher_rebuilds_slot_on_mark_change() {
        struct WatchedMarker(tokio::sync::watch::Sender<Option<u32>>);
        impl SplitMarker for WatchedMarker {
            fn mark_for(&self, _: IpAddr) -> Option<u32> {
                None
            }
            fn udp_relay_mark(&self) -> Option<u32> {
                *self.0.borrow()
            }
            fn subscribe_udp_mode_changes(
                &self,
            ) -> Option<tokio::sync::watch::Receiver<Option<u32>>> {
                Some(self.0.subscribe())
            }
        }
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let dir = tempfile::tempdir().unwrap();
        let db = nsp_db::open(&dir.path().join("test.db")).await.unwrap();
        let (tx, _) = tokio::sync::watch::channel(Some(0x102));
        let marker = Arc::new(WatchedMarker(tx));
        let driver = SsDriver::with_marker(
            probe_config(Arc::new(ProbeTcManager::default())),
            db,
            Arc::new(MasterKey::disabled()),
            marker.clone(),
        );
        driver.start().await.unwrap();
        let calls = spawn_call_count(4500);
        marker.0.send_replace(Some(0x302));
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if driver.inner.state.read().await.slots[&4500]
                    .applied
                    .udp_relay_mark
                    == Some(0x302)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(spawn_call_count(4500), calls + 1);
        assert!(driver.status().await.udp_enabled);
        driver.stop().await.unwrap();
    }

    #[tokio::test]
    async fn legacy_slots_and_idempotent_batches() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let (driver, _dir) = start_probe_driver(
            probe_config(Arc::new(ProbeTcManager::default())).with_port_range(PortRange {
                low: 10000,
                high: 19999,
            }),
        )
        .await;
        let mut specs = vec![LegacyUserSpec {
            user_id: "legacy".into(),
            name: "legacy".into(),
            port: 11001,
            method: "chacha20-ietf-poly1305".into(),
            password: SecretString::from("0123456789abcdef0123456789abcdef"),
            rate_kbps: 0,
            expires_at: None,
        }];
        driver.add_user("modern", None).await.unwrap();
        let mut other = specs[0].clone();
        other.user_id = "other".into();
        other.name = "other".into();
        other.port = 11002;
        specs.push(other);
        driver.apply_legacy_users(&specs).await.unwrap();
        let calls = spawn_call_count(11001);
        let other_calls = spawn_call_count(11002);

        driver.apply_legacy_users(&specs).await.unwrap();
        assert_eq!(spawn_call_count(11001), calls);
        let state = driver.inner.state.read().await;
        let slot = &state.slots[&11001];
        let cfg = build_service_config(
            slot.applied.bind,
            11001,
            driver.inner.method,
            &slot.applied.auth,
        )
        .unwrap();
        assert!(cfg.server[0].config.user_manager().is_none());
        drop(state);
        driver.revoke_managed_sessions("legacy").await.unwrap();
        assert!(driver.rotate_user("legacy").await.is_err());
        let row = SsRepo::new(&driver.inner.db)
            .get_user("legacy")
            .await
            .unwrap()
            .unwrap();
        let dk = driver.inner.master_key.data_key();
        let listen = driver.inner.listen.read().await.clone();
        let mut duplicate = row.clone();
        duplicate.id = "other".into();
        assert!(build_desired_slots(
            vec![row.clone(), duplicate],
            &dk,
            &listen,
            [0; PSK_LEN],
            None
        )
        .is_err());
        let mut missing_port = row.clone();
        missing_port.port = None;
        assert!(build_desired_slots(vec![missing_port], &dk, &listen, [0; PSK_LEN], None).is_err());
        specs[0].password = SecretString::from("changed");
        driver.apply_legacy_users(&specs).await.unwrap();
        assert_eq!(spawn_call_count(11001), calls + 1);
        assert_eq!(spawn_call_count(11002), other_calls);
        sqlx::query("UPDATE users SET ss_enabled=0 WHERE id='legacy'")
            .execute(&driver.inner.db)
            .await
            .unwrap();
        driver
            .remove_users(&["legacy".into(), "absent".into()])
            .await
            .unwrap();
        driver.remove_users(&["legacy".into()]).await.unwrap();
        assert!(nsp_db::UsersRepo::new(&driver.inner.db)
            .get("legacy")
            .await
            .unwrap()
            .is_none());
        driver.stop().await.unwrap();
    }

    fn eih_users(slot: &AppliedSlotState) -> &[(String, [u8; PSK_LEN])] {
        let SlotAuth::Eih { users, .. } = &slot.auth else {
            panic!("expected EIH slot");
        };
        users
    }

    fn probe_config(tc_manager: Arc<ProbeTcManager>) -> SsDriverConfig {
        SsDriverConfig::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            4500,
            "example.test".to_owned(),
            0,
        )
        .with_tc_manager(tc_manager)
    }

    #[tokio::test]
    async fn ss_driver_spawn_uses_inprocess_when_no_devs_available() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let tc_manager = Arc::new(ProbeTcManager::default());
        tc_manager.set_available("eth0", false);
        tc_manager.set_available("eth1", false);
        let config = probe_config(tc_manager.clone())
            .with_ingress_devs(vec!["eth0".to_owned(), "eth1".to_owned()]);

        let (driver, _dir) = start_probe_driver(config).await;

        assert_eq!(tc_manager.probes(), ["eth0", "eth1"]);
        assert!(driver.available_devs().await.is_empty());
        assert!(matches!(
            driver.shaper_backend().await,
            ShaperBackend::InProcess(_)
        ));
        driver.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn ss_driver_spawn_falls_back_to_inprocess_when_all_devs_fail_probe() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let tc_manager = Arc::new(ProbeTcManager::default());
        tc_manager.set_probe_error("eth0", "eth0 probe failed");
        tc_manager.set_probe_error("eth1", "eth1 probe failed");
        let config = probe_config(tc_manager.clone())
            .with_ingress_devs(vec!["eth0".to_owned(), "eth1".to_owned()]);

        let (driver, _dir) = start_probe_driver(config).await;

        assert_eq!(tc_manager.probes(), ["eth0", "eth1"]);
        assert!(driver.available_devs().await.is_empty());
        assert!(matches!(
            driver.shaper_backend().await,
            ShaperBackend::InProcess(_)
        ));
        driver.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn ss_driver_spawn_uses_tc_when_at_least_one_dev_available() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let tc_manager = Arc::new(ProbeTcManager::default());
        tc_manager.set_available("eth0", false);
        tc_manager.set_available("eth1", true);
        let config = probe_config(tc_manager.clone())
            .with_ingress_devs(vec!["eth0".to_owned(), "eth1".to_owned()]);

        let (driver, _dir) = start_probe_driver(config).await;

        assert_eq!(tc_manager.probes(), ["eth0", "eth1"]);
        assert_eq!(driver.available_devs().await, ["eth1"]);
        assert!(matches!(
            driver.shaper_backend().await,
            ShaperBackend::Tc(_)
        ));
        driver.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn ss_driver_resolves_ingress_devs_when_empty_via_wg_wan_interface() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let tc_manager = Arc::new(ProbeTcManager::default());
        tc_manager.set_available("wan0", true);
        let config = probe_config(tc_manager.clone()).with_wan_interface(Some("wan0".to_owned()));

        let (driver, _dir) = start_probe_driver(config).await;

        assert_eq!(tc_manager.probes(), ["wan0"]);
        assert_eq!(driver.available_devs().await, ["wan0"]);
        assert!(matches!(
            driver.shaper_backend().await,
            ShaperBackend::Tc(_)
        ));
        driver.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn ss_driver_resolves_ingress_devs_when_empty_via_detect_default_route() {
        let _guard = spawn_server_mock_lock().lock().await;
        let _route_guard = default_route_override_lock().lock().await;
        let _override = install_default_route_interface_override(Some("route0"));
        reset_spawn_server_mock();
        let tc_manager = Arc::new(ProbeTcManager::default());
        tc_manager.set_available("route0", true);
        let config = probe_config(tc_manager.clone());

        let (driver, _dir) = start_probe_driver(config).await;

        assert_eq!(tc_manager.probes(), ["route0"]);
        assert_eq!(driver.available_devs().await, ["route0"]);
        assert!(matches!(
            driver.shaper_backend().await,
            ShaperBackend::Tc(_)
        ));
        driver.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn ss_driver_stays_in_process_when_no_shapeable_dev_available() {
        let _guard = spawn_server_mock_lock().lock().await;
        let _route_guard = default_route_override_lock().lock().await;
        let _override = install_default_route_interface_override(None);
        reset_spawn_server_mock();
        let tc_manager = Arc::new(ProbeTcManager::default());
        let config = probe_config(tc_manager.clone());

        let (driver, _dir) = start_probe_driver(config).await;

        assert!(tc_manager.probes().is_empty());
        assert!(driver.available_devs().await.is_empty());
        assert!(matches!(
            driver.shaper_backend().await,
            ShaperBackend::InProcess(_)
        ));
        driver.stop().await.expect("stop");
    }

    #[derive(Clone, Debug, PartialEq)]
    struct CapturedKey {
        name: String,
        labels: Vec<(String, String)>,
    }

    impl CapturedKey {
        fn from_key(key: &metrics::Key) -> Self {
            Self {
                name: key.name().to_owned(),
                labels: key
                    .labels()
                    .map(|label| (label.key().to_owned(), label.value().to_owned()))
                    .collect(),
            }
        }

        fn has_label(&self, name: &str, value: &str) -> bool {
            self.labels
                .iter()
                .any(|(label_name, label_value)| label_name == name && label_value == value)
        }
    }

    #[derive(Default)]
    struct CapturedMetrics {
        counters: Mutex<Vec<CapturedKey>>,
        counter_values: Mutex<Vec<(CapturedKey, u64)>>,
        gauge_sets: Mutex<Vec<(CapturedKey, f64)>>,
    }

    struct CapturingRecorder {
        captured: Arc<CapturedMetrics>,
    }

    impl CapturingRecorder {
        fn new() -> (Self, Arc<CapturedMetrics>) {
            let captured = Arc::new(CapturedMetrics::default());
            (
                Self {
                    captured: captured.clone(),
                },
                captured,
            )
        }
    }

    impl metrics::Recorder for CapturingRecorder {
        fn describe_counter(
            &self,
            _key: metrics::KeyName,
            _unit: Option<metrics::Unit>,
            _description: metrics::SharedString,
        ) {
        }

        fn describe_gauge(
            &self,
            _key: metrics::KeyName,
            _unit: Option<metrics::Unit>,
            _description: metrics::SharedString,
        ) {
        }

        fn describe_histogram(
            &self,
            _key: metrics::KeyName,
            _unit: Option<metrics::Unit>,
            _description: metrics::SharedString,
        ) {
        }

        fn register_counter(
            &self,
            key: &metrics::Key,
            _metadata: &metrics::Metadata<'_>,
        ) -> metrics::Counter {
            let key = CapturedKey::from_key(key);
            self.captured.counters.lock().unwrap().push(key.clone());
            metrics::Counter::from_arc(Arc::new(CapturedCounter {
                key,
                captured: self.captured.clone(),
            }))
        }

        fn register_gauge(
            &self,
            key: &metrics::Key,
            _metadata: &metrics::Metadata<'_>,
        ) -> metrics::Gauge {
            metrics::Gauge::from_arc(Arc::new(CapturedGauge {
                key: CapturedKey::from_key(key),
                captured: self.captured.clone(),
            }))
        }

        fn register_histogram(
            &self,
            _key: &metrics::Key,
            _metadata: &metrics::Metadata<'_>,
        ) -> metrics::Histogram {
            metrics::Histogram::noop()
        }
    }

    struct CapturedCounter {
        key: CapturedKey,
        captured: Arc<CapturedMetrics>,
    }

    impl metrics::CounterFn for CapturedCounter {
        fn increment(&self, value: u64) {
            self.captured
                .counter_values
                .lock()
                .unwrap()
                .push((self.key.clone(), value));
        }

        fn absolute(&self, _value: u64) {
            panic!("traffic counters must increment");
        }
    }

    #[tokio::test]
    async fn outline_metrics_follow_single_user_flush_deltas() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let (recorder, captured) = CapturingRecorder::new();
        let mut cfg = SsDriverConfig::new("127.0.0.1".parse().unwrap(), 4499, "test".into(), 0);
        cfg.outline_metrics = Some(crate::OutlineMetrics::new(Arc::new(recorder)));
        let (driver, _dir) = test_driver_with_config(cfg).await;
        create_ss_user(&driver, "user-123", "alice", 1, Some(4500)).await;
        do_swap(&driver.inner).await.unwrap();
        let flow = driver.inner.state.read().await.slots[&4500].flow_stat.parts[0].clone();
        flow.incr_rx(7);
        flow.incr_tx(11);
        flush_ss_traffic(&driver.inner).await;
        flush_ss_traffic(&driver.inner).await;
        flow.incr_rx(13);
        flow.incr_tx(19);
        flush_ss_traffic(&driver.inner).await;
        {
            let values = captured.counter_values.lock().unwrap();
            assert_eq!(values.len(), 4, "unchanged watermarks must not emit twice");
            for (key, _) in values.iter() {
                assert_eq!(key.name, crate::METRIC_OUTLINE_DATA_BYTES);
                assert_eq!(key.labels.len(), 3);
                assert!(key.has_label("access_key", "alice"));
                assert!(key.has_label("status", "OK"));
            }
            for (dir, expected) in [("c>p", 20), ("c<p", 30)] {
                assert_eq!(
                    values
                        .iter()
                        .filter(|(key, _)| key.has_label("dir", dir))
                        .map(|(_, value)| value)
                        .sum::<u64>(),
                    expected
                );
            }
        }
        driver
            .inner
            .state
            .write()
            .await
            .slots
            .get_mut(&4500)
            .unwrap()
            .users
            .push(ActiveUser {
                user_id: "second".into(),
                user_name: "bob".into(),
            });
        flow.incr_rx(100);
        flush_ss_traffic(&driver.inner).await;
        driver
            .inner
            .state
            .write()
            .await
            .slots
            .get_mut(&4500)
            .unwrap()
            .users
            .pop();
        flush_ss_traffic(&driver.inner).await;
        assert_eq!(captured.counter_values.lock().unwrap().len(), 4);
        driver.stop().await.unwrap();
        assert!(
            SsDriverConfig::new("127.0.0.1".parse().unwrap(), 4499, "test".into(), 0)
                .outline_metrics
                .is_none()
        );
    }

    struct CapturedGauge {
        key: CapturedKey,
        captured: Arc<CapturedMetrics>,
    }

    impl metrics::GaugeFn for CapturedGauge {
        fn increment(&self, value: f64) {
            self.set(value);
        }

        fn decrement(&self, value: f64) {
            self.set(-value);
        }

        fn set(&self, value: f64) {
            self.captured
                .gauge_sets
                .lock()
                .unwrap()
                .push((self.key.clone(), value));
        }
    }

    #[test]
    fn rx_tx_gauges_carry_port_label() {
        let (recorder, captured) = CapturingRecorder::new();

        metrics::with_local_recorder(&recorder, || {
            emit_ss_traffic_counter(METRIC_SS_RX_BYTES, "alice", 4433, 7);
            emit_ss_traffic_counter(METRIC_SS_TX_BYTES, "alice", 4500, 9);
        });

        let counters = captured.counters.lock().unwrap();
        let rx = counters
            .iter()
            .find(|key| key.name == METRIC_SS_RX_BYTES)
            .expect("rx counter");
        assert!(rx.has_label("user", "alice"));
        assert!(rx.has_label("port", "4433"));

        let tx = counters
            .iter()
            .find(|key| key.name == METRIC_SS_TX_BYTES)
            .expect("tx counter");
        assert!(tx.has_label("user", "alice"));
        assert!(tx.has_label("port", "4500"));
    }

    // Captured gauge values are exact values written by this test recorder.
    #[allow(clippy::float_cmp)]
    #[test]
    fn active_users_gauge_exists_per_port() {
        let (recorder, captured) = CapturingRecorder::new();

        metrics::with_local_recorder(&recorder, || {
            set_active_user_gauge(4433, 1);
            set_active_user_gauge(4500, 2);
        });

        let gauge_sets = captured.gauge_sets.lock().unwrap();
        let active_count = gauge_sets
            .iter()
            .filter(|(key, _)| key.name == METRIC_SS_ACTIVE_USERS)
            .count();
        assert_eq!(active_count, 2);
        assert!(gauge_sets
            .iter()
            .any(|(key, value)| key.has_label("port", "4433") && *value == 1.0));
        assert!(gauge_sets
            .iter()
            .any(|(key, value)| key.has_label("port", "4500") && *value == 2.0));
    }

    #[test]
    fn active_users_removed_port_resets_gauge() {
        let (recorder, captured) = CapturingRecorder::new();

        metrics::with_local_recorder(&recorder, || {
            set_active_user_gauge(4433, 1);
            clear_active_user_gauge(4433);
        });

        let gauge_sets = captured.gauge_sets.lock().unwrap();
        assert!(gauge_sets.iter().any(|(key, value)| {
            key.name == METRIC_SS_ACTIVE_USERS && key.has_label("port", "4433") && *value == 0.0
        }));
    }

    /// Apply-loop smoke test without a real server: we replace `do_swap`
    /// with a counter-incrementing stub via a direct copy of the debounce
    /// logic.
    #[tokio::test(start_paused = true)]
    async fn debounce_coalesces_bursts_into_single_swap() {
        let (tx, mut rx) = mpsc::unbounded_channel::<()>();
        let debounce = Duration::from_millis(500);
        let counter = Arc::new(AtomicUsize::new(0));
        let counter_t = counter.clone();
        let handle = tokio::spawn(async move {
            while let Some(()) = rx.recv().await {
                let deadline = tokio::time::Instant::now() + debounce;
                loop {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        break;
                    }
                    tokio::select! {
                        _ = tokio::time::sleep_until(deadline) => break,
                        r = rx.recv() => {
                            if r.is_none() { return; }
                        }
                    }
                }
                counter_t.fetch_add(1, Ordering::Relaxed);
            }
        });

        // Burst of 10 signals within ~100 ms.
        for _ in 0..10 {
            tx.send(()).unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Allow the debounce window plus a margin to elapse.
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!(counter.load(Ordering::Relaxed), 1, "burst coalesced");

        // A later separate signal produces another swap.
        tx.send(()).unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!(counter.load(Ordering::Relaxed), 2, "separate batch");

        drop(tx);
        let _ = handle.await;
    }

    /// Companion to `debounce_coalesces_bursts_into_single_swap`:
    /// proves the new `ApplyTick` plumbing notifies every waiter
    /// that contributed a tick to a coalesced swap, that
    /// fire-and-forget ticks (done=None) coexist without panicking,
    /// and that the outcome of the single coalesced swap is
    /// broadcast to every waiter (success here; failure path is
    /// covered by the `apply_failure_propagates_*` integration
    /// tests).
    #[tokio::test(start_paused = true)]
    async fn blocking_ticks_are_notified_after_coalesced_swap() {
        let (tx, mut rx) = mpsc::unbounded_channel::<ApplyTick>();
        let debounce = Duration::from_millis(500);
        let counter = Arc::new(AtomicUsize::new(0));
        let counter_t = counter.clone();
        let handle = tokio::spawn(async move {
            while let Some(first) = rx.recv().await {
                let mut waiters: Vec<oneshot::Sender<Result<(), String>>> =
                    first.done.into_iter().collect();
                let deadline = tokio::time::Instant::now() + debounce;
                loop {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        break;
                    }
                    tokio::select! {
                        _ = tokio::time::sleep_until(deadline) => break,
                        r = rx.recv() => {
                            match r {
                                Some(t) => if let Some(d) = t.done { waiters.push(d); },
                                None => return,
                            }
                        }
                    }
                }
                counter_t.fetch_add(1, Ordering::Relaxed);
                let outcome: Result<(), String> = Ok(());
                for w in std::mem::take(&mut waiters) {
                    let _ = w.send(outcome.clone());
                }
            }
        });

        // Mix of blocking and fire-and-forget ticks within one
        // debounce window. All blocking ones should observe the
        // single coalesced swap.
        let (d1_tx, d1_rx) = oneshot::channel();
        let (d2_tx, d2_rx) = oneshot::channel();
        tx.send(ApplyTick {
            done: Some(d1_tx),
            previous_listen: None,
        })
        .unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        tx.send(ApplyTick {
            done: None,
            previous_listen: None,
        })
        .unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        tx.send(ApplyTick {
            done: Some(d2_tx),
            previous_listen: None,
        })
        .unwrap();

        // Advance past the debounce window so the swap stub runs.
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!(counter.load(Ordering::Relaxed), 1, "coalesced swap");
        assert!(matches!(d1_rx.await, Ok(Ok(()))));
        assert!(matches!(d2_rx.await, Ok(Ok(()))));

        drop(tx);
        let _ = handle.await;
    }

    #[test]
    fn psk_array_rejects_wrong_length() {
        assert!(psk_array(&[0u8; 10], "x").is_err());
        assert!(psk_array(&[0u8; PSK_LEN], "x").is_ok());
    }

    #[test]
    fn validate_name_rejects_bad_input() {
        assert!(validate_name("").is_err());
        assert!(validate_name(&"a".repeat(33)).is_err());
        assert!(validate_name("ok_name-1").is_ok());
        assert!(validate_name("bad name").is_err());
        assert!(validate_name("bad/name").is_err());
    }

    async fn test_driver(default_port: u16) -> (SsDriver, tempfile::TempDir) {
        test_driver_with_config(SsDriverConfig::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            default_port,
            "example.test".to_owned(),
            0,
        ))
        .await
    }

    async fn test_driver_with_config(config: SsDriverConfig) -> (SsDriver, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let pool = nsp_db::open(&dir.path().join("test.db"))
            .await
            .expect("open db");
        let driver = SsDriver::new(config, pool, Arc::new(MasterKey::disabled()));
        {
            let mut state = driver.inner.state.write().await;
            state.server_psk = Some([9u8; PSK_LEN]);
            state.running = true;
        }
        (driver, dir)
    }

    async fn create_ss_user(
        driver: &SsDriver,
        id: &str,
        name: &str,
        psk_byte: u8,
        port: Option<u16>,
    ) {
        let users = nsp_db::UsersRepo::new(&driver.inner.db);
        users
            .create(id, name, None, None)
            .await
            .expect("create user");
        let ss = SsRepo::new(&driver.inner.db);
        ss.enable_user(id, &[psk_byte; PSK_LEN])
            .await
            .expect("enable ss");
        if let Some(port) = port {
            assert!(ss.set_port(id, Some(port)).await.expect("set port"));
        }
    }

    async fn set_ss_rate(driver: &SsDriver, id: &str, rate_kbps: u32) {
        assert!(SsRepo::new(&driver.inner.db)
            .set_rate(id, rate_kbps)
            .await
            .expect("set ss rate"));
    }

    async fn rotate_ss_psk(driver: &SsDriver, id: &str, psk_byte: u8) {
        SsRepo::new(&driver.inner.db)
            .enable_user(id, &[psk_byte; PSK_LEN])
            .await
            .expect("rotate ss psk");
    }

    #[tokio::test]
    async fn do_swap_emits_tc_desired_set_for_rated_slots() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let tc_manager = Arc::new(ProbeTcManager::default());
        let (driver, _dir) = test_driver(4499).await;
        {
            let mut state = driver.inner.state.write().await;
            state.available_devs = vec!["eth0".to_owned()];
            state.shaper = ShaperBackend::Tc(tc_manager.clone());
        }
        create_ss_user(&driver, "u1", "alice", 1, Some(4500)).await;
        set_ss_rate(&driver, "u1", 1_500).await;

        do_swap(&driver.inner).await.expect("swap");

        let applies = tc_manager.applies();
        let mut expected_class_ids = SsClassIdAllocator::default();
        let expected_class_id = expected_class_ids
            .class_id_for_port(4500)
            .expect("expected class id");
        assert_eq!(applies.len(), 1);
        assert_eq!(applies[0].0, TcOwner::SsDriver);
        assert_eq!(
            applies[0].1,
            vec![
                DesiredClass {
                    class_dev: "eth0".to_owned(),
                    redirect_from: None,
                    direction: Direction::Egress,
                    class_id: expected_class_id,
                    rate_kbps: 1_500,
                    filter: FilterSpec::TcpSrcPort(4500),
                },
                DesiredClass {
                    class_dev: "eth0".to_owned(),
                    redirect_from: None,
                    direction: Direction::Egress,
                    class_id: expected_class_id,
                    rate_kbps: 1_500,
                    filter: FilterSpec::UdpSrcPort(4500),
                },
                DesiredClass {
                    class_dev: "nsp-ifb-eth0".to_owned(),
                    redirect_from: Some("eth0".to_owned()),
                    direction: Direction::Ingress,
                    class_id: expected_class_id,
                    rate_kbps: 1_500,
                    filter: FilterSpec::TcpDstPort(4500),
                },
                DesiredClass {
                    class_dev: "nsp-ifb-eth0".to_owned(),
                    redirect_from: Some("eth0".to_owned()),
                    direction: Direction::Ingress,
                    class_id: expected_class_id,
                    rate_kbps: 1_500,
                    filter: FilterSpec::UdpDstPort(4500),
                },
            ]
        );

        set_ss_rate(&driver, "u1", 2_000).await;
        do_swap(&driver.inner).await.expect("rate update swap");

        let applies = tc_manager.applies();
        let updated = &applies.last().expect("updated tc apply").1;
        assert_eq!(applies.len(), 2);
        assert_eq!(spawn_call_count(4500), 1);
        assert_eq!(updated.len(), 4);
        assert!(updated
            .iter()
            .all(|class| class.class_id == expected_class_id && class.rate_kbps == 2_000));
        assert!(updated
            .iter()
            .any(|class| class.filter == FilterSpec::UdpSrcPort(4500)));
        assert!(updated
            .iter()
            .any(|class| class.filter == FilterSpec::UdpDstPort(4500)));
        driver.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn do_swap_omits_zero_rate_slots_from_tc_desired_set() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let tc_manager = Arc::new(ProbeTcManager::default());
        let registry = InProcessShaperRegistry::default();
        let dir = tempfile::tempdir().expect("tempdir");
        let pool = nsp_db::open(&dir.path().join("test.db"))
            .await
            .expect("open db");
        let driver = SsDriver::new(
            SsDriverConfig::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                4502,
                "example.test".to_owned(),
                0,
            )
            .with_tc_manager(tc_manager.clone()),
            pool,
            Arc::new(MasterKey::disabled()),
        );
        {
            let mut state = driver.inner.state.write().await;
            state.server_psk = Some([9u8; PSK_LEN]);
            state.running = true;
            state.shaper = ShaperBackend::InProcess(registry.clone());
        }
        create_ss_user(&driver, "u1", "alice", 1, None).await;

        do_swap(&driver.inner).await.expect("swap");

        let applies = tc_manager.applies();
        assert_eq!(applies.len(), 1);
        assert!(applies[0].1.is_empty());
        assert_eq!(
            registry.get(4502).map(|limiter| limiter.rate_kbps()),
            Some(0)
        );
        driver.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn do_swap_clears_tc_class_when_user_disabled() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let tc_manager = Arc::new(ProbeTcManager::default());
        let (driver, _dir) = test_driver(4519).await;
        {
            let mut state = driver.inner.state.write().await;
            state.available_devs = vec!["eth0".to_owned()];
            state.shaper = ShaperBackend::Tc(tc_manager.clone());
        }
        create_ss_user(&driver, "u1", "alice", 1, Some(4520)).await;
        set_ss_rate(&driver, "u1", 1_500).await;
        do_swap(&driver.inner).await.expect("initial swap");
        assert_eq!(tc_manager.applies().last().expect("tc apply").1.len(), 4);

        assert!(SsRepo::new(&driver.inner.db)
            .disable_user("u1")
            .await
            .expect("disable ss"));
        do_swap(&driver.inner).await.expect("disable swap");

        let applies = tc_manager.applies();
        assert!(applies.last().expect("tc clear apply").1.is_empty());
        driver.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn do_swap_releases_tc_class_id_after_removed_slot_teardown() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let tc_manager = Arc::new(ProbeTcManager::default());
        let (driver, _dir) = test_driver(4527).await;
        {
            let mut state = driver.inner.state.write().await;
            state.available_devs = vec!["eth0".to_owned()];
            state.shaper = ShaperBackend::Tc(tc_manager);
        }
        create_ss_user(&driver, "u1", "alice", 1, Some(4528)).await;
        set_ss_rate(&driver, "u1", 1_500).await;
        do_swap(&driver.inner).await.expect("initial swap");
        {
            let state = driver.inner.state.read().await;
            assert!(state.class_ids.by_port.contains_key(&4528));
        }

        assert!(SsRepo::new(&driver.inner.db)
            .disable_user("u1")
            .await
            .expect("disable ss"));
        do_swap(&driver.inner).await.expect("disable swap");

        let state = driver.inner.state.read().await;
        assert!(!state.class_ids.by_port.contains_key(&4528));
        assert!(!state
            .class_ids
            .used
            .contains(&ss_preferred_class_id_for_port(4528)));
        drop(state);
        driver.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn do_swap_propagates_tcmanager_apply_error_back_to_caller() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let tc_manager = Arc::new(ProbeTcManager::default());
        tc_manager.set_apply_error("injected tc apply failure");
        let (driver, _dir) = test_driver(4519).await;
        {
            let mut state = driver.inner.state.write().await;
            state.available_devs = vec!["eth0".to_owned()];
            state.shaper = ShaperBackend::Tc(tc_manager);
        }
        create_ss_user(&driver, "u1", "alice", 1, Some(4521)).await;
        set_ss_rate(&driver, "u1", 1_500).await;

        let err = do_swap(&driver.inner)
            .await
            .expect_err("tc apply failure should propagate");

        assert!(err
            .to_string()
            .contains("apply ss tc desired set: backend: injected tc apply failure"));
        driver.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn do_swap_aborts_slot_swap_when_tc_apply_fails() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let tc_manager = Arc::new(ProbeTcManager::default());
        let (driver, _dir) = test_driver(4522).await;
        {
            let mut state = driver.inner.state.write().await;
            state.available_devs = vec!["eth0".to_owned()];
            state.shaper = ShaperBackend::Tc(tc_manager.clone());
        }
        create_ss_user(&driver, "u1", "alice", 1, Some(4523)).await;
        set_ss_rate(&driver, "u1", 1_500).await;
        do_swap(&driver.inner).await.expect("initial swap");
        let initial_applies = tc_manager.applies();
        assert_eq!(initial_applies.len(), 1);

        rotate_ss_psk(&driver, "u1", 2).await;
        tc_manager.set_apply_error("injected tc apply failure");
        let err = do_swap(&driver.inner)
            .await
            .expect_err("tc apply failure should abort swap");

        assert!(err
            .to_string()
            .contains("apply ss tc desired set: backend: injected tc apply failure"));
        assert_eq!(tc_manager.applies(), initial_applies);
        let state = driver.inner.state.read().await;
        let slot = state.slots.get(&4523).expect("previous slot remains");
        assert_eq!(
            eih_users(&slot.applied),
            vec![("u1".to_owned(), [1u8; PSK_LEN])]
        );
        assert_eq!(slot.users[0].user_name.as_ref(), "alice");
        drop(state);
        driver.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn ss_driver_stop_clears_tc_owner_rules() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let tc_manager = Arc::new(ProbeTcManager::default());
        let config = SsDriverConfig::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            4524,
            "example.test".to_owned(),
            0,
        )
        .with_tc_manager(tc_manager.clone());
        let (driver, _dir) = test_driver_with_config(config).await;
        {
            let mut state = driver.inner.state.write().await;
            state.available_devs = vec!["eth0".to_owned()];
            state.shaper = ShaperBackend::Tc(tc_manager.clone());
        }
        create_ss_user(&driver, "u1", "alice", 1, Some(4525)).await;
        set_ss_rate(&driver, "u1", 1_500).await;
        do_swap(&driver.inner).await.expect("swap");

        driver.stop().await.expect("stop");

        assert_eq!(tc_manager.remove_owners(), vec![TcOwner::SsDriver]);
    }

    #[tokio::test]
    async fn ss_driver_stop_logs_and_continues_when_tc_remove_owner_fails() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let tc_manager = Arc::new(ProbeTcManager::default());
        tc_manager.set_remove_owner_error("injected remove failure");
        let config = SsDriverConfig::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            4526,
            "example.test".to_owned(),
            0,
        )
        .with_tc_manager(tc_manager.clone());
        let (driver, _dir) = test_driver_with_config(config).await;
        create_ss_user(&driver, "u1", "alice", 1, None).await;
        do_swap(&driver.inner).await.expect("swap");

        driver.stop().await.expect("stop should continue");

        assert_eq!(tc_manager.remove_owners(), vec![TcOwner::SsDriver]);
        assert!(!driver.is_running().await);
        assert!(driver.slots_snapshot().await.is_empty());
    }

    #[tokio::test]
    async fn do_swap_uses_inprocess_when_backend_is_inprocess() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let registry = InProcessShaperRegistry::default();
        let (driver, _dir) = test_driver(4502).await;
        {
            let mut state = driver.inner.state.write().await;
            state.shaper = ShaperBackend::InProcess(registry.clone());
        }
        create_ss_user(&driver, "u1", "alice", 1, Some(4503)).await;
        set_ss_rate(&driver, "u1", 768).await;

        do_swap(&driver.inner).await.expect("swap");

        let limiter = registry.get(4503).expect("in-process limiter");
        assert_eq!(limiter.rate_kbps(), 768);
        driver.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn do_swap_rate_clear_updates_existing_inprocess_limiter_handle() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let registry = InProcessShaperRegistry::default();
        let (driver, _dir) = test_driver(4505).await;
        {
            let mut state = driver.inner.state.write().await;
            state.shaper = ShaperBackend::InProcess(registry.clone());
        }
        create_ss_user(&driver, "u1", "alice", 1, Some(4506)).await;
        set_ss_rate(&driver, "u1", 768).await;
        do_swap(&driver.inner).await.expect("rated swap");
        let accepted = registry.get(4506).expect("accepted limiter");

        set_ss_rate(&driver, "u1", 1_024).await;
        do_swap(&driver.inner).await.expect("rate update swap");

        assert_eq!(accepted.rate_kbps(), 1_024);
        assert_eq!(spawn_call_count(4506), 1);

        set_ss_rate(&driver, "u1", 0).await;
        do_swap(&driver.inner).await.expect("rate clear swap");

        assert_eq!(
            registry.get(4506).map(|limiter| limiter.rate_kbps()),
            Some(0)
        );
        assert_eq!(accepted.rate_kbps(), 0);
        driver.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn do_swap_includes_one_ingress_class_per_available_dev() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let tc_manager = Arc::new(ProbeTcManager::default());
        let (driver, _dir) = test_driver(4502).await;
        {
            let mut state = driver.inner.state.write().await;
            state.available_devs = vec!["eth0".to_owned(), "eth1".to_owned()];
            state.shaper = ShaperBackend::Tc(tc_manager.clone());
        }
        create_ss_user(&driver, "u1", "alice", 1, Some(4504)).await;
        set_ss_rate(&driver, "u1", 2_048).await;

        do_swap(&driver.inner).await.expect("swap");

        let applies = tc_manager.applies();
        assert_eq!(applies.len(), 1);
        let desired = &applies[0].1;
        assert_eq!(desired.len(), 6);
        assert_eq!(desired[0].direction, Direction::Egress);
        assert_eq!(desired[0].class_dev, "eth0");
        let ingress = desired
            .iter()
            .filter(|class| class.direction == Direction::Ingress)
            .map(|class| {
                (
                    class.class_dev.as_str(),
                    class.redirect_from.as_deref(),
                    &class.filter,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            ingress,
            vec![
                ("nsp-ifb-eth0", Some("eth0"), &FilterSpec::TcpDstPort(4504)),
                ("nsp-ifb-eth0", Some("eth0"), &FilterSpec::UdpDstPort(4504)),
                ("nsp-ifb-eth1", Some("eth1"), &FilterSpec::TcpDstPort(4504)),
                ("nsp-ifb-eth1", Some("eth1"), &FilterSpec::UdpDstPort(4504))
            ]
        );
        driver.stop().await.expect("stop");
    }

    #[test]
    fn tc_active_only_filters_ports_and_upload_classes() {
        for limit_upload in [false, true] {
            for active in [
                None,
                Some(BTreeSet::new()),
                Some(BTreeSet::from([4504, 4506])),
            ] {
                let classes = build_ss_tc_desired_set_for_rates(
                    &["eth0".into(), "eth1".into()],
                    &mut SsClassIdAllocator::default(),
                    [
                        tc_slot(4504, 64, true),
                        tc_slot(4505, 128, true),
                        tc_slot(4506, 0, true),
                    ],
                    limit_upload,
                    active.as_ref(),
                )
                .unwrap();
                let ports: BTreeSet<_> = classes
                    .iter()
                    .map(|class| match class.filter {
                        FilterSpec::TcpSrcPort(port)
                        | FilterSpec::UdpSrcPort(port)
                        | FilterSpec::TcpDstPort(port)
                        | FilterSpec::UdpDstPort(port) => port,
                        _ => panic!("unexpected filter"),
                    })
                    .collect();
                let expected = match active {
                    None => BTreeSet::from([4504, 4505]),
                    Some(ref ports) if ports.is_empty() => BTreeSet::new(),
                    Some(_) => BTreeSet::from([4504]),
                };
                assert_eq!(ports, expected);
                assert_eq!(
                    classes.len(),
                    expected.len() * if limit_upload { 6 } else { 2 }
                );
                for dev in ["eth0", "eth1"] {
                    assert_eq!(
                        classes
                            .iter()
                            .filter(|class| class.class_dev == format!("nsp-ifb-{dev}"))
                            .count(),
                        if limit_upload { expected.len() * 2 } else { 0 }
                    );
                }
            }
        }
    }

    #[test]
    fn tc_active_only_capacity_and_allocator_churn() {
        let slots: Vec<_> = (10000..15000).map(|port| tc_slot(port, 64, true)).collect();
        let mut ids = SsClassIdAllocator::default();
        for active in [(10000..10100).collect(), (14000..14100).collect()] {
            let classes = build_ss_tc_desired_set_for_rates(
                &["eth0".into()],
                &mut ids,
                slots.clone(),
                false,
                Some(&active),
            )
            .unwrap();
            assert_eq!(classes.len(), 200);
            assert_eq!(ids.by_port.len(), 100);
            assert_eq!(ids.by_port.keys().copied().collect::<BTreeSet<_>>(), active);
        }
        for active in [None, Some((10000..15000).collect())] {
            let before = ids.by_port.clone();
            let error = build_ss_tc_desired_set_for_rates(
                &["eth0".into()],
                &mut ids,
                slots.clone(),
                false,
                active.as_ref(),
            )
            .unwrap_err();
            assert!(error.to_string().contains("owner range supports 4096"));
            assert_eq!(ids.by_port, before);
        }
    }

    #[tokio::test]
    async fn tc_active_only_refresh_adds_removes_and_retries() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let manager = Arc::new(ProbeTcManager::default());
        let mut proxy = ProxyConfig::default();
        proxy.shadowsocks.tc_active_only = true;
        proxy.shadowsocks.tc_active_window_secs = 300;
        let config = SsDriverConfig::from_proxy_config(&proxy);
        let (driver, _dir) = test_driver_with_config(config).await;
        {
            let mut state = driver.inner.state.write().await;
            state.available_devs = vec!["eth0".into()];
            state.shaper = ShaperBackend::Tc(manager.clone());
        }
        create_ss_user(&driver, "u1", "alice", 1, Some(4504)).await;
        create_ss_user(&driver, "u2", "bob", 2, Some(4505)).await;
        set_ss_rate(&driver, "u1", 64).await;
        set_ss_rate(&driver, "u2", 128).await;
        do_swap(&driver.inner).await.unwrap();
        assert!(manager.applies().last().unwrap().1.is_empty());
        let ip = "198.51.100.1".parse().unwrap();
        let now = Instant::now();
        driver
            .inner
            .activity
            .record("u1", 4504, ip, now - Duration::from_secs(299));
        driver
            .inner
            .activity
            .record("u2", 4505, ip, now - Duration::from_secs(300));
        manager.set_apply_error("retry refresh");
        assert!(refresh_ss_tc_activity(&driver.inner).await.is_err());
        assert!(driver.inner.state.read().await.class_ids.by_port.is_empty());
        *manager.apply_error.lock().unwrap() = None;
        refresh_ss_tc_activity(&driver.inner).await.unwrap();
        let applies = manager.applies();
        let active = &applies.last().unwrap().1;
        assert_eq!(active.len(), 4);
        assert!(active.iter().all(|class| matches!(
            class.filter,
            FilterSpec::TcpSrcPort(4504)
                | FilterSpec::UdpSrcPort(4504)
                | FilterSpec::TcpDstPort(4504)
                | FilterSpec::UdpDstPort(4504)
        )));
        refresh_ss_tc_activity(&driver.inner).await.unwrap();
        assert_eq!(manager.applies().len(), applies.len());
        driver
            .inner
            .activity
            .record("u1", 4504, ip, now - Duration::from_secs(300));
        refresh_ss_tc_activity(&driver.inner).await.unwrap();
        assert!(manager.applies().last().unwrap().1.is_empty());
        assert!(driver.inner.state.read().await.class_ids.by_port.is_empty());
        assert_eq!(spawn_call_count(4504), 1);
        driver.stop().await.unwrap();
        let count = manager.applies().len();
        driver.inner.activity.record("u1", 4504, ip, Instant::now());
        refresh_ss_tc_activity(&driver.inner).await.unwrap();
        assert_eq!(manager.applies().len(), count);
    }

    #[tokio::test]
    async fn tc_active_only_apply_loop_refreshes_every_fifteen_seconds() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let manager = Arc::new(ProbeTcManager::default());
        let mut config = probe_config(manager.clone());
        config.tc_active_only = true;
        let (driver, _dir) = test_driver_with_config(config).await;
        {
            let mut state = driver.inner.state.write().await;
            state.available_devs = vec!["eth0".into()];
            state.shaper = ShaperBackend::Tc(manager.clone());
        }
        create_ss_user(&driver, "u1", "alice", 1, Some(4504)).await;
        set_ss_rate(&driver, "u1", 64).await;
        do_swap(&driver.inner).await.unwrap();
        manager.apply_notify.notified().await;
        tokio::time::pause();
        driver.spawn_apply_loop().await.unwrap();
        tokio::task::yield_now().await;
        let count = manager.applies().len();
        let ip = "198.51.100.1".parse().unwrap();
        driver.inner.activity.record("u1", 4504, ip, Instant::now());
        tokio::time::advance(Duration::from_secs(14)).await;
        tokio::task::yield_now().await;
        assert_eq!(manager.applies().len(), count);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::timeout(Duration::from_secs(1), manager.apply_notify.notified())
            .await
            .unwrap();
        assert_eq!(manager.applies().len(), count + 1);
        assert_eq!(manager.applies().last().unwrap().1.len(), 4);
        driver
            .inner
            .activity
            .record("u1", 4504, ip, Instant::now() - Duration::from_secs(120));
        tokio::time::advance(Duration::from_secs(15)).await;
        tokio::time::timeout(Duration::from_secs(1), manager.apply_notify.notified())
            .await
            .unwrap();
        assert_eq!(manager.applies().len(), count + 2);
        assert!(manager.applies().last().unwrap().1.is_empty());
        driver.stop().await.unwrap();
    }

    #[tokio::test]
    async fn tc_active_only_in_process_shapes_idle_ports() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let mut config = probe_config(Arc::new(ProbeTcManager::default()));
        config.tc_active_only = true;
        let (driver, _dir) = test_driver_with_config(config).await;
        create_ss_user(&driver, "u1", "alice", 1, Some(4504)).await;
        set_ss_rate(&driver, "u1", 64).await;
        do_swap(&driver.inner).await.unwrap();
        refresh_ss_tc_activity(&driver.inner).await.unwrap();
        let ShaperBackend::InProcess(registry) = driver.shaper_backend().await else {
            panic!("expected in-process shaper");
        };
        assert_eq!(registry.get(4504).unwrap().rate_kbps(), 64);
        driver.stop().await.unwrap();
    }

    #[test]
    fn tc_desired_set_keeps_udp_filters_when_relay_is_marked() {
        let tc_manager = Arc::new(ProbeTcManager::default());
        let mut state = RunState {
            available_devs: vec!["eth0".to_owned()],
            shaper: ShaperBackend::Tc(tc_manager),
            ..RunState::default()
        };
        let mut desired = DesiredSlots::new();
        desired.insert(
            4507,
            SlotDesired {
                port: 4507,
                bind: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                udp_relay_mark: Some(0x102),
                rate_kbps: 512,
                auth: SlotAuth::Eih {
                    server_psk: [9u8; PSK_LEN],
                    users: Vec::new(),
                },
            },
        );

        let classes = build_ss_tc_desired_set(&mut state, &desired).expect("desired set");

        assert_eq!(
            classes
                .iter()
                .map(|class| &class.filter)
                .collect::<Vec<_>>(),
            vec![
                &FilterSpec::TcpSrcPort(4507),
                &FilterSpec::UdpSrcPort(4507),
                &FilterSpec::TcpDstPort(4507),
                &FilterSpec::UdpDstPort(4507)
            ]
        );
    }

    #[test]
    fn do_swap_capacity_guard_rejects_over_4096_rated_slots() {
        let tc_manager = Arc::new(ProbeTcManager::default());
        let mut state = RunState {
            available_devs: vec!["eth0".to_owned()],
            shaper: ShaperBackend::Tc(tc_manager),
            ..RunState::default()
        };
        state.server_psk = Some([9u8; PSK_LEN]);
        state.running = true;
        let mut desired = DesiredSlots::new();
        for offset in 0..=TcOwner::SsDriver.ranges().capacity() {
            let port = 4_433 + u16::try_from(offset).expect("test port offset fits u16");
            desired.insert(
                port,
                SlotDesired {
                    port,
                    bind: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                    udp_relay_mark: None,
                    rate_kbps: 64,
                    auth: SlotAuth::Eih {
                        server_psk: [9u8; PSK_LEN],
                        users: Vec::new(),
                    },
                },
            );
        }

        let err = build_ss_tc_desired_set(&mut state, &desired).expect_err("capacity guard");

        assert!(
            err.to_string().contains("owner range supports 4096"),
            "got: {err}"
        );
    }

    #[test]
    fn tc_desired_set_allocates_collision_free_class_ids_across_4096_boundary() {
        let tc_manager = Arc::new(ProbeTcManager::default());
        let mut state = RunState {
            available_devs: vec!["eth0".to_owned()],
            shaper: ShaperBackend::Tc(tc_manager),
            ..RunState::default()
        };
        let mut desired = DesiredSlots::new();
        for port in [4433, 8529] {
            desired.insert(
                port,
                SlotDesired {
                    port,
                    bind: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                    udp_relay_mark: None,
                    rate_kbps: 64,
                    auth: SlotAuth::Eih {
                        server_psk: [9u8; PSK_LEN],
                        users: Vec::new(),
                    },
                },
            );
        }

        let classes = build_ss_tc_desired_set(&mut state, &desired).expect("desired set");

        let egress_class_ids = classes
            .iter()
            .filter(|class| {
                class.direction == Direction::Egress
                    && matches!(class.filter, FilterSpec::TcpSrcPort(_))
            })
            .map(|class| class.class_id)
            .collect::<Vec<_>>();
        let ranges = TcOwner::SsDriver.ranges();
        assert_eq!(egress_class_ids.len(), 2);
        assert_ne!(egress_class_ids[0], egress_class_ids[1]);
        assert!(egress_class_ids
            .iter()
            .all(|class_id| *class_id >= ranges.class_min && *class_id <= ranges.class_max));
    }

    #[test]
    fn class_id_allocator_keeps_port_assignment_across_clear_and_readd() {
        let mut class_ids = SsClassIdAllocator::default();
        let available_devs = vec!["eth0".to_owned()];
        let first = build_ss_tc_desired_set_for_rates(
            &available_devs,
            &mut class_ids,
            [tc_slot(8529, 64, true)],
            true,
            None,
        )
        .expect("initial desired set")[0]
            .class_id;

        let clear = build_ss_tc_desired_set_for_rates(
            &available_devs,
            &mut class_ids,
            Vec::<SsTcSlotRate>::new(),
            true,
            None,
        )
        .expect("clear desired set");
        let second = build_ss_tc_desired_set_for_rates(
            &available_devs,
            &mut class_ids,
            [tc_slot(8529, 64, true)],
            true,
            None,
        )
        .expect("readd desired set")[0]
            .class_id;

        assert!(clear.is_empty());
        assert_eq!(first, second);
    }

    #[test]
    fn class_id_allocator_reuses_range_after_many_teardown_releases() {
        let mut class_ids = SsClassIdAllocator::default();
        let available_devs = vec!["eth0".to_owned()];
        let ranges = TcOwner::SsDriver.ranges();

        for offset in 0..=ranges.capacity() {
            let port = 4_433u16 + u16::try_from(offset).expect("test port offset fits u16");
            build_ss_tc_desired_set_for_rates(
                &available_devs,
                &mut class_ids,
                [tc_slot(port, 64, true)],
                true,
                None,
            )
            .expect("rated desired set");
            let clear = build_ss_tc_desired_set_for_rates(
                &available_devs,
                &mut class_ids,
                Vec::<SsTcSlotRate>::new(),
                true,
                None,
            )
            .expect("clear desired set");
            assert!(clear.is_empty());
            class_ids.release_unreferenced(std::iter::empty::<u16>());
        }

        let next_port =
            4_433u16 + u16::try_from(ranges.capacity() + 1).expect("test port offset fits u16");
        let classes = build_ss_tc_desired_set_for_rates(
            &available_devs,
            &mut class_ids,
            [tc_slot(next_port, 64, true)],
            true,
            None,
        )
        .expect("new rated port after allocator churn");

        assert!(!classes.is_empty());
    }

    #[tokio::test]
    async fn client_material_uses_user_port_override() {
        let (driver, _dir) = test_driver(4499).await;
        create_ss_user(&driver, "u1", "alice", 1, Some(4500)).await;
        {
            let mut state = driver.inner.state.write().await;
            state.running = false;
        }

        let material = driver.user_client_material("u1").await.expect("material");
        assert!(
            material.url.contains("example.test:4500"),
            "got: {}",
            material.url
        );

        let rotated = driver.rotate_user("u1").await.expect("rotate");
        assert!(
            rotated.url.contains("example.test:4500"),
            "got: {}",
            rotated.url
        );
    }

    #[tokio::test]
    async fn do_swap_adds_and_removes_port_in_one_pass() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let (driver, _dir) = test_driver(4499).await;
        create_ss_user(&driver, "u1", "alice", 1, None).await;
        do_swap(&driver.inner).await.expect("initial swap");

        let ss = SsRepo::new(&driver.inner.db);
        assert!(ss.set_port("u1", Some(4500)).await.expect("move u1"));
        create_ss_user(&driver, "u2", "bob", 2, None).await;
        do_swap(&driver.inner).await.expect("swap");

        assert_eq!(
            port_users(driver.slots_snapshot().await),
            vec![
                (4499, vec!["bob".to_owned()]),
                (4500, vec!["alice".to_owned()])
            ]
        );
        assert_eq!(spawn_call_count(4500), 1);
        assert_eq!(spawn_call_count(4499), 2);
        driver.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn do_swap_no_op_when_db_state_unchanged() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let (driver, _dir) = test_driver(4511).await;
        create_ss_user(&driver, "u1", "alice", 1, None).await;
        do_swap(&driver.inner).await.expect("initial swap");
        let builds = spawn_call_count(4511);

        do_swap(&driver.inner).await.expect("unchanged swap");

        assert_eq!(spawn_call_count(4511), builds);
        driver.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn do_swap_rebuilds_default_slot_when_users_added_to_it() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let (driver, _dir) = test_driver(4512).await;
        create_ss_user(&driver, "u1", "alice", 1, None).await;

        do_swap(&driver.inner).await.expect("swap");

        assert_eq!(spawn_call_count(4512), 1);
        assert_eq!(
            port_users(driver.slots_snapshot().await),
            vec![(4512, vec!["alice".to_owned()])]
        );
        driver.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn do_swap_rebuilds_only_the_changed_slot() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let (driver, _dir) = test_driver(4513).await;
        create_ss_user(&driver, "u1", "alice", 1, None).await;
        create_ss_user(&driver, "u2", "bob", 2, Some(4500)).await;
        do_swap(&driver.inner).await.expect("initial swap");

        rotate_ss_psk(&driver, "u2", 3).await;
        do_swap(&driver.inner).await.expect("rebuild swap");

        assert_eq!(spawn_call_count(4513), 1);
        assert_eq!(spawn_call_count(4500), 2);
        driver.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn do_swap_add_failure_leaves_port_absent() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let (driver, _dir) = test_driver(4514).await;
        create_ss_user(&driver, "u1", "alice", 1, None).await;
        do_swap(&driver.inner).await.expect("initial swap");

        create_ss_user(&driver, "u2", "bob", 2, Some(4500)).await;
        fail_next_spawn_for_port(4500);
        let err = do_swap(&driver.inner).await.expect_err("add should fail");

        assert!(err.to_string().contains("mock ss spawn failure"));
        assert_eq!(
            port_users(driver.slots_snapshot().await),
            vec![(4514, vec!["alice".to_owned()])]
        );
        driver.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn set_listen_add_failure_restores_previous_default_not_override_slot() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let old_default = 4518;
        let override_port = 4500;
        let new_default = 4519;
        let (driver, _dir) = test_driver(old_default).await;
        create_ss_user(&driver, "u1", "alice", 1, None).await;
        create_ss_user(&driver, "u2", "bob", 2, Some(override_port)).await;
        do_swap(&driver.inner).await.expect("initial swap");
        driver.spawn_apply_loop().await.expect("spawn apply loop");

        fail_next_spawn_for_port(new_default);
        let err = driver
            .set_listen(None, Some(new_default), None)
            .await
            .expect_err("default add should fail");

        assert!(err.to_string().contains("mock ss spawn failure"));
        assert_eq!(driver.listen_port().await, old_default);
        assert_eq!(
            port_users(driver.slots_snapshot().await),
            vec![
                (override_port, vec!["bob".to_owned()]),
                (old_default, vec!["alice".to_owned()])
            ]
        );
        driver.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn do_swap_rebuild_failure_restores_previous_slot() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let (driver, _dir) = test_driver(4515).await;
        create_ss_user(&driver, "u1", "alice", 1, Some(4500)).await;
        do_swap(&driver.inner).await.expect("initial swap");

        rotate_ss_psk(&driver, "u1", 2).await;
        fail_next_spawn_for_port(4500);
        let err = do_swap(&driver.inner)
            .await
            .expect_err("rebuild should fail");

        assert!(err.to_string().contains("mock ss spawn failure"));
        let state = driver.inner.state.read().await;
        let slot = state.slots.get(&4500).expect("restored slot");
        assert_eq!(slot.users[0].user_id, "u1");
        assert_eq!(
            eih_users(&slot.applied),
            vec![("u1".to_owned(), [1u8; PSK_LEN])]
        );
        assert_eq!(slot.users[0].user_name.as_ref(), "alice");
        drop(state);
        driver.stop().await.expect("stop");
    }

    #[test]
    #[ignore = "RunState has no unhealthy flag to assert after shutdown task errors yet"]
    fn do_swap_remove_failure_logs_and_marks_unhealthy() {
        // TODO(SS-001): add a shutdown-failure hook once driver health has an observable state.
    }

    #[tokio::test]
    async fn do_swap_active_users_sums_across_slots() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let (driver, _dir) = test_driver(4516).await;
        create_ss_user(&driver, "u1", "alice", 1, None).await;
        create_ss_user(&driver, "u2", "bob", 2, None).await;
        create_ss_user(&driver, "u3", "cara", 3, Some(4500)).await;

        do_swap(&driver.inner).await.expect("swap");

        let state = driver.inner.state.read().await;
        assert_eq!(state.active_users, 3);
        drop(state);
        assert_eq!(driver.inner.metrics.active_users.load(Ordering::Relaxed), 3);
        driver.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn do_swap_resets_last_rx_tx_for_rebuilt_slot_only() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let (driver, _dir) = test_driver(4517).await;
        create_ss_user(&driver, "u1", "alice", 1, None).await;
        create_ss_user(&driver, "u2", "bob", 2, Some(4500)).await;
        do_swap(&driver.inner).await.expect("initial swap");
        {
            let mut state = driver.inner.state.write().await;
            let default = state.slots.get_mut(&4517).expect("default slot");
            default.last_rx = 100;
            default.last_tx = 200;
            let changed = state.slots.get_mut(&4500).expect("changed slot");
            changed.last_rx = 300;
            changed.last_tx = 400;
        }

        rotate_ss_psk(&driver, "u2", 3).await;
        do_swap(&driver.inner).await.expect("rebuild swap");

        let state = driver.inner.state.read().await;
        let default = state.slots.get(&4517).expect("default slot");
        let changed = state.slots.get(&4500).expect("changed slot");
        assert_eq!((default.last_rx, default.last_tx), (100, 200));
        assert_eq!((changed.last_rx, changed.last_tx), (0, 0));
        drop(state);
        driver.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn do_swap_adds_new_port() {
        let (driver, _dir) = test_driver(4433).await;
        create_ss_user(&driver, "u1", "alice", 1, Some(4434)).await;

        do_swap(&driver.inner).await.expect("swap");

        {
            let state = driver.inner.state.read().await;
            let slot = state.slots.get(&4434).expect("4434 slot");
            assert_eq!(slot.users.len(), 1);
            assert_eq!(slot.users[0].user_id, "u1");
            assert_eq!(eih_users(&slot.applied).len(), 1);
            assert_eq!(eih_users(&slot.applied)[0].0, "u1");
            assert_eq!(slot.users[0].user_name.as_ref(), "alice");
            assert_eq!(state.active_users, 1);
        }
        let reloads = driver.inner.metrics.reload_count.load(Ordering::Relaxed);

        do_swap(&driver.inner).await.expect("idempotent swap");

        assert_eq!(
            driver.inner.metrics.reload_count.load(Ordering::Relaxed),
            reloads,
            "unchanged desired state must not reload"
        );
        driver.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn do_swap_refreshes_display_names_for_unchanged_and_rate_only_runtime() {
        let _guard = spawn_server_mock_lock().lock().await;
        reset_spawn_server_mock();
        let (driver, _dir) = test_driver(4433).await;
        create_ss_user(&driver, "u1", "alice", 1, Some(4434)).await;
        do_swap(&driver.inner).await.unwrap();
        let initial_spawns = spawn_call_count(4434);
        for (name, rate) in [("alicia", 0), ("ally", 50)] {
            nsp_db::UsersRepo::new(&driver.inner.db)
                .rename("u1", name)
                .await
                .unwrap();
            SsRepo::new(&driver.inner.db)
                .set_rate("u1", rate)
                .await
                .unwrap();
            do_swap(&driver.inner).await.unwrap();
            let state = driver.inner.state.read().await;
            let slot = state.slots.get(&4434).unwrap();
            assert_eq!(eih_users(&slot.applied), vec![("u1".into(), [1; PSK_LEN])]);
            assert_eq!(slot.users[0].user_name.as_ref(), name);
            assert_eq!(slot.applied.rate_kbps, rate);
            drop(state);
            assert_eq!(spawn_call_count(4434), initial_spawns);
            let snapshot = driver.slots_snapshot().await;
            assert_eq!(
                snapshot
                    .iter()
                    .find(|slot| slot.port == 4434)
                    .unwrap()
                    .users,
                [name]
            );
        }
        driver.stop().await.unwrap();
    }

    #[tokio::test]
    async fn do_swap_removes_port() {
        let (driver, _dir) = test_driver(4433).await;
        create_ss_user(&driver, "u1", "alice", 1, Some(4434)).await;
        do_swap(&driver.inner).await.expect("initial swap");

        let ss = SsRepo::new(&driver.inner.db);
        assert!(ss.set_port("u1", None).await.expect("clear port"));
        do_swap(&driver.inner).await.expect("swap after port clear");

        {
            let state = driver.inner.state.read().await;
            let ports = state.slots.keys().copied().collect::<BTreeSet<_>>();
            assert_eq!(ports, BTreeSet::from([4433]));
            let slot = state.slots.get(&4433).expect("default slot");
            assert_eq!(slot.users.len(), 1);
            assert_eq!(slot.users[0].user_id, "u1");
            assert_eq!(eih_users(&slot.applied)[0].0, "u1");
            assert_eq!(slot.users[0].user_name.as_ref(), "alice");
            assert_eq!(state.active_users, 1);
        }
        driver.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn do_swap_rebuilds_changed_port() {
        let (driver, _dir) = test_driver(4434).await;
        create_ss_user(&driver, "u1", "alice", 1, None).await;
        do_swap(&driver.inner).await.expect("initial swap");
        {
            let mut state = driver.inner.state.write().await;
            state.last_rx = 10;
            state.last_tx = 20;
        }

        create_ss_user(&driver, "u2", "bob", 2, None).await;
        do_swap(&driver.inner).await.expect("rebuild swap");

        {
            let state = driver.inner.state.read().await;
            let slot = state.slots.get(&4434).expect("4434 slot");
            let names = eih_users(&slot.applied)
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>();
            assert_eq!(names, vec!["u1", "u2"]);
            assert_eq!(
                slot.users
                    .iter()
                    .map(|user| user.user_name.as_ref())
                    .collect::<Vec<_>>(),
                vec!["alice", "bob"]
            );
            assert_eq!(eih_users(&slot.applied)[0].1, [1; PSK_LEN]);
            assert_eq!(eih_users(&slot.applied)[1].1, [2; PSK_LEN]);
            assert_eq!(state.active_users, 2);
            assert_eq!(state.last_rx, 0);
            assert_eq!(state.last_tx, 0);
        }
        driver.stop().await.expect("stop");
    }

    #[test]
    fn ss_driver_consults_marker_on_connect() {
        struct MockMarker {
            called: AtomicUsize,
        }

        impl SplitMarker for MockMarker {
            fn mark_for(&self, dst: IpAddr) -> Option<u32> {
                assert_eq!(dst, IpAddr::V4("1.2.3.4".parse().unwrap()));
                self.called.fetch_add(1, Ordering::Relaxed);
                Some(0x100)
            }
        }

        let marker = MockMarker {
            called: AtomicUsize::new(0),
        };
        let socket = TcpSocket::new_v4().unwrap();
        apply_ss_socket_mark_for_connect(&socket, IpAddr::V4("1.2.3.4".parse().unwrap()), &marker)
            .unwrap();

        assert_eq!(marker.called.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn authenticated_user_registration_and_udp_revocation_preserve_other_tcp_sessions() {
        use shadowsocks_service::shadowsocks::{
            config::ServerType,
            context::Context,
            relay::{tcprelay::ProxyClientStream, udprelay::ProxySocket},
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let method = "2022-blake3-aes-128-gcm".parse().unwrap();
        let root = [1; PSK_LEN];
        let alice_key = [2; PSK_LEN];
        let bob_key = [3; PSK_LEN];
        let cfg = build_service_config(
            "127.0.0.1".parse().unwrap(),
            0,
            method,
            &SlotAuth::Eih {
                server_psk: root,
                users: vec![("alice".into(), alice_key), ("bob".into(), bob_key)],
            },
        )
        .unwrap();
        let (_, server) = build_single_server_with_marker(
            cfg,
            Arc::new(NoopMarker),
            None,
            Context::new_shared(ServerType::Server),
            SlotRuntime::default(),
        )
        .await
        .unwrap();
        let tcp_addr = server.tcp.as_ref().unwrap().listener.local_addr().unwrap();
        let udp_addr = server
            .udp
            .as_ref()
            .unwrap()
            .proxy
            .listener
            .local_addr()
            .unwrap();
        let sessions = server.managed_sessions.clone();
        let alice_sessions = sessions
            .users
            .lock()
            .await
            .get(alice_key.as_slice())
            .unwrap()
            .clone();
        let bob_sessions = sessions
            .users
            .lock()
            .await
            .get(bob_key.as_slice())
            .unwrap()
            .clone();
        let server_task = tokio::spawn(server.run());
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = echo.accept().await.unwrap();
                tokio::spawn(async move {
                    let (mut read, mut write) = stream.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
        let client_config = |addr, key: &[u8]| {
            ServerConfig::new(
                addr,
                format!("{}:{}", B64.encode(root), B64.encode(key)),
                method,
            )
            .unwrap()
        };
        let mut alice = ProxyClientStream::connect(
            Context::new_shared(ServerType::Local),
            &client_config(tcp_addr, &alice_key),
            target,
        )
        .await
        .unwrap();
        let mut bob = ProxyClientStream::connect(
            Context::new_shared(ServerType::Local),
            &client_config(tcp_addr, &bob_key),
            target,
        )
        .await
        .unwrap();
        for stream in [&mut alice, &mut bob] {
            stream.write_all(b"before").await.unwrap();
            let mut bytes = [0; 6];
            tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&bytes, b"before");
        }
        assert_eq!(alice_sessions.tasks.len(), 1);
        assert_eq!(bob_sessions.tasks.len(), 1);
        assert_eq!(alice_sessions.user.key(), alice_key);
        assert_eq!(bob_sessions.user.key(), bob_key);
        let echo_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_target = Address::SocketAddress(echo_udp.local_addr().unwrap());
        let udp_echo_task = tokio::spawn(async move {
            let mut bytes = [0; 128];
            loop {
                let (n, peer) = echo_udp.recv_from(&mut bytes).await.unwrap();
                echo_udp.send_to(&bytes[..n], peer).await.unwrap();
            }
        });
        let udp = ProxySocket::connect(
            Context::new_shared(ServerType::Local),
            &client_config(udp_addr, &alice_key),
        )
        .await
        .unwrap();
        let mut control = SsDriver::acceptance_udp_control();
        udp.send_with_ctrl(&udp_target, &control, b"before")
            .await
            .unwrap();
        let mut bytes = [0; 128];
        let (n, _, _) = tokio::time::timeout(Duration::from_secs(2), udp.recv(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&bytes[..n], b"before");
        let bob_udp = ProxySocket::connect(
            Context::new_shared(ServerType::Local),
            &client_config(udp_addr, &bob_key),
        )
        .await
        .unwrap();
        let mut bob_control = SsDriver::acceptance_udp_control();
        bob_udp
            .send_with_ctrl(&udp_target, &bob_control, b"before")
            .await
            .unwrap();
        let (n, _, _) = tokio::time::timeout(Duration::from_secs(2), bob_udp.recv(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&bytes[..n], b"before");
        sessions.cancel_user(&alice_key).await;
        sessions.restart_udp().await.unwrap();
        assert!(alice_sessions.tasks.is_empty());
        assert_eq!(bob_sessions.tasks.len(), 1);
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), alice.read(&mut bytes))
                .await
                .unwrap(),
            Ok(0) | Err(_)
        ));
        bob.write_all(b"after!").await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), bob.read_exact(&mut bytes[..6]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&bytes[..6], b"after!");
        control.packet_id += 1;
        udp.send_with_ctrl(&udp_target, &control, b"revoked")
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), udp.recv(&mut bytes))
                .await
                .is_err()
        );
        bob_control.packet_id += 1;
        bob_udp
            .send_with_ctrl(&udp_target, &bob_control, b"after!")
            .await
            .unwrap();
        let (n, _, _) = tokio::time::timeout(Duration::from_secs(2), bob_udp.recv(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            &bytes[..n],
            b"after!",
            "UDP service must remain usable for the retained user"
        );
        server_task.abort();
        let _ = server_task.await;
        assert!(
            sessions.restart_udp().await.is_err(),
            "lost UDP runtime must fail removal"
        );
        sessions.cancel.cancel();
        sessions.tasks.close();
        sessions.tasks.wait().await;
        echo_task.abort();
        udp_echo_task.abort();
    }

    #[tokio::test]
    async fn marked_server_keeps_udp_and_sets_relay_fwmark() {
        struct MarkingMarker;

        impl SplitMarker for MarkingMarker {
            fn udp_relay_mark(&self) -> Option<u32> {
                Some(0x102)
            }

            fn mark_for(&self, _dst: IpAddr) -> Option<u32> {
                Some(0x100)
            }
        }

        let method: CipherKind = "2022-blake3-aes-128-gcm".parse().unwrap();
        let psk = [1u8; PSK_LEN];
        let cfg = build_service_config(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            0,
            method,
            &SlotAuth::Eih {
                server_psk: psk,
                users: Vec::new(),
            },
        )
        .unwrap();

        let (_flow, server) = build_single_server_with_marker(
            cfg,
            Arc::new(MarkingMarker),
            None,
            Context::new_shared(ServerType::Server),
            SlotRuntime::default(),
        )
        .await
        .unwrap();

        assert!(server.tcp.is_some());
        assert_eq!(
            server.udp.as_ref().unwrap().connect_opts.fwmark,
            Some(0x102)
        );
    }

    #[tokio::test]
    async fn udp_relay_lets_the_kernel_fragment_outbound_datagrams() {
        struct RelayMarker;

        impl SplitMarker for RelayMarker {
            fn udp_relay_mark(&self) -> Option<u32> {
                Some(0x102)
            }

            fn mark_for(&self, _dst: IpAddr) -> Option<u32> {
                None
            }
        }

        let method: CipherKind = "2022-blake3-aes-128-gcm".parse().unwrap();
        let cfg = build_service_config(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            0,
            method,
            &SlotAuth::Eih {
                server_psk: [1u8; PSK_LEN],
                users: Vec::new(),
            },
        )
        .unwrap();

        let (_flow, server) = build_single_server_with_marker(
            cfg,
            Arc::new(RelayMarker),
            None,
            Context::new_shared(ServerType::Server),
            SlotRuntime::default(),
        )
        .await
        .unwrap();

        // A datagram larger than the egress path (a QUIC initial over a
        // WireGuard upstream) is fragmented instead of failing with EMSGSIZE.
        assert!(
            server
                .udp
                .as_ref()
                .unwrap()
                .connect_opts
                .udp
                .allow_fragmentation
        );
    }

    #[tokio::test]
    async fn legacy_udp_relay_carries_split_mark() {
        let marker = Arc::new(SlotMarker {
            outbound: Arc::new(NoopMarker),
            udp_relay_mark: Some(0x302),
        });
        let method = "chacha20-ietf-poly1305".parse().unwrap();
        let cfg = build_service_config(
            "127.0.0.1".parse().unwrap(),
            0,
            method,
            &SlotAuth::Legacy {
                method,
                user_id: "legacy".into(),
                password: "test-password".into(),
            },
        )
        .unwrap();
        let (_, server) = build_single_server_with_marker(
            cfg,
            marker,
            None,
            Context::new_shared(ServerType::Server),
            SlotRuntime::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            server.udp.as_ref().unwrap().connect_opts.fwmark,
            Some(0x302)
        );
    }

    #[tokio::test]
    async fn marked_server_keeps_udp_for_noop_marker() {
        let method: CipherKind = "2022-blake3-aes-128-gcm".parse().unwrap();
        let psk = [1u8; PSK_LEN];
        let cfg = build_service_config(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            0,
            method,
            &SlotAuth::Eih {
                server_psk: psk,
                users: Vec::new(),
            },
        )
        .unwrap();

        let (_flow, server) = build_single_server_with_marker(
            cfg,
            Arc::new(NoopMarker),
            None,
            Context::new_shared(ServerType::Server),
            SlotRuntime::default(),
        )
        .await
        .unwrap();

        assert!(server.tcp.is_some());
        assert!(server.udp.is_some());
    }

    #[test]
    fn build_service_config_accepts_zero_users() {
        let method: CipherKind = "2022-blake3-aes-128-gcm".parse().unwrap();
        let psk = [1u8; PSK_LEN];
        let cfg = build_service_config(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            0, // OS-assigned port; we only check it builds
            method,
            &SlotAuth::Eih {
                server_psk: psk,
                users: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(cfg.server.len(), 1);
        let manager = cfg.server[0]
            .config
            .user_manager()
            .expect("empty user manager");
        assert_eq!(manager.users_iter().count(), 0);
    }

    #[test]
    fn build_service_config_accepts_multiple_users() {
        let method: CipherKind = "2022-blake3-aes-128-gcm".parse().unwrap();
        let psk = [1u8; PSK_LEN];
        let users = vec![
            ("alice".to_string(), [2u8; PSK_LEN]),
            ("bob".to_string(), [3u8; PSK_LEN]),
        ];
        let cfg = build_service_config(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            0,
            method,
            &SlotAuth::Eih {
                server_psk: psk,
                users,
            },
        )
        .unwrap();
        assert_eq!(cfg.server.len(), 1);
    }
}
