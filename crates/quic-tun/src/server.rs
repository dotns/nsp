use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroU32,
    sync::{
        atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use arc_swap::{ArcSwap, ArcSwapOption};
use async_trait::async_trait;
use bytes::Bytes;
use dashmap::DashMap;
use futures::FutureExt;
use governor::{DefaultDirectRateLimiter, Quota, RateLimiter};
use quinn::{Connection, Endpoint, IdleTimeout, RecvStream, SendStream, TransportConfig, VarInt};
use subtle::ConstantTimeEq;
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot, Mutex as AsyncMutex},
    task::JoinHandle,
    time::{self, Instant},
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::proto::{
    read_control_preamble, read_stream_frame, write_stream_frame, ControlMsg, DenyReason,
    ProtoError, ProtoMode, ALPN_NSPWG,
};

const AUTH_FAILED_CODE: u32 = 0x01;
const IDLE_CODE: u32 = 0x02;
const RATE_LIMITED_CODE: u32 = 0x03;
const SERVER_BUSY_CODE: u32 = 0x04;
const BRIDGE_REAP_CODE: u32 = 0x05;
const MIN_DATAGRAM_SIZE: usize = 1280;
const DEFAULT_DATAGRAM_BUFFER_BYTES: usize = 1024 * 1024;
const DEFAULT_HELLO_RATE_MAX_PER_IP_ENTRIES: u32 = 4096;
const HELLO_RATE_IDLE_EVICT_SECS: i64 = 60;
const ACTIVE_MISMATCH_POLL: Duration = Duration::from_millis(100);
const REAPER_POLL_FLOOR: Duration = Duration::from_secs(1);
const PMTU_WINDOW: Duration = Duration::from_secs(30);
const PMTU_TOO_BIG_THRESHOLD: usize = 8;
const UDP_BUFFER_BYTES: usize = 65_536;
const INITIAL_MTU: u16 = 1500;

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct BridgeSlotKey(pub [u8; 32]);

#[derive(Debug)]
pub struct BridgeReap {
    pub bridge_slot_key: BridgeSlotKey,
    pub reason: BridgeReapReason,
    pub acknowledged: Option<oneshot::Sender<()>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BridgeReapReason {
    /// `tunnel_enabled` flipped to false.
    Disabled,
    /// The peer's tunnel PSK rotated.
    Rotated,
    /// Manual administrative close.
    AdminClose,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PskIdentity {
    pub peer_id: String,
    pub bridge_slot_key: BridgeSlotKey,
}

#[derive(thiserror::Error, Debug)]
pub enum PskResolveError {
    #[error("storage error: {0}")]
    Storage(String),
}

#[async_trait]
pub trait PskResolver: Send + Sync + 'static {
    async fn resolve(&self, psk: &[u8; 32]) -> Result<Option<PskIdentity>, PskResolveError>;
}

#[derive(Clone, Debug, Default)]
pub struct InMemoryPskResolver(pub HashMap<[u8; 32], PskIdentity>);

impl InMemoryPskResolver {
    #[must_use]
    pub fn new(entries: HashMap<[u8; 32], PskIdentity>) -> Self {
        Self(entries)
    }
}

#[async_trait]
impl PskResolver for InMemoryPskResolver {
    async fn resolve(&self, psk: &[u8; 32]) -> Result<Option<PskIdentity>, PskResolveError> {
        let mut found = None;
        let mut matched = subtle::Choice::from(0);
        for (candidate, identity) in &self.0 {
            let eq = candidate.ct_eq(psk);
            matched |= eq;
            if bool::from(eq) {
                found = Some(identity.clone());
            }
        }
        let _ = bool::from(matched);
        Ok(found)
    }
}

#[non_exhaustive]
pub struct ServerArgs {
    pub listen: SocketAddr,
    pub upstream: SocketAddr,
    pub tls_quic: Arc<rustls::ServerConfig>,
    pub psk_resolver: Arc<dyn PskResolver>,
    pub limits: TunnelLimits,
    pub hello_rate: HelloRateLimits,
    pub mode_override: ModeOverride,
    pub enabled: bool,
    pub metrics: MetricsHandle,
    pub ready: Option<oneshot::Sender<Result<(), ServerError>>>,
    pub bridge_reap: mpsc::Receiver<BridgeReap>,
    pub cancel: CancellationToken,
    /// Test seam for deterministic PMTU downgrade coverage; production callers pass `None`.
    #[doc(hidden)]
    pub datagram_size_override: Option<Arc<dyn Fn() -> Option<usize> + Send + Sync>>,
}

impl ServerArgs {
    #[must_use]
    pub fn new(
        listen: SocketAddr,
        upstream: SocketAddr,
        tls_quic: Arc<rustls::ServerConfig>,
        psk_resolver: Arc<dyn PskResolver>,
        bridge_reap: mpsc::Receiver<BridgeReap>,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            listen,
            upstream,
            tls_quic,
            psk_resolver,
            limits: TunnelLimits::default(),
            hello_rate: HelloRateLimits::default(),
            mode_override: ModeOverride::default(),
            enabled: true,
            metrics: noop_metrics(),
            ready: None,
            bridge_reap,
            cancel,
            datagram_size_override: None,
        }
    }

    #[must_use]
    pub fn with_limits(mut self, value: TunnelLimits) -> Self {
        self.limits = value;
        self
    }

    #[must_use]
    pub fn with_hello_rate(mut self, value: HelloRateLimits) -> Self {
        self.hello_rate = value;
        self
    }

    #[must_use]
    pub fn with_mode_override(mut self, value: ModeOverride) -> Self {
        self.mode_override = value;
        self
    }

    #[must_use]
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    #[must_use]
    pub fn with_metrics(mut self, value: MetricsHandle) -> Self {
        self.metrics = value;
        self
    }

    #[must_use]
    pub fn with_ready(mut self, tx: oneshot::Sender<Result<(), ServerError>>) -> Self {
        self.ready = Some(tx);
        self
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_datagram_size_override(
        mut self,
        value: Arc<dyn Fn() -> Option<usize> + Send + Sync>,
    ) -> Self {
        self.datagram_size_override = Some(value);
        self
    }
}

/// Initial transport-mode preference for the server HelloAck.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ModeOverride {
    /// Preserve the existing behavior: pick datagram only when QUIC reports
    /// an initial datagram size of at least 1280 bytes.
    #[default]
    Auto,
    /// Start in datagram mode. Runtime PMTU shrinkage can still trigger the
    /// existing datagram-to-stream downgrade path for this connection.
    ForceDatagram,
    /// Start in stream mode, so the datagram PMTU downgrade path is never
    /// entered for this connection.
    ForceStream,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TunnelLimits {
    pub max_conns: usize,
    pub idle_timeout_secs: u64,
    pub max_streams_per_conn: u32,
}

impl Default for TunnelLimits {
    fn default() -> Self {
        Self {
            max_conns: 1024,
            idle_timeout_secs: 60,
            max_streams_per_conn: 4,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HelloRateLimits {
    pub per_ip_per_min: u32,
    pub global_per_min: u32,
    pub max_per_ip_entries: u32,
}

impl Default for HelloRateLimits {
    fn default() -> Self {
        Self {
            per_ip_per_min: 30,
            global_per_min: 600,
            max_per_ip_entries: DEFAULT_HELLO_RATE_MAX_PER_IP_ENTRIES,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GatewayPolicy {
    pub enabled: bool,
    pub limits: TunnelLimits,
    pub hello_rate: HelloRateLimits,
    pub mode_override: ModeOverride,
}

#[derive(Clone)]
pub struct GatewayPolicyHandle {
    commands: mpsc::Sender<PolicyCommand>,
    current: Arc<ArcSwap<GatewayPolicy>>,
    bound_addr: Arc<ArcSwapOption<SocketAddr>>,
}

impl GatewayPolicyHandle {
    pub fn current(&self) -> GatewayPolicy {
        **self.current.load()
    }

    pub async fn apply(&self, policy: GatewayPolicy) -> Result<(), ServerError> {
        validate_policy(policy)?;
        let (reply, result) = oneshot::channel();
        self.commands
            .send(PolicyCommand { policy, reply })
            .await
            .map_err(|_| ServerError::Stopped)?;
        result.await.map_err(|_| ServerError::Stopped)?
    }
}

struct PolicyCommand {
    policy: GatewayPolicy,
    reply: oneshot::Sender<Result<(), ServerError>>,
}

struct BoundAddrGuard(Arc<ArcSwapOption<SocketAddr>>);

impl Drop for BoundAddrGuard {
    fn drop(&mut self) {
        self.0.store(None);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcceptResult {
    Accepted,
    DeniedAuth,
    DeniedBusy,
    DeniedRate,
}

#[derive(Clone, Copy, Debug)]
pub enum Direction {
    Upstream,
    Downstream,
}

#[derive(Clone, Copy, Debug)]
pub enum DropReason {
    TooBig,
    BufferFull,
}

#[derive(Clone, Copy, Debug)]
pub enum CloseReason {
    Finished,
}

#[derive(Clone, Copy, Debug)]
pub enum HandshakeFailureKind {
    Tls,
    Psk,
    Proto,
}

#[allow(deprecated)]
#[deprecated(note = "use AcceptResult")]
pub type DenyResult = AcceptResult;

#[allow(deprecated)]
#[deprecated(note = "use DropReason")]
pub type DatagramDropReason = DropReason;

pub trait MetricsSink: Send + Sync + 'static {
    fn connection_accepted(&self, _result: AcceptResult) {}
    fn connection_closed(&self, _reason: CloseReason) {}
    fn bytes_total(&self, _direction: Direction, _n: u64) {}
    fn datagram_drop(&self, _reason: DropReason) {}
    fn idle_close(&self) {}
    fn handshake_failure(&self, _kind: HandshakeFailureKind) {}
}

#[derive(Clone)]
pub struct MetricsHandle {
    sink: Arc<dyn MetricsSink>,
}

impl MetricsHandle {
    pub fn from_sink(sink: impl MetricsSink) -> Self {
        Self {
            sink: Arc::new(sink),
        }
    }

    pub fn connection_accepted(&self, result: AcceptResult) {
        self.sink.connection_accepted(result);
    }

    pub fn connection_closed(&self, reason: CloseReason) {
        self.sink.connection_closed(reason);
    }

    pub fn bytes_total(&self, direction: Direction, n: u64) {
        self.sink.bytes_total(direction, n);
    }

    pub fn datagram_drop(&self, reason: DropReason) {
        self.sink.datagram_drop(reason);
    }

    pub fn idle_close(&self) {
        self.sink.idle_close();
    }

    pub fn handshake_failure(&self, kind: HandshakeFailureKind) {
        self.sink.handshake_failure(kind);
    }

    pub fn record_connection(&self, result: AcceptResult) {
        self.connection_accepted(result);
    }

    pub fn add_bytes(&self, direction: Direction, n: u64) {
        self.bytes_total(direction, n);
    }

    pub fn record_datagram_drop(&self, reason: DropReason) {
        self.datagram_drop(reason);
    }

    pub fn record_idle_close(&self) {
        self.idle_close();
    }

    pub fn record_handshake_failure(&self, kind: HandshakeFailureKind) {
        self.handshake_failure(kind);
    }
}

pub fn noop_metrics() -> MetricsHandle {
    MetricsHandle::from_sink(NoopMetrics)
}

struct NoopMetrics;

impl MetricsSink for NoopMetrics {}

#[derive(thiserror::Error, Debug)]
pub enum ServerError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("quinn connection error: {0}")]
    Connection(#[from] quinn::ConnectionError),
    #[error("quinn transport config error: {0}")]
    TransportConfig(#[from] quinn::ConfigError),
    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),
    #[error("psk resolver error: {0}")]
    PskResolve(#[from] PskResolveError),
    #[error("tls config error: {0}")]
    TlsConfig(String),
    #[error("invalid limits: {0}")]
    InvalidLimits(String),
    #[error("QUIC server ALPN must be exactly nspwg/1")]
    AlpnConfigMismatch,
    #[error("QUIC server stopped")]
    Stopped,
}

pub struct RunningServer {
    pub cancel: CancellationToken,
    pub handle: JoinHandle<Result<(), ServerError>>,
    pub policy: GatewayPolicyHandle,
}

impl RunningServer {
    /// The active listener address after readiness or an acknowledged policy change.
    /// Returns `None` while the listener is disabled.
    #[must_use]
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.policy
            .bound_addr
            .load()
            .as_ref()
            .map(|address| **address)
    }
}

#[derive(thiserror::Error, Debug)]
pub enum ServerSpawnError {
    #[error("server failed to start: {0}")]
    Start(ServerError),
    #[error("server task exited before readiness")]
    ReadinessClosed,
    #[error("server did not become ready within {0:?}")]
    ReadinessTimeout(Duration),
}

/// Spawn the server and wait for the readiness signal before returning.
///
/// The nsp production gateway startup path and integration tests both use
/// this wrapper so bind failures and readiness timeouts exercise the same
/// propagation behavior.
pub async fn spawn(
    args: ServerArgs,
    readiness_timeout: Duration,
) -> Result<RunningServer, ServerSpawnError> {
    spawn_inner(args, readiness_timeout, None).await
}

/// Spawn initially using an already-bound UDP socket instead of binding `args.listen`.
/// The caller can retain another clone to own the address across server restarts.
/// Subsequent policy re-enablement binds the configured `args.listen` address.
///
/// # Errors
/// Returns the same readiness and startup errors as [`spawn`].
pub async fn spawn_with_socket(
    args: ServerArgs,
    socket: std::net::UdpSocket,
    readiness_timeout: Duration,
) -> Result<RunningServer, ServerSpawnError> {
    spawn_inner(args, readiness_timeout, Some(socket)).await
}

async fn spawn_inner(
    mut args: ServerArgs,
    readiness_timeout: Duration,
    socket: Option<std::net::UdpSocket>,
) -> Result<RunningServer, ServerSpawnError> {
    let cancel = args.cancel.clone();
    let current = Arc::new(ArcSwap::from_pointee(GatewayPolicy {
        enabled: args.enabled,
        limits: args.limits,
        hello_rate: args.hello_rate,
        mode_override: args.mode_override,
    }));
    let (commands, command_rx) = mpsc::channel(8);
    let bound_addr = Arc::new(ArcSwapOption::empty());
    let policy = GatewayPolicyHandle {
        commands,
        current: current.clone(),
        bound_addr: bound_addr.clone(),
    };
    let (ready_tx, ready_rx) = oneshot::channel();
    args.ready = Some(ready_tx);
    let mut handle = tokio::spawn(run_inner(args, command_rx, current, bound_addr, socket));

    match time::timeout(readiness_timeout, ready_rx).await {
        Ok(Ok(Ok(()))) => Ok(RunningServer {
            cancel,
            handle,
            policy,
        }),
        Ok(Ok(Err(err))) => {
            cleanup_failed_start(&cancel, &mut handle).await;
            Err(ServerSpawnError::Start(err))
        }
        Ok(Err(_)) => {
            cleanup_failed_start(&cancel, &mut handle).await;
            Err(ServerSpawnError::ReadinessClosed)
        }
        Err(_) => {
            cleanup_failed_start(&cancel, &mut handle).await;
            Err(ServerSpawnError::ReadinessTimeout(readiness_timeout))
        }
    }
}

async fn cleanup_failed_start(
    cancel: &CancellationToken,
    handle: &mut JoinHandle<Result<(), ServerError>>,
) {
    cancel.cancel();
    if time::timeout(Duration::from_secs(1), &mut *handle)
        .await
        .is_err()
    {
        handle.abort();
    }
}

struct ServerState {
    upstream: SocketAddr,
    psk_resolver: Arc<dyn PskResolver>,
    policy: Arc<ArcSwap<AppliedPolicy>>,
    metrics: MetricsHandle,
    slots: DashMap<BridgeSlotKey, Arc<BridgeSlot>>,
    next_conn_id: AtomicU64,
    active_conns: AtomicUsize,
    cancel: CancellationToken,
    datagram_size_override: Option<Arc<dyn Fn() -> Option<usize> + Send + Sync>>,
}

struct AppliedPolicy {
    config: GatewayPolicy,
    hello_limiter: Arc<HelloRateLimiter>,
}

struct BridgeSlot {
    bound_addr: SocketAddr,
    upstream_sock: Arc<UdpSocket>,
    active_conn: ArcSwapOption<ConnHandle>,
    active_lock: Mutex<()>,
    last_traffic: AtomicI64,
    cancel: CancellationToken,
}

struct ConnHandle {
    id: u64,
    cancel: CancellationToken,
}

struct BridgeRun {
    state: Arc<ServerState>,
    slot: Arc<BridgeSlot>,
    conn: Connection,
    control_send: Arc<AsyncMutex<SendStream>>,
    control_recv: RecvStream,
    conn_id: u64,
    conn_cancel: CancellationToken,
}

struct ActiveConnGuard {
    state: Arc<ServerState>,
    metrics_open: bool,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.state.active_conns.fetch_sub(1, Ordering::Relaxed);
        if self.metrics_open {
            self.state.metrics.connection_closed(CloseReason::Finished);
        }
    }
}

impl ActiveConnGuard {
    fn mark_metrics_open(&mut self) {
        self.metrics_open = true;
    }
}

struct PmtuDropWindow {
    too_big: VecDeque<Instant>,
    downgraded: bool,
}

impl PmtuDropWindow {
    fn new() -> Self {
        Self {
            too_big: VecDeque::new(),
            downgraded: false,
        }
    }

    fn record_too_big(&mut self, now: Instant) -> bool {
        while self
            .too_big
            .front()
            .is_some_and(|seen| now.duration_since(*seen) > PMTU_WINDOW)
        {
            self.too_big.pop_front();
        }
        self.too_big.push_back(now);
        if !self.downgraded && self.too_big.len() >= PMTU_TOO_BIG_THRESHOLD {
            self.downgraded = true;
            return true;
        }
        false
    }
}

struct HelloRateLimiter {
    global: Arc<DefaultDirectRateLimiter>,
    per_ip: DashMap<IpAddr, Arc<PerIpRateLimiter>>,
    per_ip_per_min: NonZeroU32,
    max_entries: usize,
    insert_lock: Mutex<()>,
}

struct PerIpRateLimiter {
    limiter: DefaultDirectRateLimiter,
    last_seen: AtomicI64,
}

impl HelloRateLimiter {
    fn new(limits: HelloRateLimits) -> Result<Self, ServerError> {
        let global_per_min = NonZeroU32::new(limits.global_per_min)
            .ok_or_else(|| ServerError::InvalidLimits("global hello rate must be >= 1".into()))?;
        let per_ip_per_min = NonZeroU32::new(limits.per_ip_per_min)
            .ok_or_else(|| ServerError::InvalidLimits("per-IP hello rate must be >= 1".into()))?;
        if limits.per_ip_per_min > limits.global_per_min {
            return Err(ServerError::InvalidLimits(
                "per-IP hello rate must be <= global hello rate".into(),
            ));
        }
        if limits.max_per_ip_entries == 0 {
            return Err(ServerError::InvalidLimits(
                "max per-IP hello rate entries must be >= 1".into(),
            ));
        }

        Ok(Self {
            global: Arc::new(RateLimiter::direct(Quota::per_minute(global_per_min))),
            per_ip: DashMap::new(),
            per_ip_per_min,
            max_entries: limits.max_per_ip_entries as usize,
            insert_lock: Mutex::new(()),
        })
    }

    fn check(&self, ip: IpAddr) -> bool {
        let now = unix_now_secs();
        if let Some(per_ip) = self.per_ip.get(&ip).map(|entry| entry.value().clone()) {
            per_ip.last_seen.store(now, Ordering::Relaxed);
            return per_ip.limiter.check().is_ok() && self.global.check().is_ok();
        }

        let Ok(_guard) = self.insert_lock.lock() else {
            warn!("hello_rate_limiter_insert_lock_poisoned");
            return false;
        };
        if let Some(per_ip) = self.per_ip.get(&ip).map(|entry| entry.value().clone()) {
            per_ip.last_seen.store(now, Ordering::Relaxed);
            return per_ip.limiter.check().is_ok() && self.global.check().is_ok();
        }
        if self.per_ip.len() >= self.max_entries {
            self.evict_idle(now);
        }
        if self.per_ip.len() >= self.max_entries {
            let _ = self.global.check();
            warn!(
                ip = %ip,
                max_entries = self.max_entries,
                "hello_rate_limiter_per_ip_cap_reached"
            );
            return false;
        }

        let per_ip = Arc::new(PerIpRateLimiter {
            limiter: RateLimiter::direct(Quota::per_minute(self.per_ip_per_min)),
            last_seen: AtomicI64::new(now),
        });
        self.per_ip.insert(ip, per_ip.clone());

        per_ip.limiter.check().is_ok() && self.global.check().is_ok()
    }

    fn evict_idle(&self, now: i64) {
        let idle_before = now.saturating_sub(HELLO_RATE_IDLE_EVICT_SECS);
        let victim = self.per_ip.iter().find_map(|entry| {
            (entry.value().last_seen.load(Ordering::Relaxed) <= idle_before).then_some(*entry.key())
        });
        if let Some(ip) = victim {
            self.per_ip.remove(&ip);
        }
    }
}

pub async fn run(args: ServerArgs) -> Result<(), ServerError> {
    let current = Arc::new(ArcSwap::from_pointee(GatewayPolicy {
        enabled: args.enabled,
        limits: args.limits,
        hello_rate: args.hello_rate,
        mode_override: args.mode_override,
    }));
    let (_commands, command_rx) = mpsc::channel(1);
    run_inner(
        args,
        command_rx,
        current,
        Arc::new(ArcSwapOption::empty()),
        None,
    )
    .await
}

async fn run_inner(
    mut args: ServerArgs,
    mut commands: mpsc::Receiver<PolicyCommand>,
    current: Arc<ArcSwap<GatewayPolicy>>,
    bound_addr: Arc<ArcSwapOption<SocketAddr>>,
    socket: Option<std::net::UdpSocket>,
) -> Result<(), ServerError> {
    let _bound_addr_guard = BoundAddrGuard(bound_addr.clone());
    if args.tls_quic.alpn_protocols.len() != 1
        || args.tls_quic.alpn_protocols[0].as_slice() != ALPN_NSPWG
    {
        let err = ServerError::AlpnConfigMismatch;
        signal_ready_error(&mut args.ready, &err);
        return Err(err);
    }
    let initial = GatewayPolicy {
        enabled: args.enabled,
        limits: args.limits,
        hello_rate: args.hello_rate,
        mode_override: args.mode_override,
    };
    if let Err(err) = validate_policy(initial) {
        signal_ready_error(&mut args.ready, &err);
        return Err(err);
    }
    let hello_limiter = match HelloRateLimiter::new(if initial.enabled {
        args.hello_rate
    } else {
        HelloRateLimits::default()
    }) {
        Ok(limiter) => limiter,
        Err(err) => {
            signal_ready_error(&mut args.ready, &err);
            return Err(err);
        }
    };

    let mut endpoint = if initial.enabled {
        match server_config(&args.tls_quic, initial)
            .and_then(|config| bind_endpoint(config, args.listen, socket.as_ref()))
        {
            Ok(endpoint) => Some(endpoint),
            Err(err) => {
                signal_ready_error(&mut args.ready, &err);
                return Err(err);
            }
        }
    } else {
        None
    };
    drop(socket);
    let state = Arc::new(ServerState {
        upstream: args.upstream,
        psk_resolver: args.psk_resolver,
        policy: Arc::new(ArcSwap::from_pointee(AppliedPolicy {
            config: initial,
            hello_limiter: Arc::new(hello_limiter),
        })),
        metrics: args.metrics,
        slots: DashMap::new(),
        next_conn_id: AtomicU64::new(1),
        active_conns: AtomicUsize::new(0),
        cancel: args.cancel.clone(),
        datagram_size_override: args.datagram_size_override,
    });

    if let Some(endpoint) = &endpoint {
        let address = endpoint.local_addr()?;
        bound_addr.store(Some(Arc::new(address)));
        info!(listen = %address, upstream = %state.upstream, "QUIC WG gateway listening");
    }
    signal_ready_ok(&mut args.ready);
    let reaper = tokio::spawn(reap_bridge_slots(state.clone()));
    let mut bridge_reap_closed = false;
    let mut commands_closed = false;

    loop {
        tokio::select! {
            biased;
            _ = args.cancel.cancelled() => {
                bound_addr.store(None);
                if let Some(endpoint) = endpoint.take() {
                    endpoint.close(VarInt::from_u32(IDLE_CODE), b"shutdown");
                }
                let _ = reaper.await;
                return Ok(());
            }
            command = commands.recv(), if !commands_closed => {
                match command {
                    Some(command) => {
                        let result = apply_policy(&args.tls_quic, args.listen, &state, &mut endpoint, command.policy).await;
                        if result.is_ok() {
                            let address = endpoint.as_ref().map(Endpoint::local_addr).transpose()?;
                            bound_addr.store(address.map(Arc::new));
                            current.store(Arc::new(command.policy));
                        }
                        let _ = command.reply.send(result);
                    }
                    None => commands_closed = true,
                }
            }
            incoming = async { endpoint.as_ref().expect("enabled endpoint").accept().await }, if endpoint.is_some() => {
                let Some(incoming) = incoming else { continue };
                let remote = incoming.remote_address();
                let state = state.clone();
                tokio::spawn(async move {
                    match incoming.await {
                        Ok(conn) => {
                            if let Err(err) = handle_connection(state.clone(), conn, remote).await {
                                warn!(%remote, error = ?err, "QUIC connection handler failed");
                            }
                        }
                        Err(err) => {
                            state.metrics.handshake_failure(HandshakeFailureKind::Tls);
                            warn!(%remote, error = ?err, "QUIC handshake failed");
                        }
                    }
                });
            }
            reap = args.bridge_reap.recv(), if !bridge_reap_closed => {
                match reap {
                    Some(reap) => reap_bridge_slot(&state, reap),
                    None => bridge_reap_closed = true,
                }
            }
        }
    }
}

fn validate_policy(policy: GatewayPolicy) -> Result<(), ServerError> {
    if policy.enabled {
        validate_limits(policy.limits)?;
        let _ = HelloRateLimiter::new(policy.hello_rate)?;
        let _ = u32::try_from(policy.limits.idle_timeout_secs.saturating_mul(1000))
            .map_err(|_| ServerError::InvalidLimits("idle timeout too large".into()))?;
    }
    Ok(())
}

fn server_config(
    tls: &rustls::ServerConfig,
    policy: GatewayPolicy,
) -> Result<quinn::ServerConfig, ServerError> {
    let quic_tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls.clone())
        .map_err(|err| ServerError::TlsConfig(err.to_string()))?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
    let mut transport = TransportConfig::default();
    let idle_ms = u32::try_from(policy.limits.idle_timeout_secs.saturating_mul(1000))
        .map_err(|_| ServerError::InvalidLimits("idle timeout too large".into()))?;
    transport.max_idle_timeout(Some(IdleTimeout::from(VarInt::from_u32(idle_ms))));
    transport.max_concurrent_bidi_streams(VarInt::from_u32(policy.limits.max_streams_per_conn));
    transport.initial_mtu(INITIAL_MTU);
    transport.datagram_receive_buffer_size(Some(DEFAULT_DATAGRAM_BUFFER_BYTES));
    transport.datagram_send_buffer_size(DEFAULT_DATAGRAM_BUFFER_BYTES);
    config.transport_config(Arc::new(transport));
    Ok(config)
}

fn bind_endpoint(
    config: quinn::ServerConfig,
    listen: SocketAddr,
    socket: Option<&std::net::UdpSocket>,
) -> Result<Endpoint, ServerError> {
    match socket {
        Some(socket) => {
            let socket = socket.try_clone()?;
            socket.set_nonblocking(true)?;
            Ok(Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(config),
                socket,
                Arc::new(quinn::TokioRuntime),
            )?)
        }
        None => Ok(Endpoint::server(config, listen)?),
    }
}

async fn apply_policy(
    tls: &rustls::ServerConfig,
    listen: SocketAddr,
    state: &ServerState,
    endpoint: &mut Option<Endpoint>,
    policy: GatewayPolicy,
) -> Result<(), ServerError> {
    validate_policy(policy)?;
    let next = if policy.enabled {
        let prior = state.policy.load();
        let limiter = if prior.config.enabled && prior.config.hello_rate == policy.hello_rate {
            prior.hello_limiter.clone()
        } else {
            Arc::new(HelloRateLimiter::new(policy.hello_rate)?)
        };
        Some((server_config(tls, policy)?, limiter))
    } else {
        None
    };

    match (endpoint.as_ref(), next) {
        (Some(active), Some((config, limiter))) => {
            active.set_server_config(Some(config));
            state.policy.store(Arc::new(AppliedPolicy {
                config: policy,
                hello_limiter: limiter,
            }));
        }
        (None, Some((config, limiter))) => {
            let bound = Endpoint::server(config, listen)?;
            state.policy.store(Arc::new(AppliedPolicy {
                config: policy,
                hello_limiter: limiter,
            }));
            *endpoint = Some(bound);
        }
        (Some(_), None) => {
            let old = endpoint.take().expect("active endpoint");
            old.close(VarInt::from_u32(IDLE_CODE), b"disabled");
            old.wait_idle().await;
            state.policy.store(Arc::new(AppliedPolicy {
                config: policy,
                hello_limiter: state.policy.load().hello_limiter.clone(),
            }));
        }
        (None, None) => {
            state.policy.store(Arc::new(AppliedPolicy {
                config: policy,
                hello_limiter: state.policy.load().hello_limiter.clone(),
            }));
        }
    }
    Ok(())
}

fn signal_ready_ok(ready: &mut Option<oneshot::Sender<Result<(), ServerError>>>) {
    if let Some(tx) = ready.take() {
        let _ = tx.send(Ok(()));
    }
}

fn signal_ready_error(
    ready: &mut Option<oneshot::Sender<Result<(), ServerError>>>,
    err: &ServerError,
) {
    if let Some(tx) = ready.take() {
        let _ = tx.send(Err(duplicate_ready_error(err)));
    }
}

fn duplicate_ready_error(err: &ServerError) -> ServerError {
    match err {
        ServerError::Io(err) => ServerError::Io(std::io::Error::new(err.kind(), err.to_string())),
        ServerError::TlsConfig(msg) => ServerError::TlsConfig(msg.clone()),
        ServerError::InvalidLimits(msg) => ServerError::InvalidLimits(msg.clone()),
        ServerError::AlpnConfigMismatch => ServerError::AlpnConfigMismatch,
        other => ServerError::TlsConfig(other.to_string()),
    }
}

async fn handle_connection(
    state: Arc<ServerState>,
    conn: Connection,
    remote: SocketAddr,
) -> Result<(), ServerError> {
    let (mut control_send, mut control_recv) = conn.accept_bi().await?;
    if let Err(err) = read_control_preamble(&mut control_recv).await {
        state.metrics.handshake_failure(HandshakeFailureKind::Proto);
        return Err(err.into());
    }

    if !reserve_connection(&state) {
        deny_and_close(
            &conn,
            &mut control_send,
            DenyReason::ServerBusy,
            SERVER_BUSY_CODE,
        )
        .await?;
        state.metrics.connection_accepted(AcceptResult::DeniedBusy);
        return Ok(());
    }
    let mut active_guard = ActiveConnGuard {
        state: state.clone(),
        metrics_open: false,
    };

    if !state.policy.load().hello_limiter.check(remote.ip()) {
        deny_and_close(
            &conn,
            &mut control_send,
            DenyReason::RateLimited,
            RATE_LIMITED_CODE,
        )
        .await?;
        state.metrics.connection_accepted(AcceptResult::DeniedRate);
        return Ok(());
    }

    let hello = match ControlMsg::read(&mut control_recv).await {
        Ok(hello) => hello,
        Err(err) => {
            state.metrics.handshake_failure(HandshakeFailureKind::Proto);
            return Err(err.into());
        }
    };
    let psk = match hello {
        ControlMsg::Hello { psk } => psk,
        _ => {
            warn!(%remote, "first control message was not Hello");
            deny_and_close(
                &conn,
                &mut control_send,
                DenyReason::AuthFailed,
                AUTH_FAILED_CODE,
            )
            .await?;
            state.metrics.handshake_failure(HandshakeFailureKind::Proto);
            state.metrics.connection_accepted(AcceptResult::DeniedAuth);
            return Ok(());
        }
    };

    let Some(identity) = state.psk_resolver.resolve(&psk).await? else {
        deny_and_close(
            &conn,
            &mut control_send,
            DenyReason::AuthFailed,
            AUTH_FAILED_CODE,
        )
        .await?;
        state.metrics.handshake_failure(HandshakeFailureKind::Psk);
        state.metrics.connection_accepted(AcceptResult::DeniedAuth);
        return Ok(());
    };

    let conn_id = state.next_conn_id.fetch_add(1, Ordering::Relaxed);
    let slot = get_or_create_slot(&state, &identity.bridge_slot_key).await?;
    let conn_cancel = state.cancel.child_token();
    install_active_conn(&slot, conn_id, conn_cancel.clone())?;

    let mode = initial_mode(&state, &conn);
    ControlMsg::HelloAck {
        flow_id: flow_id(&identity.bridge_slot_key),
        mode,
    }
    .write(&mut control_send)
    .await?;
    state.metrics.connection_accepted(AcceptResult::Accepted);
    active_guard.mark_metrics_open();

    let control_send = Arc::new(AsyncMutex::new(control_send));
    let result = match mode {
        ProtoMode::Datagram => {
            bridge_datagram(
                state.clone(),
                slot.clone(),
                conn.clone(),
                control_send,
                control_recv,
                conn_id,
                conn_cancel,
            )
            .await
        }
        ProtoMode::Stream => {
            bridge_stream(
                state.clone(),
                slot.clone(),
                conn.clone(),
                control_send,
                control_recv,
                conn_id,
                conn_cancel,
            )
            .await
        }
    };
    clear_active_conn(&slot, conn_id);
    drop(active_guard);
    result
}

fn reserve_connection(state: &ServerState) -> bool {
    loop {
        let current = state.active_conns.load(Ordering::Relaxed);
        if current >= state.policy.load().config.limits.max_conns {
            return false;
        }
        if state
            .active_conns
            .compare_exchange(current, current + 1, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            return true;
        }
    }
}

async fn deny_and_close(
    conn: &Connection,
    send: &mut SendStream,
    reason: DenyReason,
    code: u32,
) -> Result<(), ServerError> {
    ControlMsg::HelloDeny { reason }.write(send).await?;
    let _ = send.finish();
    time::sleep(Duration::from_millis(20)).await;
    conn.close(VarInt::from_u32(code), b"denied");
    Ok(())
}

fn validate_limits(limits: TunnelLimits) -> Result<(), ServerError> {
    if limits.max_conns == 0 {
        return Err(ServerError::InvalidLimits("max_conns must be >= 1".into()));
    }
    if limits.idle_timeout_secs == 0 {
        return Err(ServerError::InvalidLimits(
            "idle_timeout_secs must be >= 1".into(),
        ));
    }
    if limits.max_streams_per_conn == 0 {
        return Err(ServerError::InvalidLimits(
            "max_streams_per_conn must be >= 1".into(),
        ));
    }
    Ok(())
}

async fn get_or_create_slot(
    state: &Arc<ServerState>,
    key: &BridgeSlotKey,
) -> Result<Arc<BridgeSlot>, ServerError> {
    if let Some(slot) = state.slots.get(key).map(|entry| entry.value().clone()) {
        return Ok(slot);
    }

    let bind_addr = bridge_bind_addr(state.upstream);
    let sock = Arc::new(UdpSocket::bind(bind_addr).await?);
    sock.connect(state.upstream).await?;
    let bound_addr = sock.local_addr()?;
    let slot = Arc::new(BridgeSlot {
        bound_addr,
        upstream_sock: sock,
        active_conn: ArcSwapOption::empty(),
        active_lock: Mutex::new(()),
        last_traffic: AtomicI64::new(unix_now_secs()),
        cancel: state.cancel.child_token(),
    });

    let entry = state
        .slots
        .entry(key.clone())
        .or_insert_with(|| slot.clone())
        .clone();
    Ok(entry)
}

fn bridge_bind_addr(upstream: SocketAddr) -> SocketAddr {
    match upstream {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
    }
}

fn install_active_conn(
    slot: &BridgeSlot,
    conn_id: u64,
    cancel: CancellationToken,
) -> Result<(), ServerError> {
    let _guard = slot
        .active_lock
        .lock()
        .map_err(|_| ServerError::InvalidLimits("bridge active lock poisoned".into()))?;
    if let Some(old) = slot.active_conn.load_full() {
        old.cancel.cancel();
    }
    let previous = slot.active_conn.swap(Some(Arc::new(ConnHandle {
        id: conn_id,
        cancel,
    })));
    if let Some(old) = previous {
        old.cancel.cancel();
    }
    slot.touch();
    Ok(())
}

fn clear_active_conn(slot: &BridgeSlot, conn_id: u64) {
    let Ok(_guard) = slot.active_lock.lock() else {
        return;
    };
    if slot
        .active_conn
        .load_full()
        .is_some_and(|active| active.id == conn_id)
    {
        slot.active_conn.store(None);
    }
    slot.touch();
}

impl BridgeSlot {
    fn is_active(&self, conn_id: u64) -> bool {
        self.active_conn
            .load_full()
            .is_some_and(|active| active.id == conn_id)
    }

    fn touch(&self) {
        self.last_traffic.store(unix_now_secs(), Ordering::Relaxed);
    }
}

fn datagram_size(state: &ServerState, conn: &Connection) -> Option<usize> {
    state
        .datagram_size_override
        .as_ref()
        .map_or_else(|| conn.max_datagram_size(), |override_size| override_size())
}

fn initial_mode(state: &ServerState, conn: &Connection) -> ProtoMode {
    match state.policy.load().config.mode_override {
        ModeOverride::Auto => match datagram_size(state, conn) {
            Some(size) if size >= MIN_DATAGRAM_SIZE => ProtoMode::Datagram,
            _ => ProtoMode::Stream,
        },
        ModeOverride::ForceDatagram => ProtoMode::Datagram,
        ModeOverride::ForceStream => ProtoMode::Stream,
    }
}

fn flow_id(key: &BridgeSlotKey) -> u32 {
    u32::from_be_bytes([key.0[0], key.0[1], key.0[2], key.0[3]])
}

async fn bridge_datagram(
    state: Arc<ServerState>,
    slot: Arc<BridgeSlot>,
    conn: Connection,
    control_send: Arc<AsyncMutex<SendStream>>,
    mut control_recv: RecvStream,
    conn_id: u64,
    conn_cancel: CancellationToken,
) -> Result<(), ServerError> {
    let mut udp_buf = vec![0_u8; UDP_BUFFER_BYTES];
    let idle = Duration::from_secs(state.policy.load().config.limits.idle_timeout_secs);
    let mut idle_tick = time::interval(REAPER_POLL_FLOOR);
    let mut active_tick = time::interval(ACTIVE_MISMATCH_POLL);
    let mut pmtu_window = PmtuDropWindow::new();

    loop {
        tokio::select! {
            biased;
            _ = state.cancel.cancelled() => return Ok(()),
            _ = slot.cancel.cancelled() => {
                conn.close(VarInt::from_u32(BRIDGE_REAP_CODE), b"bridge reaped");
                return Ok(());
            }
            _ = conn_cancel.cancelled() => return Ok(()),
            _ = active_tick.tick() => {
                if !slot.is_active(conn_id) {
                    return Ok(());
                }
            }
            _ = idle_tick.tick() => {
                if unix_now_secs().saturating_sub(slot.last_traffic.load(Ordering::Relaxed)) >= idle.as_secs() as i64 {
                    state.metrics.idle_close();
                    conn.close(VarInt::from_u32(IDLE_CODE), b"idle");
                    return Ok(());
                }
            }
            msg = ControlMsg::read(&mut control_recv) => {
                if !handle_control_msg(&control_send, msg).await? {
                    return Ok(());
                }
            }
            datagram = conn.read_datagram() => {
                match datagram {
                    Ok(data) => {
                        if !slot.is_active(conn_id) {
                            return Ok(());
                        }
                        slot.upstream_sock.send(&data).await?;
                        slot.touch();
                        state.metrics.bytes_total(Direction::Upstream, data.len() as u64);
                    }
                    Err(_) => return Ok(()),
                }
            }
            recv = slot.upstream_sock.recv(&mut udp_buf) => {
                let n = recv?;
                if !slot.is_active(conn_id) {
                    return Ok(());
                }
                slot.touch();
                state.metrics.bytes_total(Direction::Downstream, n as u64);
                let max = datagram_size(&state, &conn);
                if max.map(|size| n > size).unwrap_or(true) {
                    state.metrics.datagram_drop(DropReason::TooBig);
                    if pmtu_window.record_too_big(Instant::now()) {
                        let mut send = control_send.lock().await;
                        ControlMsg::ModeDowngrade { mode: ProtoMode::Stream }
                            .write(&mut *send)
                            .await?;
                        drop(send);
                        return downgrade_datagram_bridge(
                            BridgeRun {
                                state,
                                slot,
                                conn,
                                control_send,
                                control_recv,
                                conn_id,
                                conn_cancel,
                            },
                            udp_buf[..n].to_vec(),
                        )
                        .await;
                    }
                    continue;
                }
                if let Err(err) = conn.send_datagram(Bytes::copy_from_slice(&udp_buf[..n])) {
                    warn!(error = ?err, "send QUIC datagram failed");
                    let reason = match err {
                        quinn::SendDatagramError::TooLarge => DropReason::TooBig,
                        _ => DropReason::BufferFull,
                    };
                    state.metrics.datagram_drop(reason);
                }
            }
        }
    }
}

async fn bridge_stream(
    state: Arc<ServerState>,
    slot: Arc<BridgeSlot>,
    conn: Connection,
    control_send: Arc<AsyncMutex<SendStream>>,
    control_recv: RecvStream,
    conn_id: u64,
    conn_cancel: CancellationToken,
) -> Result<(), ServerError> {
    let ctx = BridgeRun {
        state,
        slot,
        conn,
        control_send,
        control_recv,
        conn_id,
        conn_cancel,
    };
    let (stream_send, stream_recv) = ctx.conn.accept_bi().await?;
    bridge_stream_with_pair(ctx, stream_send, stream_recv).await
}

async fn downgrade_datagram_bridge(
    ctx: BridgeRun,
    first_downstream: Vec<u8>,
) -> Result<(), ServerError> {
    // Downgrade uses one server-initiated bidi stream: its send half carries
    // downstream UDP frames and its recv half carries upstream frames.
    let (mut stream_send, stream_recv) = ctx.conn.open_bi().await?;
    write_stream_frame(&mut stream_send, &first_downstream).await?;
    ctx.slot.touch();
    drain_buffered_quic_datagrams(&ctx.state, &ctx.slot, &ctx.conn, ctx.conn_id).await?;
    bridge_stream_with_pair(ctx, stream_send, stream_recv).await
}

async fn drain_buffered_quic_datagrams(
    state: &ServerState,
    slot: &BridgeSlot,
    conn: &Connection,
    conn_id: u64,
) -> Result<(), ServerError> {
    // Already-buffered DATAGRAM frames are upstream-direction payloads; drain
    // them into the preserved UDP socket before stream mode owns the bridge.
    while let Some(datagram) = conn.read_datagram().now_or_never() {
        let data = match datagram {
            Ok(data) => data,
            Err(_) => return Ok(()),
        };
        if !slot.is_active(conn_id) {
            return Ok(());
        }
        slot.upstream_sock.send(&data).await?;
        slot.touch();
        state
            .metrics
            .bytes_total(Direction::Upstream, data.len() as u64);
    }
    Ok(())
}

async fn bridge_stream_with_pair(
    mut ctx: BridgeRun,
    mut stream_send: SendStream,
    mut stream_recv: RecvStream,
) -> Result<(), ServerError> {
    let mut udp_buf = vec![0_u8; UDP_BUFFER_BYTES];
    let idle = Duration::from_secs(ctx.state.policy.load().config.limits.idle_timeout_secs);
    let mut idle_tick = time::interval(REAPER_POLL_FLOOR);
    let mut active_tick = time::interval(ACTIVE_MISMATCH_POLL);

    loop {
        tokio::select! {
            biased;
            _ = ctx.state.cancel.cancelled() => return Ok(()),
            _ = ctx.slot.cancel.cancelled() => {
                ctx.conn.close(VarInt::from_u32(BRIDGE_REAP_CODE), b"bridge reaped");
                return Ok(());
            }
            _ = ctx.conn_cancel.cancelled() => return Ok(()),
            _ = active_tick.tick() => {
                if !ctx.slot.is_active(ctx.conn_id) {
                    return Ok(());
                }
            }
            _ = idle_tick.tick() => {
                if unix_now_secs().saturating_sub(ctx.slot.last_traffic.load(Ordering::Relaxed)) >= idle.as_secs() as i64 {
                    ctx.state.metrics.idle_close();
                    ctx.conn.close(VarInt::from_u32(IDLE_CODE), b"idle");
                    return Ok(());
                }
            }
            msg = ControlMsg::read(&mut ctx.control_recv) => {
                if !handle_control_msg(&ctx.control_send, msg).await? {
                    return Ok(());
                }
            }
            frame = read_stream_frame(&mut stream_recv) => {
                match frame {
                    Ok(data) => {
                        if !ctx.slot.is_active(ctx.conn_id) {
                            return Ok(());
                        }
                        ctx.slot.upstream_sock.send(&data).await?;
                        ctx.slot.touch();
                        ctx.state.metrics.bytes_total(Direction::Upstream, data.len() as u64);
                    }
                    Err(ProtoError::Io(err)) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                    Err(err) => return Err(err.into()),
                }
            }
            recv = ctx.slot.upstream_sock.recv(&mut udp_buf) => {
                let n = recv?;
                if !ctx.slot.is_active(ctx.conn_id) {
                    return Ok(());
                }
                write_stream_frame(&mut stream_send, &udp_buf[..n]).await?;
                ctx.slot.touch();
                ctx.state.metrics.bytes_total(Direction::Downstream, n as u64);
            }
        }
    }
}

fn reap_bridge_slot(state: &ServerState, reap: BridgeReap) {
    if let Some((_, slot)) = state.slots.remove(&reap.bridge_slot_key) {
        if let Some(active) = slot.active_conn.load_full() {
            active.cancel.cancel();
        }
        slot.cancel.cancel();
        debug!(
            ?reap.reason,
            bound_addr = %slot.bound_addr,
            "bridge_reap_slot_closed"
        );
    } else {
        warn!(
            ?reap.bridge_slot_key,
            ?reap.reason,
            "bridge_reap_slot_missing"
        );
    }
    if let Some(acknowledged) = reap.acknowledged {
        let _ = acknowledged.send(());
    }
}

async fn handle_control_msg(
    control_send: &Arc<AsyncMutex<SendStream>>,
    msg: Result<ControlMsg, ProtoError>,
) -> Result<bool, ServerError> {
    match msg {
        Ok(ControlMsg::Ping) => {
            let mut send = control_send.lock().await;
            ControlMsg::Ping.write(&mut *send).await?;
            Ok(true)
        }
        Ok(_) => {
            debug!("ignoring unexpected control message");
            Ok(true)
        }
        Err(ProtoError::Io(err)) if err.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(err) => Err(err.into()),
    }
}

async fn reap_bridge_slots(state: Arc<ServerState>) {
    loop {
        let idle = Duration::from_secs(
            state
                .policy
                .load()
                .config
                .limits
                .idle_timeout_secs
                .saturating_mul(2),
        );
        let period = idle.min(Duration::from_secs(30)).max(REAPER_POLL_FLOOR);
        tokio::select! {
            biased;
            _ = state.cancel.cancelled() => return,
            _ = time::sleep(period) => {}
        }

        let now = unix_now_secs();
        let mut expired = Vec::new();
        for entry in &state.slots {
            let slot = entry.value();
            if slot.active_conn.load_full().is_none()
                && now.saturating_sub(slot.last_traffic.load(Ordering::Relaxed))
                    >= idle.as_secs() as i64
            {
                expired.push(entry.key().clone());
            }
        }
        for key in expired {
            if let Some((_, slot)) = state.slots.remove(&key) {
                slot.cancel.cancel();
                debug!(bound_addr = %slot.bound_addr, "reaped idle bridge slot");
            }
        }
    }
}

fn unix_now_secs() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_secs() as i64,
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_rate_limiter_enforces_per_ip_and_global_caps() {
        let limiter = HelloRateLimiter::new(HelloRateLimits {
            per_ip_per_min: 2,
            global_per_min: 3,
            max_per_ip_entries: 4096,
        })
        .expect("valid limits");
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        assert!(limiter.check(ip1));
        assert!(limiter.check(ip1));
        assert!(!limiter.check(ip1));
        assert!(limiter.check(ip2));
        assert!(!limiter.check(ip2));
    }

    #[test]
    fn hello_rate_limiter_caps_distinct_ips() {
        let limiter = HelloRateLimiter::new(HelloRateLimits {
            per_ip_per_min: 1,
            global_per_min: 64,
            max_per_ip_entries: 16,
        })
        .expect("valid limits");

        for i in 0..16 {
            assert!(limiter.check(IpAddr::V4(Ipv4Addr::new(10, 0, 0, i))));
        }
        assert!(!limiter.check(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 16))));
        assert!(limiter.per_ip.len() <= 16);
    }
}
