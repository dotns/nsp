//! Live Shadowsocks 2022 driver embedding `shadowsocks-service`.
//!
//! The driver owns a tokio task that runs `shadowsocks_service::run_server`
//! with a freshly built `Config`. Every mutation (add / remove / rotate
//! user) sends a tick to the apply loop; the loop debounces bursts within
//! `SsDriverConfig::debounce` into a single swap. A swap cancels the old
//! task via `CancellationToken`, awaits its drop, and spawns a new task
//! against the updated user set.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io,
    net::{IpAddr, SocketAddr},
    os::fd::AsFd,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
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

use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use nsp_core::{
    config::PortRange,
    crypto::MasterKey,
    driver::{Driver, DriverStatus, ProtocolKind},
    reconciler::ReconcileTarget,
    Result as CoreResult,
};
use nsp_db::{Pool, ServerConfigRepo, SsRepo, SsTrafficRepo, SsTrafficSample, SsTrafficSummary};
use nsp_split_driver::{apply_so_mark, NoopMarker, SplitMarker};
use rand::{rngs::OsRng, RngCore};
use shadowsocks_service::{
    config::{Config as SsServiceConfig, ConfigType, ServerInstanceConfig},
    net::{FlowStat, MonProxyStream},
    server::{context::ServiceContext, ServerBuilder},
    shadowsocks::{
        config::{Mode, ServerConfig, ServerUser, ServerUserManager},
        crypto::CipherKind,
        net::AcceptOpts,
        relay::{
            socks5::Address,
            tcprelay::{
                proxy_stream::ProxyServerStream, utils::copy_encrypted_bidirectional, ProxyListener,
            },
        },
    },
};
use tokio::net::TcpStream as TokioTcpStream;
use tokio::{
    net::TcpSocket,
    sync::{mpsc, oneshot, Mutex, Notify, RwLock},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{
    error::SsError,
    url::{build_ss_qr_png, build_ss_url, ClientConfig},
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

/// TCP keepalive upstream's `shadowsocks_service::server::run` applies
/// when no explicit value is configured. nsp does not set a custom
/// keepalive, so we mirror that default to keep the inbound socket
/// behaviour byte-for-byte identical to the working `run_server`
/// code path.
const SERVER_DEFAULT_KEEPALIVE: Duration = Duration::from_secs(15);
const UDP_DISABLED_BY_SPLIT_MARKER_REASON: &str =
    "UDP disabled because split outbound marking is available and the embedded UDP relay cannot apply per-destination SO_MARK";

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
#[derive(Clone, Debug)]
pub struct SsDriverConfig {
    pub bind: IpAddr,
    pub port: u16,
    pub port_range: PortRange,
    pub public_host: String,
    pub method: CipherKind,
    pub debounce: Duration,
}

impl SsDriverConfig {
    /// Convenience builder that picks sensible defaults for the AEAD-2022
    /// cipher and the configured listen port.
    pub fn new(bind: IpAddr, port: u16, public_host: String, debounce_ms: u64) -> Self {
        let method: CipherKind = "2022-blake3-aes-128-gcm"
            .parse()
            .expect("builtin cipher name must parse");
        Self {
            bind,
            port,
            port_range: PortRange::default(),
            public_host,
            method,
            debounce: Duration::from_millis(debounce_ms),
        }
    }

    pub fn with_port_range(mut self, port_range: PortRange) -> Self {
        self.port_range = port_range;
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
    pub udp_enabled: bool,
    pub udp_disabled_reason: Option<String>,
}

/// Client material returned for display / download.
///
/// The `psk_hex`, `server_psk_hex`, and `url` fields contain secret
/// material: redact before logging and only return to the owner of the
/// user record. The hex form is a convenience for operators copying
/// keys out of the UI; the `ss://` URL embeds the same PSKs as base64
/// per the SIP002/SIP022 specs. `server_psk_hex` is the shared uPSK
/// (same for every user of this server); `psk_hex` is the per-user
/// iPSK.
#[derive(Debug, Clone)]
pub struct SsClientMaterial {
    pub id: String,
    pub name: String,
    pub psk_hex: String,
    pub server_psk_hex: String,
    pub url: String,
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

struct Inner {
    db: Pool,
    master_key: Arc<MasterKey>,
    /// Live listener settings. Guarded by an `RwLock` so
    /// [`SsDriver::set_listen`] can rotate bind / port / public_host and
    /// trigger a hot swap without tearing down the driver handle.
    listen: RwLock<Listen>,
    port_range: PortRange,
    method: CipherKind,
    debounce: Duration,
    state: RwLock<RunState>,
    // `start` / `stop` rebuild this channel pair, so the slot holds the
    // current sender alongside the receiver that `spawn_apply_loop` takes.
    apply_ch: RwLock<ApplyChannel>,
    user_mutation_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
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
    disable_udp_for_marker: bool,
    server_psk: [u8; PSK_LEN],
    /// Sorted by `(name, psk)` so equality compares two stable
    /// representations of the same set without depending on DB row
    /// order.
    users: Vec<(String, [u8; PSK_LEN])>,
}

#[derive(Clone)]
struct SlotDesired {
    port: u16,
    bind: IpAddr,
    disable_udp_for_marker: bool,
    server_psk: [u8; PSK_LEN],
    users: Vec<(String, [u8; PSK_LEN])>,
}

type DesiredSlots = BTreeMap<u16, SlotDesired>;
type ActiveUsersByPort = BTreeMap<u16, Vec<ActiveUser>>;

impl SlotDesired {
    fn applied(&self) -> AppliedSlotState {
        AppliedSlotState {
            bind: self.bind,
            port: self.port,
            disable_udp_for_marker: self.disable_udp_for_marker,
            server_psk: self.server_psk,
            users: self.users.clone(),
        }
    }
}

struct ServerSlot {
    port: u16,
    task: JoinHandle<std::io::Result<()>>,
    cancel: CancellationToken,
    flow_stat: Arc<FlowStat>,
    users: Vec<ActiveUser>,
    applied: AppliedSlotState,
    last_rx: u64,
    last_tx: u64,
}

#[derive(Default)]
struct RunState {
    server_psk: Option<[u8; PSK_LEN]>,
    slots: HashMap<u16, ServerSlot>,
    apply_task: Option<JoinHandle<()>>,
    traffic_task: Option<JoinHandle<()>>,
    marker_watch_task: Option<JoinHandle<()>>,
    running: bool,
    active_users: u64,
    /// Last cumulative rx/tx observed off the live FlowStat. Reset
    /// to zero whenever the slot set changes or a slot is rebuilt.
    last_rx: u64,
    last_tx: u64,
}

/// Embedded Shadowsocks 2022 driver.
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
        let inner = Arc::new(Inner {
            db,
            master_key,
            listen: RwLock::new(Listen {
                bind: config.bind,
                port: config.port,
                public_host: config.public_host,
            }),
            port_range: config.port_range,
            method: config.method,
            debounce: config.debounce,
            state: RwLock::new(RunState::default()),
            apply_ch: RwLock::new(ApplyChannel::fresh()),
            user_mutation_locks: Mutex::new(HashMap::new()),
            metrics: Metrics::default(),
            availability_cache: RwLock::new(None),
            reconcile_notify: RwLock::new(None),
            marker,
        });
        Self { inner }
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
        if self.is_running().await {
            return Ok(());
        }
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
            id,
            name: name.to_owned(),
            psk_hex: hex::encode(psk),
            server_psk_hex: hex::encode(server_psk),
            url,
        })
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
        let mutation_lock = self.user_mutation_lock(id).await;
        let _mutation_guard = mutation_lock.lock().await;

        let mut psk = [0u8; PSK_LEN];
        OsRng.fill_bytes(&mut psk);
        let dk = self.inner.master_key.data_key();
        let enc = dk.seal(&psk)?;
        let repo = SsRepo::new(&self.inner.db);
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
        SsSnapshot {
            running,
            listen_port: listen.port,
            public_host: listen.public_host,
            method: self.inner.method.to_string(),
            users,
            reload_count: self.inner.metrics.reload_count.load(Ordering::Relaxed),
            last_swap_ms: self.inner.metrics.last_swap_ms.load(Ordering::Relaxed),
            udp_enabled: !self.inner.marker.may_mark_outbound(),
            udp_disabled_reason: self
                .inner
                .marker
                .may_mark_outbound()
                .then(|| UDP_DISABLED_BY_SPLIT_MARKER_REASON.to_owned()),
        }
    }

    pub async fn slots_snapshot(&self) -> Vec<(u16, Vec<String>)> {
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
                    (port, users)
                })
                .collect::<Vec<_>>()
        };
        slots.sort_by_key(|(port, _)| *port);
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
        let (slots, apply_task, traffic_task, marker_watch_task) = {
            let mut s = self.inner.state.write().await;
            s.running = false;
            s.active_users = 0;
            s.last_rx = 0;
            s.last_tx = 0;
            // Drop the applied fingerprint so a subsequent `start()`
            // does a real swap (the server task is gone — no
            // short-circuit possible) regardless of whether the
            // desired state happens to match.
            (
                s.slots.drain().map(|(_, slot)| slot).collect::<Vec<_>>(),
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
        // Replace the apply channel with a fresh pair so a subsequent
        // `start` can take a new receiver.
        *self.inner.apply_ch.write().await = ApplyChannel::fresh();
        self.inner.metrics.active_users.store(0, Ordering::Relaxed);
        Ok(())
    }

    // ------- internals -------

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
            while let Some(first) = rx.recv().await {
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
                let outcome = do_swap_with_previous_listen(&inner, previous_listen)
                    .await
                    .map_err(|e| e.to_string());
                if let Err(err) = &outcome {
                    tracing::warn!(target: "nsp::ss", error = %err, "ss swap failed");
                }
                for tx in waiters.drain(..) {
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
                if changes.changed().await.is_err() {
                    break;
                }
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
        let mut locks = self.inner.user_mutation_locks.lock().await;
        locks
            .entry(user_id.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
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
    let server_psk = {
        let s = inner.state.read().await;
        s.server_psk.ok_or(SsError::NotRunning)?
    };
    let dk = inner.master_key.data_key();
    let repo = SsRepo::new(&inner.db);
    let rows = repo.list_with_ports().await?;
    let listen = inner.listen.read().await.clone();
    let disable_udp_for_marker = inner.marker.may_mark_outbound();
    let (desired, desired_active_users) =
        build_desired_slots(rows, &dk, &listen, server_psk, disable_udp_for_marker)?;
    let desired_user_count = desired_active_users
        .values()
        .map(|users| users.len() as u64)
        .sum::<u64>();

    let mut state = inner.state.write().await;
    let current_ports: BTreeSet<u16> = state.slots.keys().copied().collect();
    let desired_ports: BTreeSet<u16> = desired.keys().copied().collect();
    let mut changed = false;
    let mut reset_traffic = false;

    for port in desired_ports.difference(&current_ports).copied() {
        let desired_slot = desired.get(&port).expect("desired port exists");
        let active_users = desired_active_users.get(&port).cloned().unwrap_or_default();
        let slot = match spawn_slot(
            inner.method,
            desired_slot,
            active_users,
            inner.marker.clone(),
        )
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
                return Err(err);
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
        shutdown_slot(slot, "remove").await;
        changed = true;
        reset_traffic = true;
        tracing::info!(target: "nsp::ss", port, "ss slot removed");
    }

    for &port in current_ports.intersection(&desired_ports) {
        let desired_slot = desired.get(&port).expect("desired port exists");
        let desired_applied = desired_slot.applied();
        if state
            .slots
            .get(&port)
            .is_some_and(|slot| slot.applied == desired_applied)
        {
            continue;
        }

        let Some(prev) = state.slots.remove(&port) else {
            continue;
        };
        let ServerSlot {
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
        match spawn_slot(
            inner.method,
            desired_slot,
            active_users,
            inner.marker.clone(),
        )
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
                match restore_previous_server(
                    inner.method,
                    previous,
                    previous_users,
                    inner.marker.clone(),
                )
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
                        return Err(SsError::Config(format!(
                            "{err}; failed to restore previous ss slot on port {port}: {restore_err}"
                        )));
                    }
                }
                let active_users = refresh_run_state_after_diff(&mut state, reset_traffic);
                emit_active_user_gauges(&state, removed_ports.iter().copied());
                drop(state);
                inner
                    .metrics
                    .active_users
                    .store(active_users, Ordering::Relaxed);
                return Err(err);
            }
        }
    }

    if !changed {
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
    disable_udp_for_marker: bool,
) -> Result<(DesiredSlots, ActiveUsersByPort), SsError> {
    let mut desired: DesiredSlots = BTreeMap::new();
    let mut active_users: ActiveUsersByPort = BTreeMap::new();

    for row in rows {
        let port = effective_user_port(&row, listen);
        let plain = dk.open(&row.psk_enc)?;
        let psk = psk_array(&plain, &row.name)?;
        let id = row.id;
        let name = row.name;

        desired
            .entry(port)
            .or_insert_with(|| SlotDesired {
                port,
                bind: listen.bind,
                disable_udp_for_marker,
                server_psk,
                users: Vec::new(),
            })
            .users
            .push((name.clone(), psk));
        active_users.entry(port).or_default().push(ActiveUser {
            user_id: id,
            user_name: Arc::from(name.as_str()),
        });
    }

    for slot in desired.values_mut() {
        slot.users
            .sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    }
    if desired.is_empty() {
        desired.insert(
            listen.port,
            SlotDesired {
                port: listen.port,
                bind: listen.bind,
                disable_udp_for_marker,
                server_psk,
                users: Vec::new(),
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
    method: CipherKind,
    previous: AppliedSlotState,
    previous_user_set: Vec<ActiveUser>,
    marker: Arc<dyn SplitMarker>,
) -> Result<ServerSlot, SsError> {
    let desired = SlotDesired {
        port: previous.port,
        bind: previous.bind,
        disable_udp_for_marker: marker.may_mark_outbound(),
        server_psk: previous.server_psk,
        users: previous.users,
    };
    spawn_slot(method, &desired, previous_user_set, marker).await
}

async fn spawn_slot(
    method: CipherKind,
    desired: &SlotDesired,
    users: Vec<ActiveUser>,
    marker: Arc<dyn SplitMarker>,
) -> Result<ServerSlot, SsError> {
    let config = build_service_config(
        desired.bind,
        desired.port,
        method,
        &desired.server_psk,
        desired.users.clone(),
    )?;
    let spawned = spawn_server_from_config(config, marker).await?;
    Ok(ServerSlot {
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

async fn shutdown_slot(slot: ServerSlot, reason: &'static str) {
    let ServerSlot {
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
    flow_stat: Arc<FlowStat>,
    task: JoinHandle<std::io::Result<()>>,
    cancel: CancellationToken,
}

#[cfg(not(test))]
async fn spawn_server_from_config(
    config: SsServiceConfig,
    marker: Arc<dyn SplitMarker>,
) -> Result<SpawnedServer, SsError> {
    let (flow_stat, server) = build_single_server_with_retry(config, marker).await?;
    let cancel = CancellationToken::new();
    let child = cancel.clone();
    let task = tokio::spawn(async move {
        tokio::select! {
            res = server.run() => res,
            _ = child.cancelled() => Ok(()),
        }
    });
    Ok(SpawnedServer {
        flow_stat,
        task,
        cancel,
    })
}

#[cfg(test)]
async fn spawn_server_from_config(
    config: SsServiceConfig,
    _marker: Arc<dyn SplitMarker>,
) -> Result<SpawnedServer, SsError> {
    tests::spawn_server_from_config(config).await
}

#[cfg_attr(test, allow(dead_code))]
struct MarkedServer {
    tcp: Option<MarkedTcpServer>,
    udp: Option<shadowsocks_service::server::Server>,
}

#[cfg_attr(test, allow(dead_code))]
impl MarkedServer {
    async fn run(self) -> io::Result<()> {
        match (self.tcp, self.udp) {
            (Some(tcp), Some(udp)) => {
                tokio::select! {
                    res = tcp.run() => res,
                    res = udp.run() => res,
                }
            }
            (Some(tcp), None) => tcp.run().await,
            (None, Some(udp)) => udp.run().await,
            (None, None) => Err(io::Error::other("ss server has no enabled protocol")),
        }
    }
}

#[cfg_attr(test, allow(dead_code))]
struct MarkedTcpServer {
    context: Arc<ServiceContext>,
    svr_cfg: ServerConfig,
    listener: ProxyListener,
    marker: Arc<dyn SplitMarker>,
}

#[cfg_attr(test, allow(dead_code))]
impl MarkedTcpServer {
    async fn new(
        context: Arc<ServiceContext>,
        svr_cfg: ServerConfig,
        accept_opts: AcceptOpts,
        marker: Arc<dyn SplitMarker>,
    ) -> io::Result<Self> {
        let listener =
            ProxyListener::bind_with_opts(context.context(), &svr_cfg, accept_opts).await?;
        Ok(Self {
            context,
            svr_cfg,
            listener,
            marker,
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
            let (local_stream, peer_addr) = match self
                .listener
                .accept_map(|s| MonProxyStream::from_stream(s, flow_stat))
                .await
            {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(target: "nsp::ss", %err, "ss tcp accept failed");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };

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
                stream: local_stream,
                timeout: self.svr_cfg.timeout(),
                marker: self.marker.clone(),
            };

            tokio::spawn(async move {
                if let Err(err) = client.serve().await {
                    tracing::debug!(target: "nsp::ss", %err, "ss tcp stream aborted");
                }
            });
        }
    }
}

#[cfg_attr(test, allow(dead_code))]
struct MarkedTcpServerClient {
    context: Arc<ServiceContext>,
    method: CipherKind,
    peer_addr: SocketAddr,
    stream: ProxyServerStream<MonProxyStream<TokioTcpStream>>,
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

        match copy_encrypted_bidirectional(self.method, &mut self.stream, &mut remote_stream).await
        {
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
/// intact), run TCP locally so the outbound connect path can apply a
/// per-destination mark, and keep UDP on the upstream server path.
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
) -> io::Result<(Arc<FlowStat>, MarkedServer)> {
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

    let context = Arc::new(ServiceContext::new());
    let flow_stat = context.flow_stat();
    let mode = svr_cfg.mode();
    let disable_udp_for_marker = marker.may_mark_outbound();

    let tcp = if mode.enable_tcp() {
        Some(
            MarkedTcpServer::new(
                context,
                svr_cfg.clone(),
                accept_opts.clone(),
                marker.clone(),
            )
            .await?,
        )
    } else {
        None
    };

    let udp = if mode.enable_udp() && disable_udp_for_marker {
        tracing::info!(
            target: "nsp::ss",
            "ss udp listener disabled because split outbound marking is available and the embedded UDP relay cannot apply per-destination SO_MARK"
        );
        None
    } else if mode.enable_udp() {
        let mut udp_svr_cfg = svr_cfg;
        udp_svr_cfg.set_mode(Mode::UdpOnly);
        let mut builder = ServerBuilder::new(udp_svr_cfg);
        builder.set_accept_opts(accept_opts);
        Some(builder.build().await?)
    } else {
        None
    };

    Ok((flow_stat, MarkedServer { tcp, udp }))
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
) -> Result<(Arc<FlowStat>, MarkedServer), SsError> {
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
        match build_single_server_with_marker(attempt_cfg, marker.clone()).await {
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
    server_psk: &[u8; PSK_LEN],
    users: Vec<(String, [u8; PSK_LEN])>,
) -> Result<SsServiceConfig, SsError> {
    let addr = SocketAddr::new(bind, port);
    let password = B64.encode(server_psk);
    let mut sc = ServerConfig::new(addr, password, method)
        .map_err(|e| SsError::Config(format!("server config: {e}")))?;
    if !users.is_empty() {
        let mut mgr = ServerUserManager::new();
        for (name, psk) in users {
            mgr.add_user(ServerUser::new(name, psk.to_vec()));
        }
        sc.set_user_manager(mgr);
    }
    let inst = ServerInstanceConfig::with_server_config(sc);
    let mut cfg = SsServiceConfig::new(ConfigType::Server);
    cfg.server.push(inst);
    Ok(cfg)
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
    use std::collections::BTreeMap;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::Duration;

    #[derive(Default)]
    struct SpawnServerMock {
        calls_by_port: BTreeMap<u16, usize>,
        failures_by_port: BTreeMap<u16, usize>,
    }

    fn spawn_server_mock() -> &'static Mutex<SpawnServerMock> {
        static MOCK: OnceLock<Mutex<SpawnServerMock>> = OnceLock::new();
        MOCK.get_or_init(|| Mutex::new(SpawnServerMock::default()))
    }

    fn spawn_server_mock_lock() -> &'static tokio::sync::Mutex<()> {
        static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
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
            flow_stat: Arc::new(FlowStat::new()),
            task,
            cancel,
        })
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
            self.captured.counters.lock().unwrap().push(key);
            metrics::Counter::noop()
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
                for w in waiters.drain(..) {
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
        let dir = tempfile::tempdir().expect("tempdir");
        let pool = nsp_db::open(&dir.path().join("test.db"))
            .await
            .expect("open db");
        let driver = SsDriver::new(
            SsDriverConfig::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                default_port,
                "example.test".to_owned(),
                0,
            ),
            pool,
            Arc::new(MasterKey::disabled()),
        );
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

    async fn rotate_ss_psk(driver: &SsDriver, id: &str, psk_byte: u8) {
        SsRepo::new(&driver.inner.db)
            .enable_user(id, &[psk_byte; PSK_LEN])
            .await
            .expect("rotate ss psk");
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
            driver.slots_snapshot().await,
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
            driver.slots_snapshot().await,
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
            driver.slots_snapshot().await,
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
            driver.slots_snapshot().await,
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
            slot.applied.users,
            vec![("alice".to_owned(), [1u8; PSK_LEN])]
        );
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
            assert_eq!(slot.applied.users.len(), 1);
            assert_eq!(slot.applied.users[0].0, "alice");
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
            assert_eq!(slot.applied.users[0].0, "alice");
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
            let names = slot
                .applied
                .users
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>();
            assert_eq!(names, vec!["alice", "bob"]);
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
    async fn marked_server_disables_udp_when_marker_can_mark() {
        struct MarkingMarker;

        impl SplitMarker for MarkingMarker {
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
            &psk,
            Vec::new(),
        )
        .unwrap();

        let (_flow, server) = build_single_server_with_marker(cfg, Arc::new(MarkingMarker))
            .await
            .unwrap();

        assert!(server.tcp.is_some());
        assert!(server.udp.is_none());
    }

    #[tokio::test]
    async fn marked_server_keeps_udp_for_noop_marker() {
        let method: CipherKind = "2022-blake3-aes-128-gcm".parse().unwrap();
        let psk = [1u8; PSK_LEN];
        let cfg = build_service_config(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            0,
            method,
            &psk,
            Vec::new(),
        )
        .unwrap();

        let (_flow, server) = build_single_server_with_marker(cfg, Arc::new(NoopMarker))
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
            &psk,
            Vec::new(),
        )
        .unwrap();
        assert_eq!(cfg.server.len(), 1);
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
            &psk,
            users,
        )
        .unwrap();
        assert_eq!(cfg.server.len(), 1);
    }
}
