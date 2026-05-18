//! Live Shadowsocks 2022 driver embedding `shadowsocks-service`.
//!
//! The driver owns a tokio task that runs `shadowsocks_service::run_server`
//! with a freshly built `Config`. Every mutation (add / remove / rotate
//! user) sends a tick to the apply loop; the loop debounces bursts within
//! `SsDriverConfig::debounce` into a single swap. A swap cancels the old
//! task via `CancellationToken`, awaits its drop, and spawns a new task
//! against the updated user set.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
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
    crypto::MasterKey,
    driver::{Driver, DriverStatus, ProtocolKind},
    reconciler::ReconcileTarget,
    Result as CoreResult,
};
use nsp_db::{Pool, ServerConfigRepo, SsRepo, SsTrafficRepo, SsTrafficSample, SsTrafficSummary};
use rand::{rngs::OsRng, RngCore};
use shadowsocks_service::{
    config::{Config as SsServiceConfig, ConfigType, ServerInstanceConfig},
    net::FlowStat,
    server::ServerBuilder,
    shadowsocks::{
        config::{ServerConfig, ServerUser, ServerUserManager},
        crypto::CipherKind,
        net::AcceptOpts,
    },
};
use tokio::{
    sync::{mpsc, oneshot, Mutex, Notify, RwLock},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{
    error::SsError,
    url::{build_ss_qr_png, build_ss_url, ClientConfig},
    METRIC_SS_RX_BYTES, METRIC_SS_TX_BYTES,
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
const REBIND_RETRY_ATTEMPTS: u32 = 12;
const REBIND_RETRY_BACKOFF: Duration = Duration::from_millis(100);

/// Static parameters the driver needs at construction time.
#[derive(Clone, Debug)]
pub struct SsDriverConfig {
    pub bind: IpAddr,
    pub port: u16,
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
            public_host,
            method,
            debounce: Duration::from_millis(debounce_ms),
        }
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
struct AppliedState {
    bind: IpAddr,
    port: u16,
    server_psk: [u8; PSK_LEN],
    /// Sorted by `(name, psk)` so equality compares two stable
    /// representations of the same set without depending on DB row
    /// order.
    users: Vec<(String, [u8; PSK_LEN])>,
}

#[derive(Default)]
struct RunState {
    server_psk: Option<[u8; PSK_LEN]>,
    task: Option<JoinHandle<std::io::Result<()>>>,
    cancel: Option<CancellationToken>,
    apply_task: Option<JoinHandle<()>>,
    traffic_task: Option<JoinHandle<()>>,
    running: bool,
    active_users: u64,
    /// Per-user attribution context, refreshed by every `do_swap`.
    /// Cleared on `stop` so a halted driver does not attribute
    /// late-arriving samples to stale users.
    user_set: Vec<ActiveUser>,
    /// `FlowStat` handle of the currently running `Server`. Replaced
    /// on every swap; `None` outside a running window.
    flow_stat: Option<Arc<FlowStat>>,
    /// Last cumulative rx/tx observed off the live FlowStat. Reset
    /// to zero on every swap (a new server has fresh counters).
    last_rx: u64,
    last_tx: u64,
    /// Fingerprint of the state the running server currently
    /// embodies. `do_swap` compares freshly-loaded DB state against
    /// this and short-circuits when they match.
    applied: Option<AppliedState>,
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
        let inner = Arc::new(Inner {
            db,
            master_key,
            listen: RwLock::new(Listen {
                bind: config.bind,
                port: config.port,
                public_host: config.public_host,
            }),
            method: config.method,
            debounce: config.debounce,
            state: RwLock::new(RunState::default()),
            apply_ch: RwLock::new(ApplyChannel::fresh()),
            user_mutation_locks: Mutex::new(HashMap::new()),
            metrics: Metrics::default(),
            availability_cache: RwLock::new(None),
            reconcile_notify: RwLock::new(None),
        });
        Self { inner }
    }

    pub async fn listen_port(&self) -> u16 {
        self.inner.listen.read().await.port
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
        let mut changed = false;
        {
            let mut l = self.inner.listen.write().await;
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
        }
        // Invalidate the cached availability probe so the next caller
        // re-checks the new port.
        *self.inner.availability_cache.write().await = None;
        // Only the bind / port change requires a rebind; public_host
        // only affects client URLs. An apply tick is cheap either way
        // and keeps the code path uniform.
        if changed && self.is_running().await {
            self.apply_all_blocking().await?;
        }
        Ok(())
    }

    /// Emit an apply tick; the debounced loop consumes it. Returns
    /// immediately — see [`Self::apply_all_blocking`] when the caller
    /// needs the swap to have actually landed (e.g. a user mutation
    /// API whose client is about to use the new state).
    pub async fn apply_all(&self) -> Result<(), SsError> {
        let tx = { self.inner.apply_ch.read().await.tx.clone() };
        tx.send(ApplyTick { done: None })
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
        let (done_tx, done_rx) = oneshot::channel();
        {
            let tx = self.inner.apply_ch.read().await.tx.clone();
            tx.send(ApplyTick {
                done: Some(done_tx),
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
        let user = users.get(user_id).await?.ok_or(SsError::NotFound)?;

        let mut psk = [0u8; PSK_LEN];
        OsRng.fill_bytes(&mut psk);
        let dk = self.inner.master_key.data_key();
        let enc = dk.seal(&psk)?;

        let repo = SsRepo::new(&self.inner.db);
        repo.enable_user(user_id, &enc).await?;

        if self.is_running().await {
            self.apply_all_blocking().await?;
        }
        self.notify_reconciler().await;

        let server_psk = self.ensure_server_psk().await?;
        let listen = self.inner.listen.read().await.clone();
        let url = build_ss_url(&ClientConfig {
            name: &user.name,
            host: &listen.public_host,
            port: listen.port,
            method: self.inner.method,
            server_psk: &server_psk,
            user_psk: &psk,
        })?;
        tracing::info!(target: "nsp::ss", %user_id, "ss enable_user");
        Ok(SsClientMaterial {
            id: user.id,
            name: user.name,
            psk_hex: hex::encode(psk),
            server_psk_hex: hex::encode(server_psk),
            url,
        })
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
        let listen = self.inner.listen.read().await.clone();
        let url = build_ss_url(&ClientConfig {
            name: &row.name,
            host: &listen.public_host,
            port: listen.port,
            method: self.inner.method,
            server_psk: &server_psk,
            user_psk: &psk,
        })?;
        tracing::info!(target: "nsp::ss", user_id = %id, "ss rotate_user");
        Ok(SsClientMaterial {
            id: row.id,
            name: row.name,
            psk_hex: hex::encode(psk),
            server_psk_hex: hex::encode(server_psk),
            url,
        })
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
        let listen = self.inner.listen.read().await.clone();
        let url = build_ss_url(&ClientConfig {
            name: &row.name,
            host: &listen.public_host,
            port: listen.port,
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
        }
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
        let (cancel, task, apply_task, traffic_task) = {
            let mut s = self.inner.state.write().await;
            s.running = false;
            s.active_users = 0;
            s.user_set.clear();
            s.flow_stat = None;
            s.last_rx = 0;
            s.last_tx = 0;
            // Drop the applied fingerprint so a subsequent `start()`
            // does a real swap (the server task is gone — no
            // short-circuit possible) regardless of whether the
            // desired state happens to match.
            s.applied = None;
            (
                s.cancel.take(),
                s.task.take(),
                s.apply_task.take(),
                s.traffic_task.take(),
            )
        };
        if let Some(c) = cancel {
            c.cancel();
        }
        if let Some(t) = task {
            let _ = t.await;
        }
        if let Some(t) = apply_task {
            t.abort();
            let _ = t.await;
        }
        if let Some(t) = traffic_task {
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
    /// The task exits when the driver stops (state.flow_stat cleared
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
                let outcome = do_swap(&inner).await.map_err(|e| e.to_string());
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

/// Re-apply state: rebuild the `Config`, cancel the old task, await its
/// drop, then spawn a fresh `Server::run()`. If the fresh bind fails
/// after an existing task was cancelled, the previous listener is
/// rebound before the error is returned. Successful swaps emit a
/// `tracing::info` with the duration, update the `Metrics` counters,
/// refresh the active-user attribution set used by the traffic flusher,
/// and store the new `FlowStat` handle.
async fn do_swap(inner: &Arc<Inner>) -> Result<(), SsError> {
    let started = Instant::now();
    let server_psk = {
        let s = inner.state.read().await;
        s.server_psk.ok_or(SsError::NotRunning)?
    };
    let dk = inner.master_key.data_key();
    let repo = SsRepo::new(&inner.db);
    let rows = repo.list_users().await?;
    let mut users: Vec<(String, String, [u8; PSK_LEN])> = Vec::with_capacity(rows.len());
    for row in rows {
        let plain = dk.open(&row.psk_enc)?;
        let psk = psk_array(&plain, &row.name)?;
        users.push((row.id, row.name, psk));
    }
    let active_user_views: Vec<ActiveUser> = users
        .iter()
        .map(|(id, name, _)| ActiveUser {
            user_id: id.clone(),
            user_name: Arc::from(name.as_str()),
        })
        .collect();
    let active_users = users.len() as u64;
    let listen = inner.listen.read().await.clone();

    // Diff-skip: if the desired state is byte-for-byte identical to
    // what the running server already embodies, do nothing. This
    // turns the periodic reconciler tick (every 30 s) and the
    // post-mutation reconciler nudge (from API handlers calling
    // `notify_reconciler` after a synchronous `apply_all_blocking`)
    // into no-ops, eliminating the brief listener-rebind window that
    // would otherwise break clients connecting at that moment.
    let mut desired_users: Vec<(String, [u8; PSK_LEN])> =
        users.iter().map(|(_, n, p)| (n.clone(), *p)).collect();
    desired_users.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let desired = AppliedState {
        bind: listen.bind,
        port: listen.port,
        server_psk,
        users: desired_users,
    };
    {
        let s = inner.state.read().await;
        if s.applied.as_ref() == Some(&desired) && s.task.is_some() {
            tracing::debug!(
                target: "nsp::ss",
                active_users,
                "ss swap skipped: state unchanged"
            );
            return Ok(());
        }
    }

    let config = build_service_config(
        listen.bind,
        listen.port,
        inner.method,
        &server_psk,
        users.into_iter().map(|(_, n, p)| (n, p)).collect(),
    )?;

    let (prev_cancel, prev_task, prev_applied, prev_user_set, prev_active_users) = {
        let mut s = inner.state.write().await;
        (
            s.cancel.take(),
            s.task.take(),
            s.applied.clone(),
            s.user_set.clone(),
            s.active_users,
        )
    };
    if let Some(c) = prev_cancel {
        c.cancel();
    }
    if let Some(t) = prev_task {
        let _ = t.await;
    }
    // Awaiting the parent JoinHandle resolves the `tokio::select!` arm
    // but does *not* await the TCP accept task that `Server::run`
    // spawned and only `abort()`s in `ServerHandle::drop`. Yield once
    // so that aborted child is scheduled and gets to drop its listener
    // before we try to rebind on the same port. The retry loop below
    // covers the residual race when the child needs more than a single
    // poll to fully release the fd.
    tokio::task::yield_now().await;

    // Path B: build the single server through `ServerBuilder` so we
    // can capture `FlowStat`. `inst.config` carries the
    // `ServerUserManager` we set in `build_service_config` (we never
    // touch it again), so EIH continues to work the same as under
    // `run_server`.
    let (flow_stat, server) = match build_single_server_with_retry(config).await {
        Ok(pair) => pair,
        Err(err) => {
            if let Some(previous) = prev_applied {
                tracing::warn!(
                    target: "nsp::ss",
                    error = %err,
                    "ss rebind failed; restoring previous listener"
                );
                // The fallback restores EVENTUAL availability only. Between
                // the cancel of the old listener above and a successful
                // rebind (whether of the new config or this rollback to the
                // previous config), any in-flight client connection attempt
                // to the bound port will see connection-refused; existing
                // sessions on the cancelled listener are torn down by the
                // `tokio::select!` arm in the spawned task. A bind-new-first
                // implementation (requires either the upstream
                // `ServerBuilder` accepting a pre-bound `TcpListener`, or
                // portable `SO_REUSEPORT`) is needed to close that
                // cancel-to-rebind window.
                // TODO(NSP-015): bind-new-first to eliminate the
                // cancel-to-rebind connection-refused window.
                if let Err(restore_err) = restore_previous_server(
                    inner,
                    previous,
                    prev_user_set,
                    prev_active_users,
                    &listen,
                )
                .await
                {
                    return Err(SsError::Config(format!(
                        "{err}; failed to restore previous ss listener: {restore_err}"
                    )));
                }
            }
            return Err(err);
        }
    };

    let cancel = CancellationToken::new();
    let child = cancel.clone();
    let task = tokio::spawn(async move {
        tokio::select! {
            res = server.run() => res,
            _ = child.cancelled() => Ok(()),
        }
    });

    {
        let mut s = inner.state.write().await;
        s.cancel = Some(cancel);
        s.task = Some(task);
        s.running = true;
        s.active_users = active_users;
        s.user_set = active_user_views;
        s.flow_stat = Some(flow_stat);
        // Fresh server -> fresh counters; the next flusher tick
        // observes deltas from zero, not against the prior server.
        s.last_rx = 0;
        s.last_tx = 0;
        s.applied = Some(desired);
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

async fn restore_previous_server(
    inner: &Arc<Inner>,
    previous: AppliedState,
    previous_user_set: Vec<ActiveUser>,
    previous_active_users: u64,
    failed_listen: &Listen,
) -> Result<(), SsError> {
    let config = build_service_config(
        previous.bind,
        previous.port,
        inner.method,
        &previous.server_psk,
        previous.users.clone(),
    )?;
    let (flow_stat, server) = build_single_server_with_retry(config).await?;
    let cancel = CancellationToken::new();
    let child = cancel.clone();
    let task = tokio::spawn(async move {
        tokio::select! {
            res = server.run() => res,
            _ = child.cancelled() => Ok(()),
        }
    });

    {
        let mut listen = inner.listen.write().await;
        if listen.bind == failed_listen.bind && listen.port == failed_listen.port {
            listen.bind = previous.bind;
            listen.port = previous.port;
        }
    }
    {
        let mut s = inner.state.write().await;
        s.cancel = Some(cancel);
        s.task = Some(task);
        s.running = true;
        s.active_users = previous_active_users;
        s.user_set = previous_user_set;
        s.flow_stat = Some(flow_stat);
        s.last_rx = 0;
        s.last_tx = 0;
        s.applied = Some(previous);
    }
    inner
        .metrics
        .active_users
        .store(previous_active_users, Ordering::Relaxed);
    Ok(())
}

/// Thin reimplementation of the single-server branch of
/// `shadowsocks_service::server::run`. We accept exactly one server
/// instance, pull the `ServerConfig` out of it (with `user_manager`
/// intact), feed it through `ServerBuilder`, and return both the
/// captured `FlowStat` and the built `Server`.
///
/// Apart from `flow_stat()` capture, the only deviation from a default
/// `ServerBuilder` is the `AcceptOpts.tcp.keepalive = Some(15s)` that
/// upstream's `run` applies when no explicit value is configured. nsp
/// does not configure any other accept/connect option, ACL, DNS
/// resolver, manager address, plugin, or security override, so the
/// remaining fields match upstream's defaults trivially.
///
/// Returns the raw `io::Error` on failure so the caller can pattern
/// match on `ErrorKind::AddrInUse` (see
/// [`build_single_server_with_retry`]).
async fn build_single_server(
    config: SsServiceConfig,
) -> std::io::Result<(Arc<FlowStat>, shadowsocks_service::server::Server)> {
    debug_assert_eq!(config.config_type, ConfigType::Server);
    let inst = config.server.into_iter().next().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "ss service config has zero server instances",
        )
    })?;
    let svr_cfg = inst.config; // carries `ServerUserManager` when EIH is configured

    let mut builder = ServerBuilder::new(svr_cfg);
    let mut accept_opts = AcceptOpts::default();
    accept_opts.tcp.keepalive = Some(SERVER_DEFAULT_KEEPALIVE);
    builder.set_accept_opts(accept_opts);

    let flow_stat = builder.flow_stat();
    let server = builder.build().await?;
    Ok((flow_stat, server))
}

/// Bind retry shell over [`build_single_server`]. Only retries on
/// `EADDRINUSE`; any other build error is surfaced immediately. The
/// retry budget ([`REBIND_RETRY_ATTEMPTS`] × [`REBIND_RETRY_BACKOFF`])
/// is sized to ride out the post-cancel listener drop race documented
/// at the top of this file.
///
/// `ServerConfig` is `Clone` (the `ServerUserManager` lives behind an
/// `Arc` internally) so a fresh `SsServiceConfig` can be assembled
/// per attempt without rebuilding the user manager.
async fn build_single_server_with_retry(
    config: SsServiceConfig,
) -> Result<(Arc<FlowStat>, shadowsocks_service::server::Server), SsError> {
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
        match build_single_server(attempt_cfg).await {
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
/// one user is active — attribute the delta to that user via the
/// per-user prom counter and the `ss_user_traffic_samples` table. The
/// watermark advances unconditionally so a transient multi-user period
/// does not produce one giant attribution when the set collapses back
/// to a single user.
async fn flush_ss_traffic(inner: &Arc<Inner>) {
    let (delta_rx, delta_tx, attribution) = {
        let mut s = inner.state.write().await;
        let Some(flow) = s.flow_stat.clone() else {
            return;
        };
        let raw_rx = flow.rx();
        let raw_tx = flow.tx();
        let drx = raw_rx.saturating_sub(s.last_rx);
        let dtx = raw_tx.saturating_sub(s.last_tx);
        s.last_rx = raw_rx;
        s.last_tx = raw_tx;
        let attribution: Option<ActiveUser> = if s.user_set.len() == 1 {
            Some(s.user_set[0].clone())
        } else {
            None
        };
        (drx, dtx, attribution)
    };
    if delta_rx == 0 && delta_tx == 0 {
        return;
    }
    let Some(user) = attribution else {
        tracing::debug!(
            target: "nsp::ss",
            delta_rx,
            delta_tx,
            "dropping ss traffic delta: not exactly one active user (no per-user attribution from upstream FlowStat)"
        );
        return;
    };
    // Bump per-user prom counters first so a slow DB write does not
    // delay metric visibility on /metrics. The flusher emits directly
    // (instead of routing through `ByteObserver`) because no
    // per-connection counter buffer exists here — the global FlowStat
    // is the only source.
    if delta_rx > 0 {
        metrics::counter!(
            METRIC_SS_RX_BYTES,
            "user" => user.user_name.as_ref().to_owned(),
        )
        .increment(delta_rx);
    }
    if delta_tx > 0 {
        metrics::counter!(
            METRIC_SS_TX_BYTES,
            "user" => user.user_name.as_ref().to_owned(),
        )
        .increment(delta_tx);
    }

    let now = chrono::Utc::now().timestamp();
    let repo = SsTrafficRepo::new(&inner.db);
    if let Err(err) = repo.record(&user.user_id, delta_rx, delta_tx, now).await {
        tracing::warn!(
            target: "nsp::ss",
            user_id = %user.user_id,
            error = %err,
            "ss traffic record failed"
        );
    }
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

fn probe_port_bindable(bind: IpAddr, port: u16) -> Availability {
    // A best-effort bind: the port may still be bound in a few places we
    // don't see (e.g. another process after this probe). Good enough for a
    // status surface that caches the result briefly.
    let addr = SocketAddr::new(bind, port);
    match std::net::TcpListener::bind(addr) {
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
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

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
        tx.send(ApplyTick { done: Some(d1_tx) }).unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        tx.send(ApplyTick { done: None }).unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        tx.send(ApplyTick { done: Some(d2_tx) }).unwrap();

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
