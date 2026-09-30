//! SOCKS5 + HTTP CONNECT proxy driver.
//!
//! The driver owns two tokio listener tasks (one per protocol) sharing
//! a single in-memory auth map. Every credential mutation persists to
//! the DB and then schedules an apply tick; the debounced apply loop
//! rebuilds the in-memory map from `proxy_credentials` so the live
//! auth set converges with the desired state.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex as StdMutex, Weak,
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use nsp_core::{
    crypto::MasterKey,
    driver::{Driver, DriverStatus, ProtocolKind},
    reconciler::ReconcileTarget,
    Result as CoreResult,
};
use nsp_db::{
    Pool, ProxyRepo, ProxyTrafficRepo, ProxyTrafficSample, ProxyTrafficSummary, UsersRepo,
};
use nsp_split_driver::{NoopMarker, SplitMarker};
use rand::{rngs::OsRng, RngCore};
use tokio::{
    net::TcpListener,
    sync::{mpsc, oneshot, Mutex, Notify, RwLock, Semaphore},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

use crate::{error::ProxyError, http::run_http_listener, socks5::run_socks5_listener};

/// Periodic flush cadence for the in-process traffic-sample channel.
/// Short enough that a long-lived connection sees its bucketed sample
/// arrive within the same hour it generated the bytes; long enough that
/// the flusher does not dominate SQLite write traffic on idle nodes.
const TRAFFIC_FLUSH_INTERVAL: Duration = Duration::from_secs(5);

/// Per-user password length, in bytes. The password is rendered as
/// printable alphanumeric ASCII so it can be typed into URL forms like
/// `socks5://user:pass@host`. 24 alphanumeric chars carries ~143 bits
/// of entropy — comfortably above the threshold where online guessing
/// is feasible.
pub const PASSWORD_LEN: usize = 24;

/// Length of the generated proxy username. 16 alphanumeric chars yields
/// ~95 bits of entropy — enough to make username enumeration useless.
pub const USERNAME_LEN: usize = 16;

/// Default debounce window for coalescing apply bursts.
pub const DEFAULT_APPLY_DEBOUNCE_MS: u64 = 500;

/// Per-listener cap on concurrent in-flight connections. Bounds the
/// worst-case memory blast radius of a slowloris-style flood — each
/// half-open handshake allocates only a small read buffer, but with
/// no ceiling an attacker could exhaust file descriptors. 4096 is
/// generous for a self-hosted proxy and prevents the file table from
/// dominating sizing decisions on small hosts.
pub const DEFAULT_MAX_INFLIGHT: usize = 4096;

/// Alphabet used for usernames and passwords: digits + ASCII letters.
/// Excludes URL-special characters so the strings can be safely
/// interpolated into a userinfo segment without percent-encoding.
const ALPHABET: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

const AVAILABILITY_TTL: Duration = Duration::from_secs(10);

/// Preflight precondition report. `available == false` means the driver
/// cannot be (re)started right now; `reason` holds a short explanation.
#[derive(Debug, Clone)]
pub struct Availability {
    pub available: bool,
    pub reason: Option<String>,
}

/// Static parameters the driver needs at construction time.
#[derive(Clone, Debug)]
pub struct ProxyDriverConfig {
    pub bind: IpAddr,
    pub socks5_port: u16,
    pub http_port: u16,
    pub public_host: String,
    pub debounce: Duration,
    /// Disable the loopback / link-local destination filter. **Tests
    /// only.** Production callers should leave this `false` — the
    /// default blocks proxying to the colocated admin API and to cloud
    /// metadata endpoints (IMDS at 169.254.169.254).
    pub allow_loopback_destinations: bool,
    /// Also block RFC1918 (10/8, 172.16/12, 192.168/16) and IPv6 ULA
    /// (fc00::/7) destinations. Default `false` — the common deployment
    /// is to let users reach LAN / WireGuard-internal hosts. Set to
    /// `true` when the proxy should only egress to the public internet.
    pub block_private_destinations: bool,
    /// Global concurrent-connection ceiling. See `DEFAULT_MAX_INFLIGHT`.
    pub max_inflight: usize,
}

impl ProxyDriverConfig {
    pub fn new(
        bind: IpAddr,
        socks5_port: u16,
        http_port: u16,
        public_host: String,
        debounce_ms: u64,
    ) -> Self {
        Self {
            bind,
            socks5_port,
            http_port,
            public_host,
            debounce: Duration::from_millis(debounce_ms),
            allow_loopback_destinations: false,
            block_private_destinations: false,
            max_inflight: DEFAULT_MAX_INFLIGHT,
        }
    }
}

/// Driver-level counters surfaced to the HTTP status endpoint.
#[derive(Default)]
pub struct Metrics {
    pub reload_count: AtomicU64,
    pub active_users: AtomicU64,
    pub last_swap_ms: AtomicU64,
}

/// Snapshot returned by `ProxyDriver::status`.
#[derive(Debug, Clone)]
pub struct ProxySnapshot {
    pub running: bool,
    pub socks5_port: u16,
    pub http_port: u16,
    pub public_host: String,
    pub users: u64,
    pub reload_count: u64,
    pub last_swap_ms: u64,
}

/// Client material returned for display / download. Contains the
/// freshly generated password; redact before logging and only return
/// to the owner of the user record.
#[derive(Debug, Clone)]
pub struct ProxyClientMaterial {
    pub user_id: String,
    pub name: String,
    pub username: String,
    pub password: String,
    pub socks5_url: String,
    pub http_url: String,
}

/// Listing entry; does NOT include the password.
#[derive(Debug, Clone)]
pub struct ProxyUserListing {
    pub user_id: String,
    pub name: String,
    pub username: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug)]
struct Listen {
    bind: IpAddr,
    socks5_port: u16,
    http_port: u16,
    public_host: String,
}

/// In-memory entry for an authenticated proxy user. The username is
/// the public identifier carried in the SOCKS5 / Basic credentials; the
/// password is compared in constant time on every accepted connection;
/// `user_id` and `user_name` are threaded through so the byte-counting
/// stream can attribute traffic deltas to the right user without
/// re-hitting the DB on every chunk.
#[derive(Clone, Debug)]
pub(crate) struct AuthEntry {
    pub(crate) password: Vec<u8>,
    pub(crate) sessions: Arc<UserSessions>,
    pub(crate) user_id: String,
    pub(crate) user_name: Arc<str>,
}

/// A revoked lifetime cannot register a session, even through an old auth entry.
#[derive(Debug, Default)]
pub(crate) struct UserSessions {
    state: StdMutex<(bool, usize)>,
    cancel: CancellationToken,
    idle: Notify,
}

impl UserSessions {
    pub(crate) fn register(entry: &AuthEntry) -> Option<AuthSession> {
        let mut state = entry.sessions.state.lock().expect("session state");
        if state.0 {
            return None;
        }
        state.1 += 1;
        Some(AuthSession {
            entry: entry.clone(),
        })
    }

    async fn revoke(&self) {
        {
            let mut state = self.state.lock().expect("session state");
            state.0 = true;
            self.cancel.cancel();
        }
        loop {
            let idle = self.idle.notified();
            if self.state.lock().expect("session state").1 == 0 {
                return;
            }
            idle.await;
        }
    }
}

pub(crate) struct AuthSession {
    entry: AuthEntry,
}

impl AuthSession {
    pub(crate) async fn cancelled(&self) {
        self.entry.sessions.cancel.cancelled().await;
    }
}

impl std::ops::Deref for AuthSession {
    type Target = AuthEntry;
    fn deref(&self) -> &Self::Target {
        &self.entry
    }
}

impl Drop for AuthSession {
    fn drop(&mut self) {
        let mut state = self.entry.sessions.state.lock().expect("session state");
        state.1 -= 1;
        if state.1 == 0 {
            self.entry.sessions.idle.notify_one();
        }
    }
}

/// Shared in-memory auth set. Keyed by username; the value is the
/// per-user [`AuthEntry`]. The driver rewrites the map wholesale on
/// every apply, so readers can take a fresh `RwLock::read()` per
/// request without races.
pub(crate) type AuthMap = Arc<RwLock<HashMap<String, AuthEntry>>>;

/// Sample of in-process proxy traffic, produced by listener tasks at
/// connection close and consumed by the traffic flusher. Buffered with
/// `try_send` so a saturated flusher drops samples rather than blocking
/// the data plane.
#[derive(Debug, Clone)]
pub(crate) struct TrafficSample {
    pub(crate) user_id: String,
    pub(crate) rx_bytes: u64,
    pub(crate) tx_bytes: u64,
}

pub(crate) type TrafficSender = mpsc::UnboundedSender<TrafficSample>;

/// Destination policy applied to every CONNECT target after DNS
/// resolution but before the upstream `connect()`. The default policy
/// blocks loopback and link-local addresses (would expose the
/// colocated admin API and cloud IMDS at 169.254.169.254); RFC1918 /
/// ULA ranges are NOT blocked because a common deployment is to point
/// users at LAN / WireGuard-internal hosts.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DestinationPolicy {
    pub(crate) allow_loopback: bool,
    pub(crate) block_private: bool,
}

impl DestinationPolicy {
    pub(crate) fn blocks(self, ip: std::net::IpAddr) -> bool {
        if self.allow_loopback {
            return false;
        }
        // Canonicalize IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to its V4 form
        // before classification. Without this, an attacker can wrap a
        // blocked V4 address in a V6 literal — or resolve a hostname to one
        // — to slip past the loopback / link-local / metadata filter, since
        // the V6 predicates below do not recognize the embedded V4 address
        // (`segments()[0] == 0`). On Linux dual-stack sockets the mapped
        // address still connects to the V4 listener, so this is a real
        // SSRF bypass. `to_ipv4_mapped()` matches only the `::ffff:0:0/96`
        // range, so genuine V6 loopback (`::1`) and unspecified (`::`)
        // remain classified by the V6 arm.
        let ip = match ip {
            std::net::IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map_or(std::net::IpAddr::V6(v6), std::net::IpAddr::V4),
            other => other,
        };
        match ip {
            std::net::IpAddr::V4(v4) => {
                if v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() {
                    return true;
                }
                self.block_private && v4.is_private()
            }
            std::net::IpAddr::V6(v6) => {
                if v6.is_loopback()
                    || v6.is_unspecified()
                    // is_unicast_link_local is unstable; check the
                    // prefix directly: fe80::/10.
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
                {
                    return true;
                }
                // IPv6 ULA: fc00::/7 (covers fc00::/8 and fd00::/8).
                self.block_private && (v6.segments()[0] & 0xfe00) == 0xfc00
            }
        }
    }
}

struct Inner {
    db: Pool,
    master_key: Arc<MasterKey>,
    listen: RwLock<Listen>,
    debounce: Duration,
    state: RwLock<RunState>,
    apply_ch: RwLock<ApplyChannel>,
    metrics: Metrics,
    availability_cache: RwLock<Option<(Instant, Availability)>>,
    reconcile_notify: RwLock<Option<Arc<Notify>>>,
    auth: AuthMap,
    // Order complete auth rebuilds with managed removal so stale reads cannot reinstall access.
    auth_mutation: Mutex<()>,
    user_sessions: StdMutex<HashMap<String, Weak<UserSessions>>>,
    /// Global concurrent-connection ceiling. Slowloris-style flooders
    /// hold many half-open sockets; without a cap the OS file table
    /// becomes a denial-of-service vector. Each accepted connection
    /// acquires one permit; the permit is released when its task ends.
    inflight: Arc<Semaphore>,
    /// Destination filter applied to every CONNECT target.
    destination_policy: DestinationPolicy,
    marker: Arc<dyn SplitMarker>,
    /// In-memory traffic-sample channel. Sample channel ends with the
    /// running driver; on stop the receiver is dropped and the senders
    /// no-op for the lifetime of the connection.
    traffic_ch: RwLock<TrafficChannel>,
}

struct TrafficChannel {
    tx: TrafficSender,
    rx: Option<mpsc::UnboundedReceiver<TrafficSample>>,
}

impl TrafficChannel {
    fn fresh() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self { tx, rx: Some(rx) }
    }
}

/// One apply tick. Carries an optional `done` oneshot so callers that
/// need the auth map to actually reflect their mutation before
/// returning can wait for it ([`ProxyDriver::apply_all_blocking`]).
/// Fire-and-forget callers (the reconciler periodic tick) leave it
/// `None`.
///
/// Multiple ticks within a debounce window are coalesced into a single
/// `sync_from_db` call; all their `done` senders are notified together
/// once that sync completes — the payload carries the sync's success
/// or the stringified failure, so a synchronous API caller can fail
/// 5xx instead of returning 200 with stale runtime state.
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

/// Materialised fingerprint of the proxy auth set that the listener
/// tasks are currently serving. Used by `sync_from_db` to short-circuit
/// rebuilds when the desired state matches what we last applied. This
/// turns the periodic reconciler tick and the post-mutation reconciler
/// nudge (from API handlers calling `notify_reconciler` after a
/// synchronous `apply_all_blocking`) into no-ops, avoiding redundant
/// DB reads + password decryption and skipping the brief write-lock
/// contention that the auth-map swap would otherwise impose on the
/// listener tasks.
///
/// Password bytes are sensitive: same exposure as the live auth map,
/// which already holds them in memory. Cleared on `stop()`.
#[derive(Clone, PartialEq, Eq)]
struct AppliedState {
    /// Sorted by `username` so equality compares two stable
    /// representations of the same set without depending on DB row
    /// order.
    users: Vec<AppliedUser>,
}

#[derive(Clone, PartialEq, Eq)]
struct AppliedUser {
    username: String,
    password: Vec<u8>,
    user_id: String,
    user_name: String,
}

#[derive(Default)]
struct RunState {
    socks5_task: Option<JoinHandle<()>>,
    http_task: Option<JoinHandle<()>>,
    cancel: Option<CancellationToken>,
    apply_task: Option<JoinHandle<()>>,
    traffic_task: Option<JoinHandle<()>>,
    running: bool,
    active_users: u64,
    /// Fingerprint of the auth set the live listener tasks are
    /// currently serving. `sync_from_db` compares freshly-loaded DB
    /// state against this and short-circuits when they match.
    applied: Option<AppliedState>,
}

/// SOCKS5 + HTTP CONNECT proxy driver.
///
/// Clone-cheap: backed by an `Arc<Inner>`.
#[derive(Clone)]
pub struct ProxyDriver {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for ProxyDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyDriver")
            .field("debounce_ms", &self.inner.debounce.as_millis())
            .finish()
    }
}

impl ProxyDriver {
    pub fn new(config: ProxyDriverConfig, db: Pool, master_key: Arc<MasterKey>) -> Self {
        Self::with_marker(config, db, master_key, Arc::new(NoopMarker))
    }

    pub fn with_marker(
        config: ProxyDriverConfig,
        db: Pool,
        master_key: Arc<MasterKey>,
        marker: Arc<dyn SplitMarker>,
    ) -> Self {
        let inner = Arc::new(Inner {
            db,
            master_key,
            listen: RwLock::new(Listen {
                bind: config.bind,
                socks5_port: config.socks5_port,
                http_port: config.http_port,
                public_host: config.public_host,
            }),
            debounce: config.debounce,
            state: RwLock::new(RunState::default()),
            apply_ch: RwLock::new(ApplyChannel::fresh()),
            auth_mutation: Mutex::new(()),
            user_sessions: StdMutex::new(HashMap::new()),
            metrics: Metrics::default(),
            availability_cache: RwLock::new(None),
            reconcile_notify: RwLock::new(None),
            auth: Arc::new(RwLock::new(HashMap::new())),
            inflight: Arc::new(Semaphore::new(if config.max_inflight == 0 {
                DEFAULT_MAX_INFLIGHT
            } else {
                config.max_inflight
            })),
            destination_policy: DestinationPolicy {
                allow_loopback: config.allow_loopback_destinations,
                block_private: config.block_private_destinations,
            },
            marker,
            traffic_ch: RwLock::new(TrafficChannel::fresh()),
        });
        Self { inner }
    }

    pub async fn socks5_port(&self) -> u16 {
        self.inner.listen.read().await.socks5_port
    }

    pub async fn http_port(&self) -> u16 {
        self.inner.listen.read().await.http_port
    }

    pub async fn public_host(&self) -> String {
        self.inner.listen.read().await.public_host.clone()
    }

    /// Update the live listener. Any port / bind change requires a swap
    /// so the listener tasks rebind; `public_host` only affects rendered
    /// client URLs and is hot-applied without a swap.
    pub async fn set_listen(
        &self,
        bind: Option<IpAddr>,
        socks5_port: Option<u16>,
        http_port: Option<u16>,
        public_host: Option<String>,
    ) -> Result<(), ProxyError> {
        let mut needs_swap = false;
        {
            let mut l = self.inner.listen.write().await;
            if let Some(b) = bind {
                if l.bind != b {
                    l.bind = b;
                    needs_swap = true;
                }
            }
            if let Some(p) = socks5_port {
                if l.socks5_port != p {
                    l.socks5_port = p;
                    needs_swap = true;
                }
            }
            if let Some(p) = http_port {
                if l.http_port != p {
                    l.http_port = p;
                    needs_swap = true;
                }
            }
            if let Some(h) = public_host {
                l.public_host = h;
            }
        }
        *self.inner.availability_cache.write().await = None;
        if needs_swap && self.is_running().await {
            // A swap rebinds both listeners; the simplest way is to stop
            // and start. `restart` does the dance under the running lock.
            self.restart_listeners().await?;
        }
        Ok(())
    }

    /// Emit an apply tick; the debounced loop consumes it. Returns
    /// immediately — see [`Self::apply_all_blocking`] when the caller
    /// needs the auth map to actually reflect the mutation (e.g. a
    /// user-mutation API whose client is about to retry with the new
    /// credentials).
    pub async fn apply_all(&self) -> Result<(), ProxyError> {
        let tx = { self.inner.apply_ch.read().await.tx.clone() };
        tx.send(ApplyTick { done: None })
            .map_err(|e| ProxyError::Task(format!("apply channel closed: {e}")))
    }

    /// Emit an apply tick and await its completion. Multiple
    /// concurrent callers debounce-coalesce into a single sync; each
    /// gets notified together once that sync finishes. The sync's
    /// success or failure is propagated back through the oneshot so
    /// the caller can fail a synchronous API mutation with a 5xx
    /// rather than reporting 200 + new credential while the runtime
    /// auth map still holds the old one.
    ///
    /// If the completion sender is dropped before reporting a result
    /// (driver stopped, apply loop exited mid-shutdown), the caller
    /// receives [`ProxyError::ApplyAborted`] rather than a false
    /// success.
    pub async fn apply_all_blocking(&self) -> Result<(), ProxyError> {
        let (done_tx, done_rx) = oneshot::channel();
        {
            let tx = self.inner.apply_ch.read().await.tx.clone();
            tx.send(ApplyTick {
                done: Some(done_tx),
            })
            .map_err(|e| ProxyError::Task(format!("apply channel closed: {e}")))?;
        }
        match done_rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(msg)) => Err(ProxyError::Apply(msg)),
            Err(_) => {
                // Sender dropped without notifying us; the runtime
                // state may not reflect the caller's DB mutation.
                tracing::debug!(
                    target: "nsp::proxy",
                    "apply_all_blocking: completion channel dropped (driver stopping?)",
                );
                Err(ProxyError::ApplyAborted)
            }
        }
    }

    /// Register the reconciler wake handle.
    pub async fn set_reconcile_notify(&self, notify: Arc<Notify>) {
        *self.inner.reconcile_notify.write().await = Some(notify);
    }

    async fn notify_reconciler(&self) {
        if let Some(n) = self.inner.reconcile_notify.read().await.as_ref() {
            n.notify_one();
        }
    }

    /// Idempotent converge-toward-DB. Re-reads the credential table,
    /// decrypts every password, joins each row with `users.name` so the
    /// listeners can label byte-counting metrics by user name, and
    /// swaps the in-memory auth map. Safe to call whether or not the
    /// driver is running — the listeners always read from the same
    /// shared map.
    pub async fn sync_from_db(&self) -> Result<(), ProxyError> {
        let _auth_mutation = self.inner.auth_mutation.lock().await;
        let started = Instant::now();
        let repo = ProxyRepo::new(&self.inner.db);
        let users = UsersRepo::new(&self.inner.db);
        let rows = repo.list().await?;
        let dk = self.inner.master_key.data_key();
        let mut next: HashMap<String, AuthEntry> = HashMap::with_capacity(rows.len());
        for row in rows {
            let plain = dk.open(&row.password_enc)?;
            let password = plain;
            // Best-effort name lookup; fall back to user_id when the
            // user row was deleted under us (FK cascade should prevent
            // this, but a defensive label keeps cardinality bounded
            // either way).
            let user_name: Arc<str> = match users.get(&row.user_id).await? {
                Some(u) => Arc::from(u.name),
                None => Arc::from(row.user_id.clone()),
            };
            next.insert(
                row.username,
                AuthEntry {
                    password,
                    sessions: self.sessions_for_user(&row.user_id),
                    user_id: row.user_id,
                    user_name,
                },
            );
        }
        let active = next.len() as u64;

        // Diff-skip: if the auth set we just loaded is byte-for-byte
        // identical to what the listener tasks are already serving,
        // do nothing. The periodic reconciler tick (every 30 s) and
        // the post-mutation reconciler nudge (from API handlers
        // calling `notify_reconciler` after a synchronous
        // `apply_all_blocking`) routinely re-enter this path with no
        // actual state change — short-circuiting here avoids the
        // brief write-lock contention an empty swap would impose on
        // the listener tasks.
        let mut desired_users: Vec<AppliedUser> = next
            .iter()
            .map(|(username, entry)| AppliedUser {
                username: username.clone(),
                password: entry.password.clone(),
                user_id: entry.user_id.clone(),
                user_name: entry.user_name.as_ref().to_owned(),
            })
            .collect();
        desired_users.sort_by(|a, b| a.username.cmp(&b.username));
        let desired = AppliedState {
            users: desired_users,
        };
        {
            let s = self.inner.state.read().await;
            if s.applied.as_ref() == Some(&desired) && s.running {
                tracing::debug!(
                    target: "nsp::proxy",
                    active_users = active,
                    "proxy sync skipped: state unchanged"
                );
                return Ok(());
            }
        }

        {
            let mut auth = self.inner.auth.write().await;
            // Proxy credential applies do not rebind listener sockets;
            // existing listener tasks observe this atomic map replacement
            // on their next auth lookup.
            *auth = next;
        }
        {
            let mut s = self.inner.state.write().await;
            s.active_users = active;
            s.applied = Some(desired);
        }
        self.inner
            .metrics
            .active_users
            .store(active, Ordering::Relaxed);
        self.inner
            .metrics
            .reload_count
            .fetch_add(1, Ordering::Relaxed);
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.inner
            .metrics
            .last_swap_ms
            .store(elapsed_ms, Ordering::Relaxed);
        tracing::debug!(
            target: "nsp::proxy",
            active_users = active,
            elapsed_ms,
            "proxy auth map refreshed"
        );
        Ok(())
    }

    /// Enable the proxy for `user_id`. Generates a fresh
    /// username + password and persists the encrypted password under the
    /// user. If the driver is running an apply is scheduled; the
    /// reconciler is woken in both cases.
    pub async fn enable_user(&self, user_id: &str) -> Result<ProxyClientMaterial, ProxyError> {
        #[cfg(debug_assertions)]
        nsp_db::UsersRepo::new(&self.inner.db).standalone_issuance_count(true);
        let mutation_lock = self.user_mutation_lock(user_id).await;
        let _mutation_guard = mutation_lock.lock().await;

        let users = UsersRepo::new(&self.inner.db);
        let user = users.get(user_id).await?.ok_or(ProxyError::NotFound)?;

        // Reuse the existing username on re-enable so client configs
        // that quote `host:port` and the old username keep working.
        let repo = ProxyRepo::new(&self.inner.db);
        let username = match repo.get_by_user(user_id).await? {
            Some(existing) => existing.username,
            None => generate_token(USERNAME_LEN),
        };
        let password = generate_token(PASSWORD_LEN);
        let dk = self.inner.master_key.data_key();
        let enc = dk.seal(password.as_bytes())?;
        repo.enable_user(user_id, &username, &enc).await?;

        if self.is_running().await {
            self.apply_all_blocking().await?;
        }
        self.notify_reconciler().await;

        let listen = self.inner.listen.read().await.clone();
        let (socks5_url, http_url) = build_client_urls(&listen, &username, &password);
        tracing::info!(target: "nsp::proxy", %user_id, "proxy enable_user");
        Ok(ProxyClientMaterial {
            user_id: user.id,
            name: user.name,
            username,
            password,
            socks5_url,
            http_url,
        })
    }

    /// Disable the proxy for `user_id`. Removes the credential row and
    /// schedules an apply. Returns `true` when the user existed.
    pub async fn disable_user(&self, user_id: &str) -> Result<bool, ProxyError> {
        let mutation_lock = self.user_mutation_lock(user_id).await;
        let _mutation_guard = mutation_lock.lock().await;

        let repo = ProxyRepo::new(&self.inner.db);
        let removed = repo.disable_user(user_id).await?;
        if self.is_running().await {
            self.apply_all_blocking().await?;
        }
        self.notify_reconciler().await;
        if removed {
            tracing::info!(target: "nsp::proxy", %user_id, "proxy disable_user");
        }
        Ok(removed)
    }

    /// Rotate the password for an existing proxy-enabled user. The
    /// username is preserved so client config templates that already
    /// quote it keep working; only the secret changes.
    pub async fn rotate_user(&self, user_id: &str) -> Result<ProxyClientMaterial, ProxyError> {
        #[cfg(debug_assertions)]
        nsp_db::UsersRepo::new(&self.inner.db).standalone_issuance_count(true);
        let mutation_lock = self.user_mutation_lock(user_id).await;
        let _mutation_guard = mutation_lock.lock().await;

        let users = UsersRepo::new(&self.inner.db);
        let user = users.get(user_id).await?.ok_or(ProxyError::NotFound)?;
        let repo = ProxyRepo::new(&self.inner.db);
        let existing = repo
            .get_by_user(user_id)
            .await?
            .ok_or(ProxyError::NotFound)?;
        let password = generate_token(PASSWORD_LEN);
        let dk = self.inner.master_key.data_key();
        let enc = dk.seal(password.as_bytes())?;
        let updated = repo.update_password(user_id, &enc).await?;
        if !updated {
            return Err(ProxyError::NotFound);
        }
        if self.is_running().await {
            self.apply_all_blocking().await?;
        }
        self.notify_reconciler().await;

        let listen = self.inner.listen.read().await.clone();
        let (socks5_url, http_url) = build_client_urls(&listen, &existing.username, &password);
        tracing::info!(target: "nsp::proxy", %user_id, "proxy rotate_user");
        Ok(ProxyClientMaterial {
            user_id: user.id,
            name: user.name,
            username: existing.username,
            password,
            socks5_url,
            http_url,
        })
    }

    /// List every proxy-enabled credential row. The password is never
    /// returned; callers must rotate to obtain fresh secret material.
    pub async fn list_users(&self) -> Result<Vec<ProxyUserListing>, ProxyError> {
        let repo = ProxyRepo::new(&self.inner.db);
        let users = UsersRepo::new(&self.inner.db);
        let creds = repo.list().await?;
        let mut out = Vec::with_capacity(creds.len());
        for cred in creds {
            // Best-effort name lookup; ignore the row if the user was
            // deleted under us (FK cascade should prevent this).
            if let Some(user) = users.get(&cred.user_id).await? {
                out.push(ProxyUserListing {
                    user_id: cred.user_id,
                    name: user.name,
                    username: cred.username,
                    created_at: cred.created_at,
                    updated_at: cred.updated_at,
                });
            }
        }
        Ok(out)
    }

    /// Bring the driver up: spawn the SOCKS5 and HTTP listener tasks,
    /// the apply loop, and seed the in-memory auth map from the DB.
    /// Safe to re-call after a prior `stop()`.
    ///
    /// Failure semantics: if any step fails, the driver is restored to
    /// `running=false` with the auth map cleared and any half-spawned
    /// task awaited so callers can retry without observing a half-started
    /// "running but unreachable" state.
    pub async fn start(&self) -> Result<(), ProxyError> {
        if self.is_running().await {
            return Ok(());
        }
        // Prime the auth map BEFORE the listeners come up so the first
        // connection after `start` never races an empty map. The apply
        // loop is still spawned to handle subsequent reconciler ticks.
        self.sync_from_db().await?;
        if let Err(err) = self.spawn_listeners().await {
            self.rollback_start().await;
            return Err(err);
        }
        if let Err(err) = self.spawn_apply_loop().await {
            self.rollback_start().await;
            return Err(err);
        }
        if let Err(err) = self.spawn_traffic_flusher().await {
            self.rollback_start().await;
            return Err(err);
        }
        // Mark running only after every fallible step succeeded; this
        // keeps `status()` consistent with reality if any of the spawns
        // above had failed.
        self.inner.state.write().await.running = true;
        self.notify_reconciler().await;
        Ok(())
    }

    /// Tear down whatever subset of `start()` succeeded so the driver
    /// reverts to a clean stopped state. Idempotent.
    async fn rollback_start(&self) {
        let (cancel, socks5_task, http_task, apply_task, traffic_task) = {
            let mut s = self.inner.state.write().await;
            s.running = false;
            s.active_users = 0;
            // Drop the applied fingerprint so a subsequent `start()`
            // does a real sync regardless of whether the desired
            // state happens to match what was last live.
            s.applied = None;
            (
                s.cancel.take(),
                s.socks5_task.take(),
                s.http_task.take(),
                s.apply_task.take(),
                s.traffic_task.take(),
            )
        };
        if let Some(c) = cancel {
            c.cancel();
        }
        if let Some(t) = socks5_task {
            let _ = t.await;
        }
        if let Some(t) = http_task {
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
        *self.inner.apply_ch.write().await = ApplyChannel::fresh();
        *self.inner.traffic_ch.write().await = TrafficChannel::fresh();
        self.inner.auth.write().await.clear();
        self.inner.metrics.active_users.store(0, Ordering::Relaxed);
    }

    /// Cancel both listener tasks and the apply loop. Idempotent.
    pub async fn stop(&self) -> Result<(), ProxyError> {
        let (cancel, socks5_task, http_task, apply_task, traffic_task) = {
            let mut s = self.inner.state.write().await;
            s.running = false;
            s.active_users = 0;
            // Drop the applied fingerprint so a subsequent `start()`
            // does a real sync regardless of whether the desired
            // state happens to match what was last live.
            s.applied = None;
            (
                s.cancel.take(),
                s.socks5_task.take(),
                s.http_task.take(),
                s.apply_task.take(),
                s.traffic_task.take(),
            )
        };
        if let Some(c) = cancel {
            c.cancel();
        }
        if let Some(t) = socks5_task {
            let _ = t.await;
        }
        if let Some(t) = http_task {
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
        *self.inner.apply_ch.write().await = ApplyChannel::fresh();
        *self.inner.traffic_ch.write().await = TrafficChannel::fresh();
        // Clear the in-memory auth set so a stopped driver doesn't
        // accidentally serve cached creds if its listeners come back up
        // through some other path.
        self.inner.auth.write().await.clear();
        self.inner.metrics.active_users.store(0, Ordering::Relaxed);
        Ok(())
    }

    /// Cumulative byte totals for one proxy-enabled user, or `None`
    /// when no traffic has been recorded yet.
    pub async fn traffic_summary(
        &self,
        user_id: &str,
    ) -> Result<Option<ProxyTrafficSummary>, ProxyError> {
        Ok(ProxyTrafficRepo::new(&self.inner.db).get(user_id).await?)
    }

    /// Hour-bucketed byte deltas for one proxy-enabled user. `since`
    /// is an inclusive epoch-second lower bound; `limit` caps the
    /// returned series (defaults applied by the repo when `<= 0`).
    pub async fn traffic_samples(
        &self,
        user_id: &str,
        since: i64,
        limit: i64,
    ) -> Result<Vec<ProxyTrafficSample>, ProxyError> {
        Ok(ProxyTrafficRepo::new(&self.inner.db)
            .list_samples(user_id, since, limit)
            .await?)
    }

    pub async fn status(&self) -> ProxySnapshot {
        let (running, users) = {
            let s = self.inner.state.read().await;
            (s.running, s.active_users)
        };
        let listen = self.inner.listen.read().await.clone();
        ProxySnapshot {
            running,
            socks5_port: listen.socks5_port,
            http_port: listen.http_port,
            public_host: listen.public_host,
            users,
            reload_count: self.inner.metrics.reload_count.load(Ordering::Relaxed),
            last_swap_ms: self.inner.metrics.last_swap_ms.load(Ordering::Relaxed),
        }
    }

    pub async fn is_running(&self) -> bool {
        self.inner.state.read().await.running
    }

    /// Cached precondition probe — both listen ports must be bindable
    /// when the driver is not already running.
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
            let socks5 = probe_port_bindable(listen.bind, listen.socks5_port, "socks5");
            if socks5.available {
                probe_port_bindable(listen.bind, listen.http_port, "http")
            } else {
                socks5
            }
        };
        *self.inner.availability_cache.write().await = Some((Instant::now(), fresh.clone()));
        fresh
    }

    /// Remove live authentication before cancelling this user's sessions.
    /// Standalone credential mutations do not invoke this operation.
    pub async fn revoke_managed_sessions(&self, user_id: &str) {
        let _auth_mutation = self.inner.auth_mutation.lock().await;
        let sessions = {
            let mut auth = self.inner.auth.write().await;
            auth.retain(|_, entry| entry.user_id != user_id);
            let mut registry = self.inner.user_sessions.lock().expect("session registry");
            registry
                .remove(user_id)
                .and_then(|sessions| sessions.upgrade())
        };
        // Authentication was edited directly; the next apply must rebuild it even
        // when persisted credentials match the previous runtime fingerprint.
        self.inner.state.write().await.applied = None;
        if let Some(sessions) = sessions {
            sessions.revoke().await;
        }
    }

    fn sessions_for_user(&self, user_id: &str) -> Arc<UserSessions> {
        let mut registry = self.inner.user_sessions.lock().expect("session registry");
        registry.retain(|_, sessions| sessions.strong_count() > 0);
        if let Some(sessions) = registry.get(user_id).and_then(Weak::upgrade) {
            return sessions;
        }
        let sessions = Arc::new(UserSessions::default());
        registry.insert(user_id.to_owned(), Arc::downgrade(&sessions));
        sessions
    }

    // ------- internals -------

    async fn restart_listeners(&self) -> Result<(), ProxyError> {
        let (cancel, socks5_task, http_task) = {
            let mut s = self.inner.state.write().await;
            (s.cancel.take(), s.socks5_task.take(), s.http_task.take())
        };
        if let Some(c) = cancel {
            c.cancel();
        }
        if let Some(t) = socks5_task {
            let _ = t.await;
        }
        if let Some(t) = http_task {
            let _ = t.await;
        }
        self.spawn_listeners().await
    }

    async fn spawn_listeners(&self) -> Result<(), ProxyError> {
        let listen = self.inner.listen.read().await.clone();
        let socks5_addr = SocketAddr::new(listen.bind, listen.socks5_port);
        let http_addr = SocketAddr::new(listen.bind, listen.http_port);

        let socks5 = TcpListener::bind(socks5_addr)
            .await
            .map_err(|e| ProxyError::Config(format!("bind socks5 {socks5_addr}: {e}")))?;
        let http = TcpListener::bind(http_addr)
            .await
            .map_err(|e| ProxyError::Config(format!("bind http {http_addr}: {e}")))?;
        // Reflect OS-assigned ports back into the live listen so
        // `socks5_port()` / `http_port()` and the generated client URLs
        // describe the bound sockets when callers asked for port 0.
        if listen.socks5_port == 0 || listen.http_port == 0 {
            let mut live = self.inner.listen.write().await;
            if let Ok(addr) = socks5.local_addr() {
                live.socks5_port = addr.port();
            }
            if let Ok(addr) = http.local_addr() {
                live.http_port = addr.port();
            }
        }

        let cancel = CancellationToken::new();
        let socks5_cancel = cancel.clone();
        let http_cancel = cancel.clone();
        let socks5_auth = self.inner.auth.clone();
        let http_auth = self.inner.auth.clone();
        let socks5_inflight = self.inner.inflight.clone();
        let http_inflight = self.inner.inflight.clone();
        let socks5_policy = self.inner.destination_policy;
        let http_policy = self.inner.destination_policy;
        let socks5_marker = self.inner.marker.clone();
        let http_marker = self.inner.marker.clone();
        let socks5_traffic_tx = self.inner.traffic_ch.read().await.tx.clone();
        let http_traffic_tx = self.inner.traffic_ch.read().await.tx.clone();

        let socks5_task = tokio::spawn(async move {
            run_socks5_listener(
                socks5,
                socks5_auth,
                socks5_inflight,
                socks5_policy,
                socks5_marker,
                socks5_traffic_tx,
                socks5_cancel,
            )
            .await
        });
        let http_task = tokio::spawn(async move {
            run_http_listener(
                http,
                http_auth,
                http_inflight,
                http_policy,
                http_marker,
                http_traffic_tx,
                http_cancel,
            )
            .await
        });

        let mut s = self.inner.state.write().await;
        s.cancel = Some(cancel);
        s.socks5_task = Some(socks5_task);
        s.http_task = Some(http_task);
        Ok(())
    }

    async fn spawn_apply_loop(&self) -> Result<(), ProxyError> {
        let mut rx = {
            let mut ch = self.inner.apply_ch.write().await;
            ch.rx
                .take()
                .ok_or_else(|| ProxyError::Task("apply loop already started".to_owned()))?
        };
        let driver = self.clone();
        let debounce = self.inner.debounce;
        let handle = tokio::spawn(async move {
            while let Some(first) = rx.recv().await {
                let mut waiters: Vec<oneshot::Sender<Result<(), String>>> =
                    first.done.into_iter().collect();
                // Debounce: absorb additional ticks until `deadline`,
                // collecting their `done` senders so the single sync
                // we run notifies every caller that contributed a
                // tick.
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
                // Capture the sync outcome so every waiter sees the
                // same Ok/Err. The apply loop is the sole writer to
                // the auth map post-`start()`, so a stale reconciler
                // call serialized through here cannot overwrite a
                // fresh admin mutation: the latest DB read wins for
                // every waiter in the batch.
                let outcome = driver.sync_from_db().await.map_err(|e| e.to_string());
                if let Err(err) = &outcome {
                    tracing::warn!(target: "nsp::proxy", error = %err, "proxy apply failed");
                }
                for tx in std::mem::take(&mut waiters) {
                    let _ = tx.send(outcome.clone());
                }
            }
        });
        self.inner.state.write().await.apply_task = Some(handle);
        Ok(())
    }

    /// Drain the traffic-sample channel, coalesce deltas per user
    /// within each `TRAFFIC_FLUSH_INTERVAL` window, and persist them
    /// through [`ProxyTrafficRepo::record`]. The task exits when the
    /// channel is closed (driver stop replaces the channel) or when it
    /// is aborted directly.
    async fn spawn_traffic_flusher(&self) -> Result<(), ProxyError> {
        let mut rx = {
            let mut ch = self.inner.traffic_ch.write().await;
            ch.rx
                .take()
                .ok_or_else(|| ProxyError::Task("traffic flusher already started".to_owned()))?
        };
        let pool = self.inner.db.clone();
        let handle = tokio::spawn(async move {
            let mut buffer: HashMap<String, (u64, u64)> = HashMap::new();
            let mut tick = tokio::time::interval(TRAFFIC_FLUSH_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    received = rx.recv() => {
                        let Some(sample) = received else { break };
                        let entry = buffer.entry(sample.user_id).or_insert((0, 0));
                        entry.0 = entry.0.saturating_add(sample.rx_bytes);
                        entry.1 = entry.1.saturating_add(sample.tx_bytes);
                    }
                    _ = tick.tick() => {
                        flush_traffic_buffer(&pool, &mut buffer).await;
                    }
                }
            }
            // Drain any remaining samples before exiting so a clean
            // stop persists what we already observed.
            while let Ok(sample) = rx.try_recv() {
                let entry = buffer.entry(sample.user_id).or_insert((0, 0));
                entry.0 = entry.0.saturating_add(sample.rx_bytes);
                entry.1 = entry.1.saturating_add(sample.tx_bytes);
            }
            flush_traffic_buffer(&pool, &mut buffer).await;
        });
        self.inner.state.write().await.traffic_task = Some(handle);
        Ok(())
    }

    async fn user_mutation_lock(&self, user_id: &str) -> Arc<Mutex<()>> {
        nsp_db::UsersRepo::new(&self.inner.db).mutation_mutex(Some(user_id))
    }
}

async fn flush_traffic_buffer(pool: &Pool, buffer: &mut HashMap<String, (u64, u64)>) {
    if buffer.is_empty() {
        return;
    }
    let repo = ProxyTrafficRepo::new(pool);
    let now = chrono::Utc::now().timestamp();
    for (user_id, (rx, tx)) in buffer.drain() {
        if rx == 0 && tx == 0 {
            continue;
        }
        if let Err(err) = repo.record(&user_id, rx, tx, now).await {
            tracing::warn!(
                target: "nsp::proxy",
                %user_id,
                error = %err,
                "proxy traffic record failed"
            );
        }
    }
}

fn build_client_urls(listen: &Listen, username: &str, password: &str) -> (String, String) {
    let socks5 = format!(
        "socks5://{username}:{password}@{}:{}",
        listen.public_host, listen.socks5_port
    );
    let http = format!(
        "http://{username}:{password}@{}:{}",
        listen.public_host, listen.http_port
    );
    (socks5, http)
}

fn generate_token(len: usize) -> String {
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 64];
    let mut filled = 0;
    while filled < len {
        OsRng.fill_bytes(&mut buf);
        for &b in &buf {
            if filled == len {
                break;
            }
            // Modulo bias is negligible at 256 % 62 ≈ 8 — the input is
            // cryptographically uniform and 64 bytes overproduce so the
            // bias on rejection sampling would not change the outcome
            // here. We accept the trivial bias to keep the function
            // allocation-free.
            out.push(ALPHABET[(b as usize) % ALPHABET.len()] as char);
            filled += 1;
        }
    }
    out
}

fn probe_port_bindable(bind: IpAddr, port: u16, label: &'static str) -> Availability {
    let addr = SocketAddr::new(bind, port);
    match std::net::TcpListener::bind(addr) {
        Ok(_) => Availability {
            available: true,
            reason: None,
        },
        Err(e) => Availability {
            available: false,
            reason: Some(format!("{label} listen port {port} unavailable: {e}")),
        },
    }
}

#[async_trait]
impl ReconcileTarget for ProxyDriver {
    fn name(&self) -> &'static str {
        "proxy"
    }

    /// Route reconciler ticks through the apply loop instead of
    /// touching `sync_from_db` directly. The apply loop is the sole
    /// writer to the auth map once the driver is running, so a stale
    /// reconciler snapshot can no longer race a fresh admin mutation
    /// and resurrect rotated / disabled credentials.
    async fn sync_from_db(&self) -> std::result::Result<(), String> {
        if !self.is_running().await {
            // Apply loop is not spawned when stopped; `start()`
            // primes the auth map synchronously before flipping
            // `running`, so the reconciler has no work to do here.
            return Ok(());
        }
        self.apply_all_blocking().await.map_err(|e| e.to_string())
    }
}

#[async_trait]
impl Driver for ProxyDriver {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Proxy
    }

    async fn spawn(&self) -> CoreResult<()> {
        self.start().await.map_err(|e| match e {
            ProxyError::Core(c) => c,
            other => nsp_core::CoreError::Internal(other.to_string()),
        })
    }

    async fn status(&self) -> CoreResult<DriverStatus> {
        let snap = ProxyDriver::status(self).await;
        Ok(DriverStatus {
            protocol: ProtocolKind::Proxy,
            running: snap.running,
            listen_port: Some(snap.socks5_port),
            active_clients: snap.users,
        })
    }

    async fn shutdown(&self) -> CoreResult<()> {
        self.stop().await.map_err(|e| match e {
            ProxyError::Core(c) => c,
            other => nsp_core::CoreError::Internal(other.to_string()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_token_length_and_alphabet() {
        for n in [1usize, 8, 16, 24, 32, 64] {
            let s = generate_token(n);
            assert_eq!(s.len(), n);
            assert!(s.chars().all(|c| c.is_ascii_alphanumeric()));
        }
    }

    #[test]
    fn generate_token_is_random() {
        let a = generate_token(32);
        let b = generate_token(32);
        assert_ne!(a, b);
    }

    #[test]
    fn destination_policy_blocks_loopback_and_link_local_by_default() {
        let policy = DestinationPolicy {
            allow_loopback: false,
            block_private: false,
        };
        // IPv4
        assert!(policy.blocks("127.0.0.1".parse().unwrap()));
        assert!(policy.blocks("127.5.5.5".parse().unwrap()));
        assert!(policy.blocks("0.0.0.0".parse().unwrap()));
        // Cloud metadata.
        assert!(policy.blocks("169.254.169.254".parse().unwrap()));
        // RFC1918 is allowed (used for WG-internal targets).
        assert!(!policy.blocks("10.0.0.1".parse().unwrap()));
        assert!(!policy.blocks("192.168.1.1".parse().unwrap()));
        assert!(!policy.blocks("172.16.0.1".parse().unwrap()));
        // Public.
        assert!(!policy.blocks("1.1.1.1".parse().unwrap()));
        // IPv6
        assert!(policy.blocks("::1".parse().unwrap()));
        assert!(policy.blocks("::".parse().unwrap()));
        assert!(policy.blocks("fe80::1".parse().unwrap()));
        assert!(!policy.blocks("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn destination_policy_blocks_ipv4_mapped_ipv6() {
        // Regression for the SSRF bypass: a blocked V4 address wrapped in an
        // IPv4-mapped IPv6 literal (`::ffff:a.b.c.d`) must be filtered as the
        // embedded V4 address, not slip through the V6 arm.
        let policy = DestinationPolicy {
            allow_loopback: false,
            block_private: false,
        };
        assert!(policy.blocks("::ffff:127.0.0.1".parse().unwrap()));
        assert!(policy.blocks("::ffff:169.254.169.254".parse().unwrap()));
        // Mapped private address: only blocked under block_private.
        assert!(!policy.blocks("::ffff:10.0.0.1".parse().unwrap()));
        // A mapped public address stays allowed.
        assert!(!policy.blocks("::ffff:1.1.1.1".parse().unwrap()));

        let strict = DestinationPolicy {
            allow_loopback: false,
            block_private: true,
        };
        assert!(strict.blocks("::ffff:10.0.0.1".parse().unwrap()));
        assert!(strict.blocks("::ffff:192.168.1.1".parse().unwrap()));
        // Genuine V6 loopback / unspecified are unaffected by the
        // canonicalization (to_ipv4_mapped returns None for them).
        assert!(strict.blocks("::1".parse().unwrap()));
        assert!(strict.blocks("::".parse().unwrap()));
    }

    #[test]
    fn destination_policy_allow_loopback_disables_filter() {
        let policy = DestinationPolicy {
            allow_loopback: true,
            block_private: false,
        };
        assert!(!policy.blocks("127.0.0.1".parse().unwrap()));
        assert!(!policy.blocks("169.254.169.254".parse().unwrap()));
    }

    /// Mirrors the SS-driver test by the same name: proves the new
    /// `ApplyTick` plumbing notifies every waiter that contributed a
    /// tick to a coalesced sync, that fire-and-forget ticks
    /// (done=None) coexist without panicking, and that the outcome
    /// of the single coalesced sync is broadcast to every waiter
    /// (success here; failure path is covered by the
    /// `apply_failure_propagates_*` integration tests).
    #[tokio::test(start_paused = true)]
    async fn blocking_ticks_are_notified_after_coalesced_sync() {
        use std::sync::atomic::AtomicUsize;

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
        // single coalesced sync.
        let (d1_tx, d1_rx) = oneshot::channel();
        let (d2_tx, d2_rx) = oneshot::channel();
        tx.send(ApplyTick { done: Some(d1_tx) }).unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        tx.send(ApplyTick { done: None }).unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        tx.send(ApplyTick { done: Some(d2_tx) }).unwrap();

        // Advance past the debounce window so the swap stub runs.
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!(counter.load(Ordering::Relaxed), 1, "coalesced sync");
        assert!(matches!(d1_rx.await, Ok(Ok(()))));
        assert!(matches!(d2_rx.await, Ok(Ok(()))));

        drop(tx);
        let _ = handle.await;
    }

    #[test]
    fn destination_policy_block_private_extends_filter() {
        let policy = DestinationPolicy {
            allow_loopback: false,
            block_private: true,
        };
        // RFC1918 now refused.
        assert!(policy.blocks("10.0.0.1".parse().unwrap()));
        assert!(policy.blocks("192.168.1.1".parse().unwrap()));
        assert!(policy.blocks("172.16.0.1".parse().unwrap()));
        // ULA refused.
        assert!(policy.blocks("fc00::1".parse().unwrap()));
        assert!(policy.blocks("fd12:3456:789a::1".parse().unwrap()));
        // Loopback & link-local still refused.
        assert!(policy.blocks("127.0.0.1".parse().unwrap()));
        // Public still allowed.
        assert!(!policy.blocks("1.1.1.1".parse().unwrap()));
        assert!(!policy.blocks("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn proxy_driver_consults_marker_on_connect() {
        use std::net::IpAddr;
        use std::sync::atomic::AtomicUsize;
        use tokio::net::TcpSocket;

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
        crate::socks5::apply_socket_mark_for_connect(
            &socket,
            IpAddr::V4("1.2.3.4".parse().unwrap()),
            &marker,
        )
        .unwrap();

        assert_eq!(marker.called.load(Ordering::Relaxed), 1);
    }
}
