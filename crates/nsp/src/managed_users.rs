//! Atomic supplied-value user projection and confirmed protocol removal.

use std::{
    collections::HashMap,
    net::Ipv4Addr,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock, Weak},
};

use nsp_core::{
    crypto::{DataKey, MasterKey},
    managed::{hash_users, RichUser},
};
use nsp_db::{Pool, UsersRepo};
use nsp_proxy_driver::ProxyDriver;
use nsp_ss_driver::SsDriver;
use nsp_wg_driver::WgDriver;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Runtime diagnostics never supply machine identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureCode {
    InvalidUser,
    StorageFailure,
    SsApplyFailure,
    ProxyApplyFailure,
    WgApplyFailure,
    TunnelReapFailure,
    RuntimeUnavailable,
}
impl FailureCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidUser => "invalid_user",
            Self::StorageFailure => "storage_failure",
            Self::SsApplyFailure => "ss_apply_failure",
            Self::ProxyApplyFailure => "proxy_apply_failure",
            Self::WgApplyFailure => "wg_apply_failure",
            Self::TunnelReapFailure => "tunnel_reap_failure",
            Self::RuntimeUnavailable => "runtime_unavailable",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Section {
    User,
    Ss,
    Proxy,
    Wg,
    Tunnel,
}
impl Section {
    fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Ss => "ss",
            Self::Proxy => "proxy",
            Self::Wg => "wg",
            Self::Tunnel => "tunnel",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultKind {
    Completed,
    Rejected,
    RuntimeFailure,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SectionOutcome {
    pub section: Section,
    pub result: ResultKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<FailureCode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_digest: Option<String>,
}
impl SectionOutcome {
    fn completed(section: Section) -> Self {
        Self {
            section,
            result: ResultKind::Completed,
            code: None,
            content_digest: None,
        }
    }
    fn failed(section: Section, code: FailureCode) -> Self {
        Self {
            section,
            result: ResultKind::RuntimeFailure,
            code: Some(code),
            content_digest: None,
        }
    }
    pub fn durable(&self) -> nsp_db::managed_control::Outcome {
        nsp_db::managed_control::Outcome::new(
            match self.result {
                ResultKind::Completed => "completed",
                ResultKind::Rejected => "rejected",
                ResultKind::RuntimeFailure => "runtime_failure",
            },
            self.code.map(FailureCode::as_str),
            self.content_digest.as_deref(),
        )
    }
}

#[derive(Clone)]
pub struct ManagedUsers {
    inner: Arc<Runtime>,
}
struct Runtime {
    pool: Pool,
    key: DataKey,
    ss: Option<SsDriver>,
    proxy: Option<ProxyDriver>,
    wg: Option<WgDriver>,
    addresses: Mutex<(String, Vec<Ipv4Addr>)>,
}
type Runtimes = HashMap<PathBuf, Weak<Runtime>>;
fn runtimes() -> &'static Mutex<Runtimes> {
    static RUNTIMES: OnceLock<Mutex<Runtimes>> = OnceLock::new();
    RUNTIMES.get_or_init(Mutex::default)
}

/// Owns the enrolled runtime and stops its retry worker when startup shuts down.
pub struct ManagedRuntime {
    pub projector: ManagedUsers,
    retry: tokio::task::JoinHandle<()>,
}
impl Drop for ManagedRuntime {
    fn drop(&mut self) {
        self.retry.abort();
    }
}

pub fn is_registered(pool: &Pool) -> bool {
    runtimes()
        .lock()
        .expect("managed runtimes")
        .get(pool.connect_options().get_filename())
        .and_then(Weak::upgrade)
        .is_some()
}

/// Start only after enrollment, using the drivers and reap sender already constructed at startup.
pub async fn start(
    pool: Pool,
    master: Arc<MasterKey>,
    ss: Option<SsDriver>,
    proxy: Option<ProxyDriver>,
    wg: Option<WgDriver>,
    service: &Value,
) -> nsp_db::Result<ManagedRuntime> {
    let reserved = match service.get("wg_reserved_addresses") {
        Some(value) => serde_json::from_value::<Vec<Ipv4Addr>>(value.clone())
            .map_err(|_| nsp_db::DbError::Invalid(FailureCode::InvalidUser.as_str().into()))?,
        None => Vec::new(),
    };
    let subnet = match &wg {
        Some(driver) => driver
            .subnet()
            .await
            .map(|subnet| subnet.to_string())
            .unwrap_or_default(),
        None => String::new(),
    };
    let projector = ManagedUsers::new(
        pool.clone(),
        master.data_key(),
        ss,
        proxy,
        wg,
        subnet,
        reserved,
    );
    let worker = projector.clone();
    let retry = tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let control =
                nsp_db::managed_control::ManagedControlRepo::new(&pool, &worker.inner.key);
            let result = async {
                let cursor = control
                    .processed_cursor()
                    .await?
                    .unwrap_or_else(|| "unprocessed".into());
                worker.retry_pending(&cursor).await
            }
            .await;
            if result.is_err() {
                tracing::warn!(
                    code = FailureCode::StorageFailure.as_str(),
                    "managed removal retry failed"
                );
            }
        }
    });
    Ok(ManagedRuntime { projector, retry })
}

impl ManagedUsers {
    /// Register the runtime once so the local expiry loop works independently of center transport.
    pub fn new(
        pool: Pool,
        key: DataKey,
        ss: Option<SsDriver>,
        proxy: Option<ProxyDriver>,
        wg: Option<WgDriver>,
        subnet: String,
        reserved: Vec<Ipv4Addr>,
    ) -> Self {
        let identity = pool.connect_options().get_filename().to_owned();
        let inner = Arc::new(Runtime {
            pool,
            key,
            ss,
            proxy,
            wg,
            addresses: Mutex::new((subnet, reserved)),
        });
        let mut registry = runtimes().lock().expect("managed runtimes");
        registry.retain(|_, runtime| runtime.strong_count() > 0);
        registry.insert(identity, Arc::downgrade(&inner));
        Self { inner }
    }

    /// Policy application updates the same effective slice and reservations used for user validation.
    pub async fn set_addresses(&self, subnet: String, reserved: Vec<Ipv4Addr>) {
        let _node = UsersRepo::new(&self.inner.pool)
            .mutation_mutex(None)
            .lock_owned()
            .await;
        *self.inner.addresses.lock().expect("managed addresses") = (subnet, reserved);
    }

    pub async fn reconcile(
        &self,
        user_id: &str,
        desired: Option<&RichUser>,
        cursor: &str,
    ) -> Vec<SectionOutcome> {
        self.reconcile_at(
            user_id,
            desired,
            chrono::Utc::now().timestamp(),
            false,
            cursor,
        )
        .await
    }

    /// Retry outstanding convergence markers, including removals for already deleted users.
    pub async fn retry_pending(
        &self,
        cursor: &str,
    ) -> nsp_db::Result<Vec<(String, Vec<SectionOutcome>)>> {
        let keys:Vec<(String,)> = sqlx::query_as("SELECT key FROM server_config WHERE key LIKE 'managed.reaps.%' OR key LIKE 'managed.proxy_revoke.%' OR key LIKE 'managed.ss_revoke.%' OR key LIKE 'managed.wg_apply.%'")
            .fetch_all(&self.inner.pool).await?;
        let ids: std::collections::BTreeSet<String> = keys
            .into_iter()
            .filter_map(|(key,)| {
                [
                    "managed.reaps.",
                    "managed.proxy_revoke.",
                    "managed.ss_revoke.",
                    "managed.wg_apply.",
                ]
                .iter()
                .find_map(|prefix| key.strip_prefix(prefix).map(str::to_owned))
            })
            .collect();
        let mut results = Vec::new();
        for id in ids {
            let outcomes = self
                .reconcile_at(&id, None, chrono::Utc::now().timestamp(), true, cursor)
                .await;
            results.push((id, outcomes));
        }
        Ok(results)
    }

    pub async fn reconcile_at(
        &self,
        user_id: &str,
        desired: Option<&RichUser>,
        now: i64,
        preserve_intent: bool,
        cursor: &str,
    ) -> Vec<SectionOutcome> {
        let repo = UsersRepo::new(&self.inner.pool);
        // Fixed acquisition order: database node, database user, WG peer state.
        // SS/proxy mutations share the database user mutex. WG mutations/resolution share peer state.
        let _node = repo.mutation_mutex(None).lock_owned().await;
        let _user = repo.mutation_mutex(Some(user_id)).lock_owned().await;
        let _wg = match &self.inner.wg {
            Some(wg) => Some(wg.lock_managed_mutation().await),
            None => None,
        };
        let authoritative = if preserve_intent {
            let control =
                nsp_db::managed_control::ManagedControlRepo::new(&self.inner.pool, &self.inner.key);
            match control.desired_user(user_id).await {
                Ok(Some((content, _))) => match serde_json::from_value::<RichUser>(content) {
                    Ok(user) => Some(user),
                    Err(_) => {
                        return self
                            .record(
                                user_id,
                                vec![SectionOutcome::failed(
                                    Section::User,
                                    FailureCode::StorageFailure,
                                )],
                                cursor,
                                now,
                            )
                            .await
                    }
                },
                Ok(None) => None,
                Err(_) => {
                    return self
                        .record(
                            user_id,
                            vec![SectionOutcome::failed(
                                Section::User,
                                FailureCode::StorageFailure,
                            )],
                            cursor,
                            now,
                        )
                        .await
                }
            }
        } else {
            None
        };
        let desired = if preserve_intent {
            authoritative.as_ref()
        } else {
            desired
        };
        let mut addresses = self
            .inner
            .addresses
            .lock()
            .expect("managed addresses")
            .clone();
        if let Some(wg) = &self.inner.wg {
            addresses.0 = wg
                .subnet()
                .await
                .map(|subnet| subnet.to_string())
                .unwrap_or_default();
        }
        let applied = repo
            .project_managed_user(
                &self.inner.key,
                user_id,
                desired,
                (&addresses.0, &addresses.1),
                now,
                preserve_intent,
            )
            .await;
        if let Err(error) = applied {
            let outcomes = match error {
                nsp_db::DbError::Invalid(_) => {
                    let content_digest = desired
                        .and_then(|user| serde_json::to_value(user).ok())
                        .and_then(|content| hash_users(&Value::Array(vec![content])).ok());
                    // Valid rich users always have a canonical digest. Deletion ownership conflicts are runtime failures.
                    if content_digest.is_some() {
                        vec![SectionOutcome {
                            section: Section::User,
                            result: ResultKind::Rejected,
                            code: Some(FailureCode::InvalidUser),
                            content_digest,
                        }]
                    } else {
                        vec![SectionOutcome::failed(
                            Section::User,
                            FailureCode::StorageFailure,
                        )]
                    }
                }
                _ => vec![SectionOutcome::failed(
                    Section::User,
                    FailureCode::StorageFailure,
                )],
            };
            return self.record(user_id, outcomes, cursor, now).await;
        }
        let (ss_revoke, proxy_revoke, reaps) = match repo.pending_managed_removals(user_id).await {
            Ok(pending) => pending,
            Err(_) => {
                return self
                    .record(
                        user_id,
                        vec![SectionOutcome::failed(
                            Section::User,
                            FailureCode::StorageFailure,
                        )],
                        cursor,
                        now,
                    )
                    .await
            }
        };
        let installed = match repo.get(user_id).await {
            Ok(user) => user,
            Err(_) => {
                return self
                    .record(
                        user_id,
                        vec![SectionOutcome::failed(
                            Section::User,
                            FailureCode::StorageFailure,
                        )],
                        cursor,
                        now,
                    )
                    .await
            }
        };
        let mut outcomes = vec![SectionOutcome::completed(Section::User)];
        let ss_result = match &self.inner.ss {
            Some(ss) => {
                let removal = if ss_revoke {
                    ss.revoke_managed_sessions(user_id).await
                } else {
                    Ok(())
                };
                match removal {
                    Ok(()) => ss
                        .sync_from_db()
                        .await
                        .map_err(|_| FailureCode::SsApplyFailure),
                    Err(_) => Err(FailureCode::SsApplyFailure),
                }
            }
            None if ss_revoke || installed.as_ref().is_some_and(|user| user.ss_enabled) => {
                Err(FailureCode::RuntimeUnavailable)
            }
            None => Ok(()),
        };
        outcomes.push(outcome(Section::Ss, ss_result));
        let proxy_result = match &self.inner.proxy {
            Some(proxy) => {
                if proxy_revoke {
                    proxy.revoke_managed_sessions(user_id).await;
                }
                if proxy.is_running().await {
                    proxy
                        .apply_all_blocking()
                        .await
                        .map_err(|_| FailureCode::ProxyApplyFailure)
                } else {
                    proxy
                        .sync_from_db()
                        .await
                        .map_err(|_| FailureCode::ProxyApplyFailure)
                }
            }
            None if proxy_revoke || installed.as_ref().is_some_and(|user| user.proxy_enabled) => {
                Err(FailureCode::RuntimeUnavailable)
            }
            None => Ok(()),
        };
        outcomes.push(outcome(Section::Proxy, proxy_result));
        let wg_pending = match nsp_db::ServerConfigRepo::new(&self.inner.pool)
            .get(&format!("managed.wg_apply.{user_id}"))
            .await
        {
            Ok(value) => value.is_some(),
            Err(_) => {
                return self
                    .record(
                        user_id,
                        vec![SectionOutcome::failed(
                            Section::User,
                            FailureCode::StorageFailure,
                        )],
                        cursor,
                        now,
                    )
                    .await
            }
        };
        let wg_result = match &self.inner.wg {
            Some(wg) => wg
                .sync_managed_from_db_locked()
                .await
                .map_err(|_| FailureCode::WgApplyFailure),
            None if wg_pending || installed.as_ref().is_some_and(|user| user.wg_enabled) => {
                Err(FailureCode::RuntimeUnavailable)
            }
            None => Ok(()),
        };
        outcomes.push(outcome(Section::Wg, wg_result));
        let mut tunnel_result = Ok(());
        if let Some(wg) = &self.inner.wg {
            for hash in reaps {
                if wg.confirm_managed_tunnel_reap(hash).await.is_err() {
                    tunnel_result = Err(FailureCode::TunnelReapFailure);
                }
            }
        } else if !reaps.is_empty() {
            tunnel_result = Err(FailureCode::RuntimeUnavailable);
        }
        outcomes.push(outcome(Section::Tunnel, tunnel_result));
        if outcomes
            .iter()
            .all(|outcome| outcome.result == ResultKind::Completed)
            && repo.finish_managed_removals(user_id).await.is_err()
        {
            outcomes[0] = SectionOutcome::failed(Section::User, FailureCode::StorageFailure);
        }
        self.record(user_id, outcomes, cursor, now).await
    }

    async fn record(
        &self,
        user_id: &str,
        mut outcomes: Vec<SectionOutcome>,
        cursor: &str,
        now: i64,
    ) -> Vec<SectionOutcome> {
        if self
            .persist_outcomes(user_id, &outcomes, cursor, now)
            .await
            .is_err()
        {
            outcomes.retain(|outcome| outcome.section != Section::User);
            outcomes.insert(
                0,
                SectionOutcome::failed(Section::User, FailureCode::StorageFailure),
            );
        }
        outcomes
    }

    async fn persist_outcomes(
        &self,
        user_id: &str,
        outcomes: &[SectionOutcome],
        cursor: &str,
        now: i64,
    ) -> nsp_db::Result<()> {
        let mut tx = self.inner.pool.begin_with("BEGIN IMMEDIATE").await?;
        let (sequence,):(i64,) = sqlx::query_as("UPDATE managed_control_state SET outcome_sequence=outcome_sequence+1 WHERE singleton=1 RETURNING outcome_sequence")
            .fetch_one(&mut *tx).await?;
        let mut report = Vec::new();
        for outcome in outcomes {
            let durable = outcome.durable();
            let result = match outcome.result {
                ResultKind::Completed => "completed",
                ResultKind::Rejected => "rejected",
                ResultKind::RuntimeFailure => "runtime_failure",
            };
            sqlx::query("INSERT INTO managed_outcomes(section,user_id,rule_id,result,code,content_digest,cursor,sequence,resolved) VALUES(?,?,'',?,?,?,?,?,?) ON CONFLICT(section,user_id,rule_id) DO UPDATE SET result=excluded.result,code=excluded.code,content_digest=excluded.content_digest,cursor=excluded.cursor,sequence=excluded.sequence,resolved=excluded.resolved WHERE excluded.sequence>managed_outcomes.sequence")
                .bind(outcome.section.as_str()).bind(user_id).bind(result).bind(durable.code).bind(&outcome.content_digest).bind(cursor).bind(sequence).bind(outcome.result==ResultKind::Completed)
                .execute(&mut *tx).await?;
            let mut value = serde_json::to_value(outcome).map_err(|_| {
                nsp_db::DbError::Invalid(FailureCode::StorageFailure.as_str().into())
            })?;
            value["user_id"] = Value::String(user_id.to_owned());
            report.push(value);
        }
        let payload = serde_json::json!({"cursor":cursor,"outcomes":report});
        let _: nsp_core::managed::ReportRequest = serde_json::from_value(payload.clone())
            .map_err(|_| nsp_db::DbError::Invalid(FailureCode::StorageFailure.as_str().into()))?;
        let bytes = serde_json::to_vec(&payload)
            .map_err(|_| nsp_db::DbError::Invalid(FailureCode::StorageFailure.as_str().into()))?;
        sqlx::query("INSERT INTO managed_report_outbox(payload,next_attempt_at) VALUES(?,?)")
            .bind(bytes)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}
fn outcome(section: Section, result: Result<(), FailureCode>) -> SectionOutcome {
    match result {
        Ok(()) => SectionOutcome::completed(section),
        Err(code) => SectionOutcome::failed(section, code),
    }
}
/// Expire authoritative managed users without changing their desired content.
pub async fn expire_due(pool: &Pool, now: i64) -> nsp_db::Result<usize> {
    let rows: Vec<(String,)> = sqlx::query_as("SELECT u.id FROM users u JOIN managed_desired_users m ON m.user_id=u.id WHERE u.expires_at IS NOT NULL AND u.expires_at<=? AND (u.ss_enabled=1 OR u.proxy_enabled=1 OR u.wg_enabled=1 OR EXISTS(SELECT 1 FROM ss_credentials s WHERE s.user_id=u.id) OR EXISTS(SELECT 1 FROM proxy_credentials p WHERE p.user_id=u.id) OR EXISTS(SELECT 1 FROM wg_peers w WHERE w.user_id=u.id) OR EXISTS(SELECT 1 FROM server_config c WHERE c.key = 'managed.reaps.' || u.id OR c.key = 'managed.proxy_revoke.' || u.id OR c.key = 'managed.ss_revoke.' || u.id OR c.key = 'managed.wg_apply.' || u.id))")
        .bind(now).fetch_all(pool).await?;
    if rows.is_empty() {
        return Ok(0);
    }
    let identity = pool.connect_options().get_filename().to_owned();
    let runtime = runtimes()
        .lock()
        .expect("managed runtimes")
        .get(&identity)
        .and_then(Weak::upgrade)
        .ok_or_else(|| nsp_db::DbError::Invalid(FailureCode::RuntimeUnavailable.as_str().into()))?;
    let projector = ManagedUsers { inner: runtime };
    let mut expired = 0;
    let mut any_failed = false;
    let control = nsp_db::managed_control::ManagedControlRepo::new(pool, &projector.inner.key);
    let cursor = control
        .processed_cursor()
        .await?
        .unwrap_or_else(|| "unprocessed".into());
    for (id,) in rows {
        let outcomes = projector.reconcile_at(&id, None, now, true, &cursor).await;
        let failed = outcomes
            .iter()
            .any(|outcome| outcome.result != ResultKind::Completed);
        if failed {
            any_failed = true;
        } else {
            expired += 1;
        }
    }
    if any_failed {
        Err(nsp_db::DbError::Invalid(
            FailureCode::RuntimeUnavailable.as_str().into(),
        ))
    } else {
        Ok(expired)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    use nsp_core::{config::PortRange, crypto::MasterKey};
    use nsp_db::{managed_control::ManagedControlRepo, ProxyRepo, SsRepo, WgRepo};
    use nsp_proxy_driver::ProxyDriverConfig;
    use nsp_ss_driver::SsDriverConfig;
    use nsp_wg_driver::{
        BackendBringUp, BackendKind, BackendPeer, BackendPeerStats, ResolvedBackend, WgBackend,
        WgConfig,
    };
    use std::{
        net::{IpAddr, SocketAddr},
        sync::atomic::{AtomicBool, Ordering},
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::{mpsc, RwLock},
    };

    #[derive(Debug, Default)]
    struct Backend {
        peers: RwLock<Vec<BackendPeer>>,
        failed: AtomicBool,
        diagnostic: Mutex<String>,
    }
    #[async_trait]
    impl WgBackend for Backend {
        fn kind(&self) -> BackendKind {
            BackendKind::Userspace
        }
        async fn up(&self, params: BackendBringUp) -> nsp_wg_driver::Result<()> {
            *self.peers.write().await = params.initial_peers;
            Ok(())
        }
        async fn down(&self) -> nsp_wg_driver::Result<()> {
            self.peers.write().await.clear();
            Ok(())
        }
        async fn is_running(&self) -> bool {
            true
        }
        async fn add_or_update_peer(&self, peer: BackendPeer) -> nsp_wg_driver::Result<()> {
            let mut peers = self.peers.write().await;
            peers.retain(|old| old.public_key != peer.public_key);
            peers.push(peer);
            Ok(())
        }
        async fn remove_peer(&self, public_key: &[u8; 32]) -> nsp_wg_driver::Result<()> {
            if self.failed.load(Ordering::SeqCst) {
                return Err(nsp_wg_driver::WgError::Invalid(
                    self.diagnostic.lock().unwrap().clone(),
                ));
            }
            self.peers
                .write()
                .await
                .retain(|peer| &peer.public_key != public_key);
            Ok(())
        }
        async fn list_peer_stats(&self) -> nsp_wg_driver::Result<Vec<BackendPeerStats>> {
            Ok(self
                .peers
                .read()
                .await
                .iter()
                .map(|peer| BackendPeerStats {
                    public_key: peer.public_key,
                    allowed_ip: Some(peer.allowed_ip),
                    preshared_key: peer.preshared_key,
                    rx_bytes: 0,
                    tx_bytes: 0,
                    last_handshake: None,
                })
                .collect())
        }
        fn availability(&self) -> nsp_wg_driver::backend::BackendAvailability {
            nsp_wg_driver::backend::BackendAvailability::ok()
        }
    }
    fn wg_config() -> WgConfig {
        WgConfig {
            interface: "wg-managed-test".into(),
            listen_port: 51820,
            subnet: Some("10.66.66.0/24".parse().unwrap()),
            endpoint_host: Some("example.test".into()),
            wan_interface: None,
            backend: BackendKind::Userspace,
        }
    }
    fn reserve_port() -> u16 {
        std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }
    async fn start_fixture_ss(
        pool: &Pool,
        master: &Arc<MasterKey>,
        mut port: u16,
    ) -> Result<(SsDriver, u16), nsp_ss_driver::SsError> {
        let mut attempted = vec![port];
        loop {
            let ss = SsDriver::new(
                SsDriverConfig::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port, "127.0.0.1".into(), 1)
                    .with_port_range(PortRange {
                        low: port,
                        high: port,
                    }),
                pool.clone(),
                master.clone(),
            );
            match ss.start().await {
                Ok(()) => return Ok((ss, port)),
                Err(error) => {
                    ss.stop().await?;
                    let collision = match &error {
                        nsp_ss_driver::SsError::Io(error) => {
                            error.kind() == std::io::ErrorKind::AddrInUse
                        }
                        // The driver wraps an exhausted bind retry in Config/Apply.
                        nsp_ss_driver::SsError::Config(message)
                        | nsp_ss_driver::SsError::Apply(message) => {
                            message.contains("EADDRINUSE retries at ")
                        }
                        _ => false,
                    };
                    if !collision || attempted.len() >= 8 {
                        return Err(error);
                    }
                    // Every fixture retry uses a newly selected port, never a prior attempt.
                    port = (0..16)
                        .map(|_| reserve_port())
                        .find(|candidate| !attempted.contains(candidate))
                        .ok_or(error)?;
                    attempted.push(port);
                }
            }
        }
    }

    #[tokio::test]
    async fn managed_ss_fixture_uses_a_fresh_port_after_a_reservation_collision() {
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("reserved-port.db"))
            .await
            .unwrap();
        let master = Arc::new(MasterKey::generate());
        let selected = reserve_port();
        let blocker = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, selected)).unwrap();
        assert_eq!(
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, selected))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::AddrInUse
        );
        let (ss, actual) = start_fixture_ss(&pool, &master, selected).await.unwrap();
        assert_ne!(actual, selected);
        assert_eq!(ss.listen_port().await, actual);
        let connection = TcpStream::connect((Ipv4Addr::LOCALHOST, actual))
            .await
            .unwrap();
        drop(connection);
        // The competing listener remains bound until after SS has started elsewhere.
        assert_eq!(blocker.local_addr().unwrap().port(), selected);
        assert_eq!(
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, selected))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::AddrInUse
        );
        ss.stop().await.unwrap();
    }

    struct Fixture {
        dir: tempfile::TempDir,
        pool: Pool,
        master: Arc<MasterKey>,
        ss: SsDriver,
        proxy: ProxyDriver,
        wg: WgDriver,
        backend: Arc<Backend>,
        projector: ManagedUsers,
        port: u16,
    }
    impl Fixture {
        async fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let pool = nsp_db::open(&dir.path().join("t.db")).await.unwrap();
            let master = Arc::new(MasterKey::generate());
            let port = reserve_port();
            let mut cfg = ProxyDriverConfig::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
                0,
                "127.0.0.1".into(),
                1,
            );
            cfg.allow_loopback_destinations = true;
            let proxy = ProxyDriver::new(cfg, pool.clone(), master.clone());
            let backend = Arc::new(Backend::default());
            let wg = WgDriver::with_backend(
                wg_config(),
                pool.clone(),
                master.clone(),
                backend.clone(),
                ResolvedBackend {
                    requested: BackendKind::Userspace,
                    effective: BackendKind::Userspace,
                },
            );
            wg.spawn_real().await.unwrap();
            let (ss, port) = start_fixture_ss(&pool, &master, port).await.unwrap();
            proxy.start().await.unwrap();
            let projector = ManagedUsers::new(
                pool.clone(),
                master.data_key(),
                Some(ss.clone()),
                Some(proxy.clone()),
                Some(wg.clone()),
                "10.66.66.0/24".into(),
                vec!["10.66.66.1".parse().unwrap(), "10.66.66.2".parse().unwrap()],
            );
            Self {
                dir,
                pool,
                master,
                ss,
                proxy,
                wg,
                backend,
                projector,
                port,
            }
        }
        async fn stop(&self) {
            self.ss.stop().await.unwrap();
            self.proxy.stop().await.unwrap();
            self.wg.stop().await.unwrap();
        }
        async fn apply(&self, user: &RichUser) -> Vec<SectionOutcome> {
            self.projector
                .reconcile(user.id(), Some(user), "config-cursor")
                .await
        }
    }
    fn user_value(id: &str, port: u16) -> Value {
        serde_json::json!({"id":id,"name":id,"note":null,"expires_at":null,
            "ss":{"psk":B64.encode([17;16]),"port":port,"rate_kbps":1000},
            "proxy":{"username":id,"password":"abcdefghijkl"},
            "wg_peers":[{"id":format!("{id}-peer"),"label":"client","public_key":B64.encode([19;32]),"psk":B64.encode([23;32]),"allowed_ip":"10.66.66.3","rate_kbps":4321,"tunnel":{"psk":B64.encode([29;32])}}]})
    }
    fn parsed(value: Value) -> RichUser {
        serde_json::from_value(value).unwrap()
    }
    fn completed(outcomes: &[SectionOutcome]) {
        assert!(
            outcomes
                .iter()
                .all(|outcome| outcome.result == ResultKind::Completed),
            "{outcomes:?}"
        );
    }
    async fn snapshot(pool: &Pool) -> Value {
        // Compare grant rows, including sealed bytes and timestamps, independently of reports.
        let users: Vec<(String, String, Option<i64>, i64, i64, i64)> = sqlx::query_as(
            "SELECT id,name,expires_at,ss_enabled,proxy_enabled,wg_enabled FROM users ORDER BY id",
        )
        .fetch_all(pool)
        .await
        .unwrap();
        type SsSnapshot = (String, Vec<u8>, Option<i64>, i64, i64);
        let ss: Vec<SsSnapshot> = sqlx::query_as(
            "SELECT user_id,psk_enc,port,rate_kbps,updated_at FROM ss_credentials ORDER BY user_id",
        )
        .fetch_all(pool)
        .await
        .unwrap();
        let proxy:Vec<(String,String,Vec<u8>,i64)>=sqlx::query_as("SELECT user_id,username,password_enc,updated_at FROM proxy_credentials ORDER BY user_id").fetch_all(pool).await.unwrap();
        type WgSnapshot = (
            String,
            Vec<u8>,
            Option<Vec<u8>>,
            String,
            i64,
            Option<Vec<u8>>,
            i64,
        );
        let wg:Vec<WgSnapshot>=sqlx::query_as("SELECT id,public_key,preshared_key_enc,allowed_ip,rate_kbps,tunnel_psk_enc,updated_at FROM wg_peers ORDER BY id").fetch_all(pool).await.unwrap();
        serde_json::json!([users, ss, proxy, wg])
    }
    #[tokio::test]
    async fn managed_startup_processed_failure_without_marker_is_not_replayed() {
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("processed.sqlite"))
            .await
            .unwrap();
        let master = Arc::new(MasterKey::generate());
        let projector = ManagedUsers::new(
            pool.clone(),
            master.data_key(),
            None,
            None,
            None,
            String::new(),
            vec![],
        );
        let user: RichUser = serde_json::from_value(serde_json::json!({
            "id": "alice", "name": "Alice", "note": null, "expires_at": null,
            "proxy": {"username": "alice", "password": "supplied_password"}, "wg_peers": []
        }))
        .unwrap();
        let outcomes = projector.reconcile("alice", Some(&user), "processed").await;
        assert!(outcomes.iter().any(
            |item| item.section == Section::Proxy && item.result == ResultKind::RuntimeFailure
        ));
        let initial_reports: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM managed_report_outbox")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            initial_reports, 1,
            "control: exactly one processed attempt was recorded"
        );
        let pending_removals: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM server_config WHERE key LIKE 'managed.%'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            pending_removals, 0,
            "control: no unfinished removal needs live retries"
        );
        let initial_results: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT sequence,cursor,result FROM managed_outcomes WHERE user_id='alice' AND section='proxy'")
        .fetch_all(&pool).await.unwrap();
        assert_eq!(initial_results.len(), 1);
        assert_eq!(initial_results[0].2, "runtime_failure");
        drop(projector);
        let runtime = start(
            pool.clone(),
            master.clone(),
            None,
            None,
            None,
            &serde_json::json!({}),
        )
        .await
        .unwrap();
        // Allow startup convergence and a subsequent timer tick, without a center change or resync.
        tokio::time::sleep(Duration::from_secs(6)).await;
        let reports: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM managed_report_outbox")
            .fetch_one(&pool)
            .await
            .unwrap();
        let results: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT sequence,cursor,result FROM managed_outcomes WHERE user_id='alice' AND section='proxy'")
        .fetch_all(&pool).await.unwrap();
        assert_eq!(
            reports, initial_reports,
            "timer ticks must not enqueue an unchanged processed failure"
        );
        assert_eq!(
            results, initial_results,
            "timer ticks must not change the processed outcome sequence"
        );
        let explicit = runtime
            .projector
            .reconcile("alice", Some(&user), "explicit_resync")
            .await;
        assert!(explicit.iter().any(
            |item| item.section == Section::Proxy && item.result == ResultKind::RuntimeFailure
        ));
        let after_resync: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM managed_report_outbox")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            after_resync,
            initial_reports + 1,
            "explicit resync remains a new processed attempt"
        );
        let changed: RichUser = serde_json::from_value(serde_json::json!({
            "id":"alice","name":"Updated Alice","note":null,"expires_at":null,
            "proxy":{"username":"alice","password":"supplied_password"},"wg_peers":[]
        }))
        .unwrap();
        let updated = runtime
            .projector
            .reconcile("alice", Some(&changed), "new_content")
            .await;
        assert!(updated.iter().any(
            |item| item.section == Section::Proxy && item.result == ResultKind::RuntimeFailure
        ));
        let after_change: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM managed_report_outbox")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            after_change,
            after_resync + 1,
            "new desired content remains a new processed attempt"
        );
        drop(runtime);
    }

    #[tokio::test]
    async fn managed_startup_registers_production_drivers_for_local_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("startup.db")).await.unwrap();
        let master = Arc::new(MasterKey::generate());
        let ss = SsDriver::new(
            SsDriverConfig::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                reserve_port(),
                "127.0.0.1".into(),
                1,
            ),
            pool.clone(),
            master.clone(),
        );
        let proxy = ProxyDriver::new(
            ProxyDriverConfig::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, 0, "127.0.0.1".into(), 1),
            pool.clone(),
            master.clone(),
        );
        proxy.start().await.unwrap();
        let wg = WgDriver::new_with_max_peers_per_user(
            wg_config(),
            pool.clone(),
            master.clone(),
            10,
            None,
        );
        assert!(!is_registered(&pool));
        let runtime = start(
            pool.clone(),
            master.clone(),
            Some(ss),
            Some(proxy.clone()),
            Some(wg),
            &serde_json::json!({"wg_reserved_addresses":["10.66.66.1","10.66.66.2"]}),
        )
        .await
        .unwrap();
        assert!(is_registered(&pool));
        let expires = chrono::Utc::now().timestamp() + 2;
        let desired = parsed(serde_json::json!({"id":"alice","name":"Alice","note":null,
            "expires_at":expires,"proxy":{"username":"alice","password":"supplied_password"},"wg_peers":[]}));
        completed(
            &runtime
                .projector
                .reconcile("alice", Some(&desired), "installed")
                .await,
        );
        assert!(ProxyRepo::new(&pool)
            .get_by_user("alice")
            .await
            .unwrap()
            .is_some());
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(crate::expiry::run_once(&pool, None).await.unwrap(), 1);
        assert!(ProxyRepo::new(&pool)
            .get_by_user("alice")
            .await
            .unwrap()
            .is_none());
        let failures = ManagedControlRepo::new(&pool, &master.data_key())
            .unresolved_failures()
            .await
            .unwrap();
        assert!(failures.is_empty(), "{failures:?}");
        let outcomes: Vec<(String,)> =
            sqlx::query_as("SELECT result FROM managed_outcomes WHERE user_id='alice'")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(outcomes.len(), 5);
        assert!(outcomes.iter().all(|(result,)| result == "completed"));
        proxy.stop().await.unwrap();
        drop(runtime);
    }

    #[tokio::test]
    async fn managed_startup_retries_durable_removal_on_existing_reap_sender() {
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("startup.db")).await.unwrap();
        let master = Arc::new(MasterKey::generate());
        let (tx, mut rx) = mpsc::channel(1);
        let wg = WgDriver::new_with_max_peers_per_user(
            wg_config(),
            pool.clone(),
            master.clone(),
            10,
            Some(tx),
        );
        let projector = ManagedUsers::new(
            pool.clone(),
            master.data_key(),
            None,
            None,
            Some(wg.clone()),
            "10.66.66.0/24".into(),
            vec![],
        );
        let mut value = user_value("alice", 1);
        value.as_object_mut().unwrap().remove("ss");
        value.as_object_mut().unwrap().remove("proxy");
        completed(
            &projector
                .reconcile("alice", Some(&parsed(value)), "installed")
                .await,
        );
        let consumer = tokio::spawn(async move {
            drop(rx.recv().await.unwrap().acknowledged);
            rx.recv()
                .await
                .unwrap()
                .acknowledged
                .unwrap()
                .send(())
                .unwrap();
        });
        let failed = projector.reconcile("alice", None, "removed").await;
        assert!(failed
            .iter()
            .any(|outcome| outcome.code == Some(FailureCode::TunnelReapFailure)));
        drop(projector);
        assert!(!is_registered(&pool));
        let runtime = start(
            pool.clone(),
            master.clone(),
            None,
            None,
            Some(wg),
            &serde_json::json!({}),
        )
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if UsersRepo::new(&pool)
                    .pending_managed_removals("alice")
                    .await
                    .unwrap()
                    .2
                    .is_empty()
                    && ManagedControlRepo::new(&pool, &master.data_key())
                        .unresolved_failures()
                        .await
                        .unwrap()
                        .is_empty()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        consumer.await.unwrap();
        drop(runtime);
    }

    #[tokio::test]
    async fn managed_startup_standalone_expiry_records_no_managed_outcome() {
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("startup.db")).await.unwrap();
        let master = MasterKey::generate();
        let users = UsersRepo::new(&pool);
        users.create("local", "Local", None, Some(0)).await.unwrap();
        SsRepo::new(&pool)
            .enable_user("local", &master.data_key().seal(&[7; 16]).unwrap())
            .await
            .unwrap();
        // Dormant managed rows cannot make an unenrolled standalone sweep enter managed expiry.
        let now = chrono::Utc::now().timestamp();
        let dormant = parsed(
            serde_json::json!({"id":"dormant","name":"Dormant","note":null,
            "expires_at":now-60,"proxy":{"username":"dormant","password":"supplied_password"},"wg_peers":[]}),
        );
        users
            .project_managed_user(
                &master.data_key(),
                "dormant",
                Some(&dormant),
                ("10.66.66.0/24", &[]),
                now - 120,
                false,
            )
            .await
            .unwrap();
        assert!(!is_registered(&pool));
        assert_eq!(crate::expiry::run_once(&pool, None).await.unwrap(), 1);
        assert!(!users.get("local").await.unwrap().unwrap().ss_enabled);
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM managed_outcomes")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn managed_revocation_absent_wireguard_runtime_keeps_removal_pending() {
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("access.sqlite"))
            .await
            .unwrap();
        let key = Arc::new(MasterKey::generate());
        let backend = Arc::new(Backend::default());
        let wg = WgDriver::with_backend(
            WgConfig {
                interface: "wg-removal-test".into(),
                listen_port: 51820,
                subnet: Some("10.66.66.0/24".parse().unwrap()),
                endpoint_host: Some("example.test".into()),
                wan_interface: None,
                backend: BackendKind::Userspace,
            },
            pool.clone(),
            key.clone(),
            backend.clone(),
            ResolvedBackend {
                requested: BackendKind::Userspace,
                effective: BackendKind::Userspace,
            },
        );
        wg.spawn_real().await.unwrap();
        let projector = ManagedUsers::new(
            pool.clone(),
            key.data_key(),
            None,
            None,
            Some(wg.clone()),
            "10.66.66.0/24".into(),
            vec![],
        );
        let user: RichUser = serde_json::from_value(serde_json::json!({
            "id": "alice", "name": "Alice", "note": null, "expires_at": null,
            "wg_peers": [{"id": "alice-peer", "label": "client", "public_key": B64.encode([19; 32]),
                "psk": null, "allowed_ip": "10.66.66.3", "rate_kbps": 0}]
        }))
        .unwrap();
        for deleted in [true, false] {
            completed(&projector.reconcile("alice", Some(&user), "installed").await);
            assert_eq!(backend.peers.read().await.len(), 1);
            let unavailable = ManagedUsers::new(
                pool.clone(),
                key.data_key(),
                None,
                None,
                None,
                "10.66.66.0/24".into(),
                vec![],
            );
            let omitted = parsed(
                serde_json::json!({"id":"alice", "name":"Alice", "note":null,
                "expires_at":null, "wg_peers":[]}),
            );
            let desired = if deleted { None } else { Some(&omitted) };
            let removed = unavailable.reconcile("alice", desired, "removed").await;
            let remaining = backend.peers.read().await.len();
            let pending: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM server_config WHERE key='managed.wg_apply.alice'",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(
                remaining, 1,
                "control: the untouched backend still has the live peer"
            );
            assert!(removed.iter().any(|item| item.section == Section::Wg && item.result == ResultKind::RuntimeFailure)
                && pending == 1, "a missing runtime must preserve pending removal and report WG failure: {removed:?}, pending={pending}");
            assert_eq!(
                removed
                    .iter()
                    .find(|item| item.section == Section::Wg)
                    .unwrap()
                    .code,
                Some(FailureCode::RuntimeUnavailable)
            );
            let retried = projector.retry_pending("confirmed").await.unwrap();
            assert_eq!(retried.len(), 1);
            completed(&retried[0].1);
            assert!(backend.peers.read().await.is_empty());
            let pending: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM server_config WHERE key='managed.wg_apply.alice'",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(pending, 0);
        }
        wg.stop().await.unwrap();
    }
    #[tokio::test]
    async fn managed_revocation_shared_shadowsocks_preserves_other_established_sessions() {
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("access.sqlite"))
            .await
            .unwrap();
        let key = Arc::new(MasterKey::generate());
        let reserved = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = reserved.local_addr().unwrap().port();
        drop(reserved);
        let ss = SsDriver::new(
            SsDriverConfig::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port, "127.0.0.1".into(), 1),
            pool.clone(),
            key.clone(),
        );
        ss.start().await.unwrap();
        let projector = ManagedUsers::new(
            pool.clone(),
            key.data_key(),
            Some(ss.clone()),
            None,
            None,
            "10.66.66.0/24".into(),
            vec![],
        );
        let dedicated_port = reserve_port();
        for (id, byte, user_port) in [
            ("alice", 17, None),
            ("bob", 23, None),
            ("carol", 29, Some(dedicated_port)),
        ] {
            let mut value = serde_json::json!({
                "id": id, "name": id, "note": null, "expires_at": null,
                "ss": {"psk": B64.encode([byte; 16])}, "wg_peers": []
            });
            if let Some(user_port) = user_port {
                value["ss"]["port"] = serde_json::json!(user_port);
            }
            let user: RichUser = serde_json::from_value(value).unwrap();
            let outcomes = projector.reconcile(id, Some(&user), "installed").await;
            assert!(
                outcomes
                    .iter()
                    .all(|item| item.result == ResultKind::Completed),
                "{outcomes:?}"
            );
        }
        let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let target = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = echo.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut bytes = [0; 32];
                    while let Ok(n) = stream.read(&mut bytes).await {
                        if n == 0 || stream.write_all(&bytes[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let alice_url = ss.user_client_material("alice").await.unwrap().url;
        let bob_url = ss.user_client_material("bob").await.unwrap().url;
        let mut carol = ss.connect_acceptance_client("carol", target).await.unwrap();
        carol.write_all(b"before").await.unwrap();
        let mut dedicated_control = [0; 6];
        tokio::time::timeout(
            Duration::from_secs(2),
            carol.read_exact(&mut dedicated_control),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&dedicated_control, b"before");
        let mut alice = ss.connect_acceptance_client("alice", target).await.unwrap();
        alice.write_all(b"before").await.unwrap();
        let mut alice_control = [0; 6];
        tokio::time::timeout(Duration::from_secs(2), alice.read_exact(&mut alice_control))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&alice_control, b"before");
        let mut bob = ss.connect_acceptance_client("bob", target).await.unwrap();
        bob.write_all(b"before").await.unwrap();
        let mut control = [0; 6];
        tokio::time::timeout(Duration::from_secs(2), bob.read_exact(&mut control))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&control, b"before");
        // A standalone-style listener rebuild must not hide previously accepted sessions.
        let additional = parsed(serde_json::json!({
            "id":"dave", "name":"dave", "note":null, "expires_at":null,
            "ss":{"psk":B64.encode([31;16])}, "wg_peers":[]
        }));
        completed(
            &projector
                .reconcile("dave", Some(&additional), "installed")
                .await,
        );
        // Establish transport before removal but send the authenticated handshake afterwards.
        let mut pending_alice = SsDriver::connect_acceptance_client_url(&alice_url, target)
            .await
            .unwrap();
        let outcomes = projector.reconcile("alice", None, "removed").await;
        assert!(
            outcomes
                .iter()
                .all(|item| item.result == ResultKind::Completed),
            "{outcomes:?}"
        );
        let closed = tokio::time::timeout(Duration::from_secs(2), alice.read(&mut alice_control))
            .await
            .unwrap();
        assert!(
            matches!(closed, Ok(0)) || closed.is_err(),
            "Alice's established connection must close"
        );
        let mut rejected = SsDriver::connect_acceptance_client_url(&alice_url, target)
            .await
            .unwrap();
        let refused = tokio::time::timeout(Duration::from_secs(2), async {
            rejected.write_all(b"after!").await?;
            rejected.read(&mut alice_control).await
        })
        .await
        .unwrap();
        assert!(
            matches!(refused, Ok(0)) || refused.is_err(),
            "Alice's old credential must not reconnect"
        );
        let pending_refused = tokio::time::timeout(Duration::from_secs(2), async {
            pending_alice.write_all(b"racing").await?;
            pending_alice.read(&mut alice_control).await
        })
        .await
        .unwrap();
        assert!(
            matches!(pending_refused, Ok(0)) || pending_refused.is_err(),
            "A connection accepted before removal must not relay a late Alice handshake"
        );
        assert_eq!(ss.user_client_material("bob").await.unwrap().url, bob_url);
        bob.write_all(b"after!").await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), bob.read_exact(&mut control))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&control, b"after!");
        carol.write_all(b"after!").await.unwrap();
        tokio::time::timeout(
            Duration::from_secs(2),
            carol.read_exact(&mut dedicated_control),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            &dedicated_control, b"after!",
            "the separate dedicated listener must retain its established session"
        );
        completed(&projector.reconcile("bob", None, "removed").await);
        completed(&projector.reconcile("dave", None, "removed").await);
        let root_password = B64
            .encode(ss.ensure_server_psk().await.unwrap())
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D");
        let root_url = format!(
            "ss://{}:{root_password}@127.0.0.1:{port}",
            ss.status().await.method
        );
        match SsDriver::connect_acceptance_client_url(&root_url, target).await {
            Ok(mut root) => {
                let root_refused = tokio::time::timeout(Duration::from_secs(2), async {
                    root.write_all(b"root!!").await?;
                    root.read(&mut control).await
                })
                .await
                .unwrap();
                assert!(
                    matches!(root_refused, Ok(0)) || root_refused.is_err(),
                    "Revoking the last managed user must not enable root-key authentication"
                );
            }
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused),
        }
        carol.write_all(b"final!").await.unwrap();
        tokio::time::timeout(
            Duration::from_secs(2),
            carol.read_exact(&mut dedicated_control),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&dedicated_control, b"final!");
        ss.stop().await.unwrap();
        echo_task.abort();
    }

    #[tokio::test]
    async fn managed_revocation_shared_shadowsocks_swap_failure_stays_pending() {
        let f = Fixture::new().await;
        for (id, byte) in [("alice", 17), ("bob", 23)] {
            let desired = parsed(
                serde_json::json!({"id":id,"name":id,"note":null,"expires_at":null,
                "ss":{"psk":B64.encode([byte;16])},"wg_peers":[]}),
            );
            completed(&f.projector.reconcile(id, Some(&desired), "installed").await);
        }
        let stored: Vec<u8> =
            sqlx::query_scalar("SELECT psk_enc FROM ss_credentials WHERE user_id='bob'")
                .fetch_one(&f.pool)
                .await
                .unwrap();
        // Corrupt a retained credential to force the actual apply loop's desired-slot build to fail.
        sqlx::query("UPDATE ss_credentials SET psk_enc=X'00' WHERE user_id='bob'")
            .execute(&f.pool)
            .await
            .unwrap();
        let outcomes = f.projector.reconcile("alice", None, "removed").await;
        let ss = outcomes
            .iter()
            .find(|outcome| outcome.section == Section::Ss)
            .unwrap();
        assert_eq!(ss.result, ResultKind::RuntimeFailure);
        assert_eq!(ss.code, Some(FailureCode::SsApplyFailure));
        assert!(
            UsersRepo::new(&f.pool)
                .pending_managed_removals("alice")
                .await
                .unwrap()
                .0
        );
        sqlx::query("UPDATE ss_credentials SET psk_enc=? WHERE user_id='bob'")
            .bind(stored)
            .execute(&f.pool)
            .await
            .unwrap();
        let retried = f.projector.retry_pending("confirmed").await.unwrap();
        assert_eq!(retried.len(), 1);
        completed(&retried[0].1);
        assert!(
            !UsersRepo::new(&f.pool)
                .pending_managed_removals("alice")
                .await
                .unwrap()
                .0
        );
        f.stop().await;
    }

    #[tokio::test]
    async fn managed_expiry_partition_processed_failure_without_marker_is_not_replayed() {
        let f = Fixture::new().await;
        let bob = parsed(
            serde_json::json!({"id":"bob","name":"Bob","note":null,"expires_at":null,
            "ss":{"psk":B64.encode([23;16])},"wg_peers":[]}),
        );
        completed(&f.projector.reconcile("bob", Some(&bob), "installed").await);
        let stored: Vec<u8> =
            sqlx::query_scalar("SELECT psk_enc FROM ss_credentials WHERE user_id='bob'")
                .fetch_one(&f.pool)
                .await
                .unwrap();
        sqlx::query("UPDATE ss_credentials SET psk_enc=X'00' WHERE user_id='bob'")
            .execute(&f.pool)
            .await
            .unwrap();
        let now = chrono::Utc::now().timestamp();
        let alice = parsed(
            serde_json::json!({"id":"alice","name":"Alice","note":null,"expires_at":now-1,
            "proxy":{"username":"alice","password":"supplied_password"},"wg_peers":[]}),
        );
        let failed = f
            .projector
            .reconcile("alice", Some(&alice), "processed")
            .await;
        assert!(failed
            .iter()
            .any(|item| item.code == Some(FailureCode::SsApplyFailure)));
        assert_eq!(
            UsersRepo::new(&f.pool)
                .pending_managed_removals("alice")
                .await
                .unwrap(),
            (false, false, vec![])
        );
        let before: Vec<(i64,)> = sqlx::query_as(
            "SELECT sequence FROM managed_outcomes WHERE user_id='alice' ORDER BY section",
        )
        .fetch_all(&f.pool)
        .await
        .unwrap();
        let reports: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM managed_report_outbox")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(expire_due(&f.pool, now).await.unwrap(), 0);
        assert_eq!(expire_due(&f.pool, now + 1).await.unwrap(), 0);
        let after: Vec<(i64,)> = sqlx::query_as(
            "SELECT sequence FROM managed_outcomes WHERE user_id='alice' ORDER BY section",
        )
        .fetch_all(&f.pool)
        .await
        .unwrap();
        assert_eq!(after, before);
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM managed_report_outbox")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(count, reports);
        sqlx::query("UPDATE ss_credentials SET psk_enc=? WHERE user_id='bob'")
            .bind(stored)
            .execute(&f.pool)
            .await
            .unwrap();
        f.stop().await;
    }

    #[tokio::test]
    async fn managed_expiry_partition_failure_does_not_starve_other_users() {
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("access.sqlite"))
            .await
            .unwrap();
        let key = Arc::new(MasterKey::generate());
        let proxy = ProxyDriver::new(
            ProxyDriverConfig::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, 0, "127.0.0.1".into(), 1),
            pool.clone(),
            key.clone(),
        );
        proxy.start().await.unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        drop(rx);
        let wg = WgDriver::new(
            WgConfig {
                interface: "wg-expiry-test".into(),
                listen_port: 51820,
                subnet: Some("10.66.66.0/24".parse().unwrap()),
                endpoint_host: Some("example.test".into()),
                wan_interface: None,
                backend: BackendKind::Userspace,
            },
            pool.clone(),
            key.clone(),
            Some(tx),
        );
        let projector = ManagedUsers::new(
            pool.clone(),
            key.data_key(),
            None,
            Some(proxy.clone()),
            Some(wg),
            "10.66.66.0/24".into(),
            vec![],
        );
        let now = chrono::Utc::now().timestamp();
        let alice: RichUser = serde_json::from_value(serde_json::json!({
            "id": "alice", "name": "Alice", "note": null, "expires_at": now + 60,
            "wg_peers": [{"id": "alice-peer", "label": "client", "public_key": B64.encode([19; 32]),
                "psk": null, "allowed_ip": "10.66.66.3", "rate_kbps": 0,
                "tunnel": {"psk": B64.encode([29; 32])}}]
        }))
        .unwrap();
        let bob: RichUser = serde_json::from_value(serde_json::json!({
            "id": "bob", "name": "Bob", "note": null, "expires_at": now + 60,
            "proxy": {"username": "bob", "password": "supplied_password"}, "wg_peers": []
        }))
        .unwrap();
        for user in [&alice, &bob] {
            let installed = projector
                .reconcile(user.id(), Some(user), "installed")
                .await;
            assert!(
                installed
                    .iter()
                    .all(|item| item.result == ResultKind::Completed),
                "{installed:?}"
            );
        }
        assert!(
            nsp_db::UsersRepo::new(&pool)
                .get("bob")
                .await
                .unwrap()
                .unwrap()
                .proxy_enabled
        );
        let first = expire_due(&pool, now + 120).await;
        assert!(
            first.is_err(),
            "control: closed tunnel channel must fail Alice's expiry"
        );
        assert!(
            !nsp_db::UsersRepo::new(&pool)
                .get("bob")
                .await
                .unwrap()
                .unwrap()
                .proxy_enabled,
            "Bob must lose access in the same sweep that reports Alice's failure"
        );
        let second = expire_due(&pool, now + 120).await;
        assert!(
            second.is_err(),
            "control: the same durable tunnel failure remains pending"
        );
        let bob_enabled = nsp_db::UsersRepo::new(&pool)
            .get("bob")
            .await
            .unwrap()
            .unwrap()
            .proxy_enabled;
        let credentials: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM proxy_credentials WHERE user_id='bob'")
                .fetch_one(&pool)
                .await
                .unwrap();
        proxy.stop().await.unwrap();
        assert!(!bob_enabled && credentials == 0,
            "two sweeps past Bob's expiry must remove his grant despite Alice's tunnel failure: enabled={bob_enabled}, credentials={credentials}");
    }
    #[tokio::test]
    async fn managed_user_reconcile_supplied_grants_replay_replacement_and_deletion() {
        let f = Fixture::new().await;
        let desired = parsed(user_value("alice", f.port));
        let generators = UsersRepo::new(&f.pool).standalone_issuance_count(false);
        completed(&f.apply(&desired).await);
        let ss = SsRepo::new(&f.pool)
            .get_user("alice")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f.master.data_key().open(&ss.psk_enc).unwrap(), [17; 16]);
        assert_eq!(ss.port, Some(f.port));
        assert_eq!(ss.rate_kbps, 1000);
        let proxy = ProxyRepo::new(&f.pool)
            .get_by_user("alice")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(proxy.username, "alice");
        assert_eq!(
            f.master.data_key().open(&proxy.password_enc).unwrap(),
            b"abcdefghijkl"
        );
        let peers = WgRepo::new(&f.pool).list_by_user("alice").await.unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].public_key, [19; 32]);
        assert_eq!(peers[0].allowed_ip, "10.66.66.3");
        assert_eq!(peers[0].rate_kbps, 4321);
        assert_eq!(
            f.master
                .data_key()
                .open(peers[0].preshared_key_enc.as_ref().unwrap())
                .unwrap(),
            [23; 32]
        );
        let (sealed,): (Vec<u8>,) =
            sqlx::query_as("SELECT tunnel_psk_enc FROM wg_peers WHERE id='alice-peer'")
                .fetch_one(&f.pool)
                .await
                .unwrap();
        assert_eq!(f.master.data_key().open(&sealed).unwrap(), [29; 32]);
        assert_eq!(f.backend.peers.read().await.len(), 1);
        let before = snapshot(&f.pool).await;
        completed(&f.apply(&desired).await);
        assert_eq!(snapshot(&f.pool).await, before);
        assert_eq!(
            UsersRepo::new(&f.pool).standalone_issuance_count(false),
            generators,
            "managed paths must never issue secrets or addresses"
        );
        let mut value = user_value("alice", f.port);
        value.as_object_mut().unwrap().remove("ss");
        completed(&f.apply(&parsed(value)).await);
        assert!(SsRepo::new(&f.pool)
            .get_user("alice")
            .await
            .unwrap()
            .is_none());
        completed(&f.projector.reconcile("alice", None, "deleted").await);
        assert!(UsersRepo::new(&f.pool)
            .get("alice")
            .await
            .unwrap()
            .is_none());
        assert!(ProxyRepo::new(&f.pool)
            .get_by_user("alice")
            .await
            .unwrap()
            .is_none());
        assert!(WgRepo::new(&f.pool).list().await.unwrap().is_empty());
        assert!(f.backend.peers.read().await.is_empty());
        f.stop().await;
    }
    #[tokio::test]
    async fn managed_user_reconcile_rejects_all_invalid_addresses_atomically() {
        let f = Fixture::new().await;
        let desired = parsed(user_value("alice", f.port));
        completed(&f.apply(&desired).await);
        let before = snapshot(&f.pool).await;
        for ip in ["10.66.67.3", "10.66.66.1", "10.66.66.2", "::1"] {
            let mut value = user_value("alice", f.port);
            value["wg_peers"][0]["allowed_ip"] = ip.into();
            let invalid = parsed(value.clone());
            let outcomes = f.apply(&invalid).await;
            assert_eq!(outcomes.len(), 1);
            assert_eq!(outcomes[0].section, Section::User);
            assert_eq!(outcomes[0].result, ResultKind::Rejected);
            assert_eq!(
                outcomes[0].content_digest.as_ref().unwrap(),
                &hash_users(&serde_json::json!([value])).unwrap()
            );
            assert_eq!(snapshot(&f.pool).await, before);
        }
        let mut value = user_value("alice", f.port);
        let mut peer = value["wg_peers"][0].clone();
        peer["id"] = "second-peer".into();
        peer["public_key"] = B64.encode([31; 32]).into();
        value["wg_peers"].as_array_mut().unwrap().push(peer);
        assert_eq!(
            f.apply(&parsed(value)).await[0].result,
            ResultKind::Rejected
        );
        assert_eq!(snapshot(&f.pool).await, before);
        let mut other = user_value("bob", f.port);
        other.as_object_mut().unwrap().remove("ss");
        other["wg_peers"][0]["public_key"] = B64.encode([37; 32]).into();
        assert_eq!(
            f.apply(&parsed(other)).await[0].result,
            ResultKind::Rejected
        );
        assert_eq!(snapshot(&f.pool).await, before);
        let control = ManagedControlRepo::new(&f.pool, &f.projector.inner.key);
        assert!(control
            .unresolved_failures()
            .await
            .unwrap()
            .iter()
            .all(|failure| failure.code.as_deref() == Some("invalid_user")));
        f.stop().await;
    }
    async fn echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut bytes = [0; 128];
                    loop {
                        let n = stream.read(&mut bytes).await.unwrap_or(0);
                        if n == 0 || stream.write_all(&bytes[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (addr, task)
    }
    async fn socks(
        port: u16,
        user: &str,
        password: &str,
        target: SocketAddr,
    ) -> std::io::Result<TcpStream> {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
        stream.write_all(&[5, 1, 2]).await?;
        let mut head = [0; 2];
        stream.read_exact(&mut head).await?;
        let mut auth = vec![1, user.len() as u8];
        auth.extend_from_slice(user.as_bytes());
        auth.push(password.len() as u8);
        auth.extend_from_slice(password.as_bytes());
        stream.write_all(&auth).await?;
        stream.read_exact(&mut head).await?;
        if head != [1, 0] {
            return Err(std::io::Error::other("auth rejected"));
        }
        let IpAddr::V4(ip) = target.ip() else {
            panic!("IPv4 echo")
        };
        let mut req = vec![5, 1, 0, 1];
        req.extend_from_slice(&ip.octets());
        req.extend_from_slice(&target.port().to_be_bytes());
        stream.write_all(&req).await?;
        let mut response = [0; 10];
        stream.read_exact(&mut response).await?;
        if response[1] != 0 {
            return Err(std::io::Error::other("connect rejected"));
        }
        Ok(stream)
    }
    async fn http(
        port: u16,
        user: &str,
        password: &str,
        target: SocketAddr,
    ) -> std::io::Result<TcpStream> {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
        let credentials = B64.encode(format!("{user}:{password}"));
        stream
            .write_all(
                format!(
                    "CONNECT {target} HTTP/1.1\r\nProxy-Authorization: Basic {credentials}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await?;
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n\r\n") {
            response.push(stream.read_u8().await?);
        }
        if !response.starts_with(b"HTTP/1.1 200") {
            return Err(std::io::Error::other("auth rejected"));
        }
        Ok(stream)
    }
    #[tokio::test]
    async fn managed_revocation_closes_live_ss_proxy_and_wg() {
        let f = Fixture::new().await;
        let desired = parsed(user_value("alice", f.port));
        completed(&f.apply(&desired).await);
        let mut other = user_value("bob", f.port);
        other.as_object_mut().unwrap().remove("ss");
        other["wg_peers"] = serde_json::json!([]);
        other["proxy"]["password"] = "p".repeat(40).into();
        completed(&f.apply(&parsed(other)).await);
        let (target, echo_task) = echo().await;
        let mut ss =
            f.ss.connect_acceptance_client("alice", target)
                .await
                .unwrap();
        ss.write_all(b"live").await.unwrap();
        let mut bytes = [0; 4];
        ss.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"live");
        let mut alice_socks = socks(f.proxy.socks5_port().await, "alice", "abcdefghijkl", target)
            .await
            .unwrap();
        let mut alice_http = http(f.proxy.http_port().await, "alice", "abcdefghijkl", target)
            .await
            .unwrap();
        let mut bob = socks(f.proxy.socks5_port().await, "bob", &"p".repeat(40), target)
            .await
            .unwrap();
        let mut bob_http = http(f.proxy.http_port().await, "bob", &"p".repeat(40), target)
            .await
            .unwrap();
        assert!(socks(f.proxy.socks5_port().await, "alice", "wrong", target)
            .await
            .is_err());
        assert!(http(f.proxy.http_port().await, "bob", "wrong", target)
            .await
            .is_err());
        completed(&f.projector.reconcile("alice", None, "revoke").await);
        let mut byte = [0];
        let result = tokio::time::timeout(Duration::from_secs(2), ss.read(&mut byte))
            .await
            .unwrap();
        assert!(matches!(result, Ok(0)) || result.is_err());
        for stream in [&mut alice_socks, &mut alice_http] {
            let result = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut byte))
                .await
                .unwrap();
            assert!(matches!(result, Ok(0)) || result.is_err());
        }
        for stream in [&mut bob, &mut bob_http] {
            stream.write_all(b"live").await.unwrap();
            stream.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"live");
        }
        assert!(f.backend.peers.read().await.is_empty());
        f.stop().await;
        echo_task.abort();
    }
    #[tokio::test]
    async fn managed_expiry_partition_replay_restart_and_extension() {
        let f = Fixture::new().await;
        let now = chrono::Utc::now().timestamp();
        let mut value = user_value("alice", f.port);
        value["expires_at"] = (now + 60).into();
        let desired = parsed(value.clone());
        completed(&f.apply(&desired).await);
        assert_eq!(expire_due(&f.pool, now + 120).await.unwrap(), 1);
        assert!(SsRepo::new(&f.pool)
            .get_user("alice")
            .await
            .unwrap()
            .is_none());
        assert!(ProxyRepo::new(&f.pool)
            .get_by_user("alice")
            .await
            .unwrap()
            .is_none());
        assert!(WgRepo::new(&f.pool).list().await.unwrap().is_empty());
        assert!(f.backend.peers.read().await.is_empty());
        let original = ManagedControlRepo::new(&f.pool, &f.projector.inner.key)
            .desired_user("alice")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(original.0, value);
        completed(&f.apply(&desired).await);
        assert!(
            !UsersRepo::new(&f.pool)
                .get("alice")
                .await
                .unwrap()
                .unwrap()
                .ss_enabled,
            "replay before a moved clock still cannot clear the latch"
        );
        f.stop().await;
        f.pool.close().await;
        let reopened = nsp_db::open(&f.dir.path().join("t.db")).await.unwrap();
        let projector = ManagedUsers::new(
            reopened.clone(),
            f.master.data_key(),
            None,
            None,
            None,
            "10.66.66.0/24".into(),
            vec![],
        );
        let outcomes = projector
            .reconcile("alice", Some(&desired), "restart")
            .await;
        assert!(!outcomes
            .iter()
            .any(|outcome| outcome.result == ResultKind::Rejected));
        assert!(
            !UsersRepo::new(&reopened)
                .get("alice")
                .await
                .unwrap()
                .unwrap()
                .ss_enabled
        );
        // Reopen with actual drivers, then an explicit extension restores the supplied grants.
        let ss = SsDriver::new(
            SsDriverConfig::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                f.port,
                "127.0.0.1".into(),
                1,
            ),
            reopened.clone(),
            f.master.clone(),
        );
        let proxy = ProxyDriver::new(
            ProxyDriverConfig::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, 0, "127.0.0.1".into(), 1),
            reopened.clone(),
            f.master.clone(),
        );
        let wg = WgDriver::with_backend(
            wg_config(),
            reopened.clone(),
            f.master.clone(),
            f.backend.clone(),
            ResolvedBackend {
                requested: BackendKind::Userspace,
                effective: BackendKind::Userspace,
            },
        );
        ss.start().await.unwrap();
        proxy.start().await.unwrap();
        wg.spawn_real().await.unwrap();
        let projector = ManagedUsers::new(
            reopened.clone(),
            f.master.data_key(),
            Some(ss.clone()),
            Some(proxy.clone()),
            Some(wg.clone()),
            "10.66.66.0/24".into(),
            vec![],
        );
        value["expires_at"] = (now + 3600).into();
        completed(
            &projector
                .reconcile("alice", Some(&parsed(value)), "extended")
                .await,
        );
        assert!(
            UsersRepo::new(&reopened)
                .get("alice")
                .await
                .unwrap()
                .unwrap()
                .ss_enabled
        );
        ss.stop().await.unwrap();
        proxy.stop().await.unwrap();
        wg.stop().await.unwrap();
        reopened.close().await;
    }
    #[tokio::test]
    async fn managed_revocation_tunnel_failure_is_durable_and_retried_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.db");
        let pool = nsp_db::open(&path).await.unwrap();
        let master = Arc::new(MasterKey::generate());
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let wg = WgDriver::new(wg_config(), pool.clone(), master.clone(), Some(tx));
        let projector = ManagedUsers::new(
            pool.clone(),
            master.data_key(),
            None,
            None,
            Some(wg),
            "10.66.66.0/24".into(),
            vec![],
        );
        let mut value = user_value("alice", 1);
        value.as_object_mut().unwrap().remove("ss");
        value.as_object_mut().unwrap().remove("proxy");
        let desired = parsed(value);
        completed(
            &projector
                .reconcile("alice", Some(&desired), "install")
                .await,
        );
        let outcomes = projector.reconcile("alice", None, "revoke").await;
        let failure = outcomes
            .iter()
            .find(|outcome| outcome.section == Section::Tunnel)
            .unwrap();
        assert_eq!(failure.result, ResultKind::RuntimeFailure);
        assert_eq!(failure.code, Some(FailureCode::TunnelReapFailure));
        assert_eq!(
            UsersRepo::new(&pool)
                .pending_managed_removals("alice")
                .await
                .unwrap()
                .2
                .len(),
            1
        );
        drop(projector);
        pool.close().await;
        let pool = nsp_db::open(&path).await.unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        let wg = WgDriver::new(wg_config(), pool.clone(), master.clone(), Some(tx));
        let projector = ManagedUsers::new(
            pool.clone(),
            master.data_key(),
            None,
            None,
            Some(wg),
            "10.66.66.0/24".into(),
            vec![],
        );
        let consumer = tokio::spawn(async move {
            rx.recv()
                .await
                .unwrap()
                .acknowledged
                .unwrap()
                .send(())
                .unwrap();
        });
        let retried = projector.retry_pending("retry").await.unwrap();
        assert_eq!(retried.len(), 1);
        completed(&retried[0].1);
        consumer.await.unwrap();
        assert!(UsersRepo::new(&pool)
            .pending_managed_removals("alice")
            .await
            .unwrap()
            .2
            .is_empty());
        assert!(ManagedControlRepo::new(&pool, &projector.inner.key)
            .unresolved_failures()
            .await
            .unwrap()
            .is_empty());
        pool.close().await;
    }
    #[tokio::test]
    async fn managed_expiry_partition_concurrent_extension_preserves_current_intent() {
        let f = Fixture::new().await;
        let now = chrono::Utc::now().timestamp();
        let mut value = user_value("alice", f.port);
        value["expires_at"] = (now + 60).into();
        completed(&f.apply(&parsed(value.clone())).await);
        value["expires_at"] = (now + 3600).into();
        let extended = parsed(value.clone());
        // Both operations use the real shared guards and current durable intent.
        let (applied, expired) = tokio::join!(f.apply(&extended), expire_due(&f.pool, now + 120));
        completed(&applied);
        expired.unwrap();
        let control = ManagedControlRepo::new(&f.pool, &f.projector.inner.key);
        assert_eq!(
            control.desired_user("alice").await.unwrap().unwrap().0,
            value
        );
        let user = UsersRepo::new(&f.pool).get("alice").await.unwrap().unwrap();
        assert!(user.ss_enabled && user.proxy_enabled && user.wg_enabled);
        assert_eq!(f.backend.peers.read().await.len(), 1);
        let (deleted, expired) = tokio::join!(
            f.projector.reconcile("alice", None, "deleted"),
            expire_due(&f.pool, now + 7200)
        );
        completed(&deleted);
        expired.unwrap();
        assert!(control.desired_user("alice").await.unwrap().is_none());
        assert!(UsersRepo::new(&f.pool)
            .get("alice")
            .await
            .unwrap()
            .is_none());
        assert!(f.backend.peers.read().await.is_empty());
        f.stop().await;
    }

    #[tokio::test]
    async fn managed_revocation_dropped_and_timed_out_acknowledgements_remain_pending() {
        for timeout in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let pool = nsp_db::open(&dir.path().join("t.db")).await.unwrap();
            let master = Arc::new(MasterKey::generate());
            let (tx, mut rx) = mpsc::channel(1);
            let wg = WgDriver::new(wg_config(), pool.clone(), master.clone(), Some(tx));
            let projector = ManagedUsers::new(
                pool.clone(),
                master.data_key(),
                None,
                None,
                Some(wg),
                "10.66.66.0/24".into(),
                vec![],
            );
            let mut value = user_value("alice", 1);
            value.as_object_mut().unwrap().remove("ss");
            value.as_object_mut().unwrap().remove("proxy");
            completed(
                &projector
                    .reconcile("alice", Some(&parsed(value)), "install")
                    .await,
            );
            let consumer = tokio::spawn(async move {
                let reap = rx.recv().await.unwrap();
                if timeout {
                    let _unanswered = reap;
                    std::future::pending::<()>().await;
                }
            });
            let outcomes = projector.reconcile("alice", None, "revoke").await;
            let tunnel = outcomes
                .iter()
                .find(|outcome| outcome.section == Section::Tunnel)
                .unwrap();
            assert_eq!(tunnel.result, ResultKind::RuntimeFailure);
            assert_eq!(tunnel.code, Some(FailureCode::TunnelReapFailure));
            assert_eq!(
                UsersRepo::new(&pool)
                    .pending_managed_removals("alice")
                    .await
                    .unwrap()
                    .2
                    .len(),
                1
            );
            consumer.abort();
            let _ = consumer.await;
            pool.close().await;
        }
    }

    #[tokio::test]
    async fn managed_expiry_partition_expired_while_stopped_cannot_authenticate_on_restart() {
        let f = Fixture::new().await;
        let mut value = user_value("alice", f.port);
        let deadline = chrono::Utc::now().timestamp() + 2;
        value["expires_at"] = deadline.into();
        completed(&f.apply(&parsed(value)).await);
        let (hash,): (Vec<u8>,) =
            sqlx::query_as("SELECT tunnel_psk_lookup_hash FROM wg_peers WHERE id='alice-peer'")
                .fetch_one(&f.pool)
                .await
                .unwrap();
        f.stop().await;
        // Advance real wall time while every protocol is stopped; no expiry sweep or center runs.
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        assert!(chrono::Utc::now().timestamp() >= deadline);
        assert!(SsRepo::new(&f.pool)
            .get_user("alice")
            .await
            .unwrap()
            .is_none());
        assert!(ProxyRepo::new(&f.pool).list().await.unwrap().is_empty());
        assert!(WgRepo::new(&f.pool).list().await.unwrap().is_empty());
        assert!(WgRepo::new(&f.pool)
            .find_by_public_key(&[19; 32])
            .await
            .unwrap()
            .is_none());
        assert!(WgRepo::new(&f.pool)
            .lookup_peer_by_tunnel_psk_hash(&hash.try_into().unwrap())
            .await
            .unwrap()
            .is_none());
        f.ss.start().await.unwrap();
        f.proxy.start().await.unwrap();
        f.wg.spawn_real().await.unwrap();
        assert!(f.backend.peers.read().await.is_empty());
        assert!(f.ss.user_client_material("alice").await.is_err());
        f.stop().await;
    }

    #[tokio::test]
    async fn managed_revocation_machine_codes_survive_durable_report_retry_and_restart() {
        for diagnostic in [
            "credential-like-data",
            "runtime_failure",
            "grammar_shaped_code_123",
            "unexpected \"user\": \"secret\"",
        ] {
            let f = Fixture::new().await;
            let mut value = user_value("alice", f.port);
            value["proxy"]["password"] = diagnostic.into();
            value["note"] = diagnostic.into();
            completed(&f.apply(&parsed(value)).await);
            *f.backend.diagnostic.lock().unwrap() = diagnostic.into();
            f.backend.failed.store(true, Ordering::SeqCst);
            let outcomes = f.projector.reconcile("alice", None, "failed").await;
            let failure = outcomes
                .iter()
                .find(|outcome| outcome.section == Section::Wg)
                .unwrap();
            assert_eq!(
                serde_json::to_value(failure).unwrap()["code"],
                "wg_apply_failure"
            );
            let control = ManagedControlRepo::new(&f.pool, &f.projector.inner.key);
            let reports = control
                .claim_due_reports(chrono::Utc::now().timestamp() + 10, 100)
                .await
                .unwrap();
            let report = reports
                .iter()
                .find(|report| {
                    serde_json::from_slice::<Value>(&report.payload).unwrap()["cursor"] == "failed"
                })
                .unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&report.payload).unwrap(),
                serde_json::json!({"cursor": "failed", "outcomes": [
                    {"section":"user", "user_id":"alice", "result":"completed"},
                    {"section":"ss", "user_id":"alice", "result":"completed"},
                    {"section":"proxy", "user_id":"alice", "result":"completed"},
                    {"section":"wg", "user_id":"alice", "result":"runtime_failure", "code":"wg_apply_failure"},
                    {"section":"tunnel", "user_id":"alice", "result":"completed"}
                ]})
            );
            let next = control.reschedule_report(report, 100).await.unwrap();
            let path = f.dir.path().join("t.db");
            f.backend.failed.store(false, Ordering::SeqCst);
            f.stop().await;
            f.pool.close().await;
            let pool = nsp_db::open(&path).await.unwrap();
            let control = ManagedControlRepo::new(&pool, &f.projector.inner.key);
            let replay = control.claim_due_reports(next, 100).await.unwrap();
            let replay = replay.iter().find(|replay| replay.id == report.id).unwrap();
            let payload: Value = serde_json::from_slice(&replay.payload).unwrap();
            let wg = payload["outcomes"]
                .as_array()
                .unwrap()
                .iter()
                .find(|outcome| outcome["section"] == "wg")
                .unwrap();
            assert_eq!(wg["code"], "wg_apply_failure");
            assert_eq!(replay.payload, report.payload);
            pool.close().await;
        }
    }
    #[tokio::test]
    async fn managed_revocation_retry_keeps_replacement_grants_usable() {
        let f = Fixture::new().await;
        let mut value = user_value("alice", f.port);
        completed(&f.apply(&parsed(value.clone())).await);
        value["ss"]["psk"] = B64.encode([41; 16]).into();
        value["proxy"]["password"] = "changed_password".into();
        value["wg_peers"] = serde_json::json!([]);
        f.backend.failed.store(true, Ordering::SeqCst);
        let failed = f.apply(&parsed(value.clone())).await;
        assert!(failed
            .iter()
            .any(|outcome| outcome.result == ResultKind::RuntimeFailure));
        f.backend.failed.store(false, Ordering::SeqCst);
        let retried = f
            .projector
            .retry_pending("retry-replacement")
            .await
            .unwrap();
        assert_eq!(retried.len(), 1);
        completed(&retried[0].1);
        let (target, echo_task) = echo().await;
        let mut ss =
            f.ss.connect_acceptance_client("alice", target)
                .await
                .unwrap();
        let mut proxy = socks(
            f.proxy.socks5_port().await,
            "alice",
            "changed_password",
            target,
        )
        .await
        .unwrap();
        ss.write_all(b"live").await.unwrap();
        proxy.write_all(b"live").await.unwrap();
        let mut bytes = [0; 4];
        ss.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"live");
        proxy.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"live");
        f.stop().await;
        echo_task.abort();
    }

    #[tokio::test]
    async fn managed_user_reconcile_serializes_concurrent_address_claims() {
        let f = Fixture::new().await;
        let mut first = user_value("alice", f.port);
        first.as_object_mut().unwrap().remove("ss");
        let mut second = user_value("bob", f.port);
        second.as_object_mut().unwrap().remove("ss");
        second["wg_peers"][0]["public_key"] = B64.encode([43; 32]).into();
        let first = parsed(first);
        let second = parsed(second);
        let (a, b) = tokio::join!(f.apply(&first), f.apply(&second));
        assert_eq!(
            usize::from(a[0].result == ResultKind::Completed)
                + usize::from(b[0].result == ResultKind::Completed),
            1
        );
        assert_eq!(WgRepo::new(&f.pool).list().await.unwrap().len(), 1);
        f.stop().await;
    }
    #[tokio::test]
    async fn managed_revocation_last_dedicated_grant_does_not_enable_identity_only_access() {
        let f = Fixture::new().await;
        let dedicated_port = reserve_port();
        assert_ne!(dedicated_port, f.port);
        let desired = parsed(serde_json::json!({
            "id":"alice", "name":"alice", "note":null, "expires_at":null,
            "ss":{"psk":B64.encode([17;16]),"port":dedicated_port}, "wg_peers":[]
        }));
        completed(&f.apply(&desired).await);
        let (target, echo_task) = echo().await;
        let mut alice =
            f.ss.connect_acceptance_client("alice", target)
                .await
                .unwrap();
        alice.write_all(b"before").await.unwrap();
        let mut bytes = [0; 6];
        tokio::time::timeout(Duration::from_secs(2), alice.read_exact(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&bytes, b"before");
        let password = B64
            .encode(f.ss.ensure_server_psk().await.unwrap())
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D");
        let identity_url = format!(
            "ss://{}:{password}@127.0.0.1:{}",
            f.ss.status().await.method,
            f.port
        );
        completed(&f.projector.reconcile("alice", None, "removed").await);
        let identity_access = tokio::time::timeout(Duration::from_secs(2), async {
            let mut stream = SsDriver::connect_acceptance_client_url(&identity_url, target).await?;
            stream.write_all(b"after!").await?;
            let mut data = [0; 6];
            stream.read_exact(&mut data).await?;
            Ok::<_, std::io::Error>(data)
        })
        .await;
        f.stop().await;
        echo_task.abort();
        assert!(
        !matches!(identity_access, Ok(Ok(data)) if &data == b"after!"),
        "Removing the last dedicated grant must not open identity-only access on the default port: {identity_access:?}"
    );
    }

    #[tokio::test]
    async fn managed_revocation_rejected_duplicate_preserves_the_retained_users_stream() {
        let f = Fixture::new().await;
        for (id, byte) in [("alice", 17), ("bob", 23)] {
            let desired = parsed(serde_json::json!({
                "id":id, "name":id, "note":null, "expires_at":null,
                "ss":{"psk":B64.encode([byte;16])}, "wg_peers":[]
            }));
            completed(&f.apply(&desired).await);
        }
        let before = snapshot(&f.pool).await;
        let duplicate = parsed(serde_json::json!({
            "id":"bob", "name":"bob", "note":null, "expires_at":null,
            "ss":{"psk":B64.encode([17;16])}, "wg_peers":[]
        }));
        let rejected = f.apply(&duplicate).await;
        assert_eq!(rejected.len(), 1);
        assert_eq!(rejected[0].result, ResultKind::Rejected);
        assert_eq!(rejected[0].code, Some(FailureCode::InvalidUser));
        assert!(rejected[0].content_digest.is_some());
        assert_eq!(snapshot(&f.pool).await, before);
        let (target, echo_task) = echo().await;
        let mut alice =
            f.ss.connect_acceptance_client("alice", target)
                .await
                .unwrap();
        let mut bob = f.ss.connect_acceptance_client("bob", target).await.unwrap();
        for stream in [&mut alice, &mut bob] {
            stream.write_all(b"before").await.unwrap();
            let mut bytes = [0; 6];
            tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&bytes, b"before");
        }
        completed(&f.projector.reconcile("alice", None, "removed").await);
        let retained = tokio::time::timeout(Duration::from_secs(2), async {
            bob.write_all(b"after!").await?;
            let mut bytes = [0; 6];
            bob.read_exact(&mut bytes).await?;
            Ok::<_, std::io::Error>(bytes)
        })
        .await;
        f.stop().await;
        echo_task.abort();
        assert!(
        matches!(retained, Ok(Ok(data)) if &data == b"after!"),
        "Revoking Alice must preserve Bob's established stream after a duplicate credential update was rejected: {retained:?}"
    );
    }

    #[tokio::test]
    async fn managed_revocation_rejected_duplicate_closes_alices_retired_listener_stream() {
        let f = Fixture::new().await;
        for (id, byte) in [("alice", 17), ("bob", 23)] {
            let desired = parsed(serde_json::json!({
                "id":id, "name":id, "note":null, "expires_at":null,
                "ss":{"psk":B64.encode([byte;16])}, "wg_peers":[]
            }));
            completed(&f.apply(&desired).await);
        }
        let before = snapshot(&f.pool).await;
        let duplicate = parsed(serde_json::json!({
            "id":"bob", "name":"bob", "note":null, "expires_at":null,
            "ss":{"psk":B64.encode([17;16])}, "wg_peers":[]
        }));
        let rejected = f.apply(&duplicate).await;
        assert_eq!(rejected.len(), 1);
        assert_eq!(rejected[0].result, ResultKind::Rejected);
        assert_eq!(rejected[0].code, Some(FailureCode::InvalidUser));
        assert!(rejected[0].content_digest.is_some());
        assert_eq!(snapshot(&f.pool).await, before);
        let (target, echo_task) = echo().await;
        let mut alice =
            f.ss.connect_acceptance_client("alice", target)
                .await
                .unwrap();
        for payload in [b"before", b"stable"] {
            alice.write_all(payload).await.unwrap();
            let mut bytes = [0; 6];
            tokio::time::timeout(Duration::from_secs(2), alice.read_exact(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&bytes, payload);
        }
        let added = parsed(serde_json::json!({
            "id":"charlie", "name":"charlie", "note":null, "expires_at":null,
            "ss":{"psk":B64.encode([29;16])}, "wg_peers":[]
        }));
        completed(&f.apply(&added).await);
        completed(&f.projector.reconcile("alice", None, "removed").await);
        let removed = tokio::time::timeout(Duration::from_secs(2), async {
            alice.write_all(b"after!").await?;
            let mut bytes = [0; 6];
            alice.read_exact(&mut bytes).await?;
            Ok::<_, std::io::Error>(bytes)
        })
        .await;
        f.stop().await;
        echo_task.abort();
        assert!(
        !matches!(removed, Ok(Ok(data)) if &data == b"after!"),
        "Revoking Alice must close the established stream from the retired listener after another user attempted to supply the same key: {removed:?}"
    );
    }

    #[tokio::test]
    async fn managed_user_reconcile_rejects_duplicate_ss_credentials_atomically() {
        let f = Fixture::new().await;
        for (id, byte) in [("alice", 17), ("bob", 23)] {
            let user = parsed(serde_json::json!({
                "id":id,"name":id,"note":null,"expires_at":null,
                "ss":{"psk":B64.encode([byte;16])},"wg_peers":[]
            }));
            completed(&f.apply(&user).await);
        }
        let before = snapshot(&f.pool).await;
        let intents: Vec<(String, Vec<u8>)> = sqlx::query_as(
            "SELECT user_id,sealed_content FROM managed_desired_users ORDER BY user_id",
        )
        .fetch_all(&f.pool)
        .await
        .unwrap();
        let alice_url = f.ss.user_client_material("alice").await.unwrap().url;
        let bob_url = f.ss.user_client_material("bob").await.unwrap().url;
        let identity = f.ss.ensure_server_psk().await.unwrap();
        for id in ["bob", "new-user"] {
            for port in [None, Some(reserve_port())] {
                for psk in [[17; 16], identity] {
                    let mut value = serde_json::json!({
                        "id":id,"name":"changed","note":null,"expires_at":null,
                        "ss":{"psk":B64.encode(psk)},"wg_peers":[]
                    });
                    if let Some(port) = port {
                        value["ss"]["port"] = port.into();
                    }
                    let user = parsed(value);
                    let rejected = f.apply(&user).await;
                    assert_eq!(rejected.len(), 1);
                    assert_eq!(rejected[0].section, Section::User);
                    assert_eq!(rejected[0].result, ResultKind::Rejected);
                    assert_eq!(rejected[0].code, Some(FailureCode::InvalidUser));
                    assert_eq!(
                        rejected[0].content_digest,
                        Some(hash_users(&serde_json::json!([user])).unwrap())
                    );
                    assert_eq!(snapshot(&f.pool).await, before);
                    let after: Vec<(String, Vec<u8>)> = sqlx::query_as(
                        "SELECT user_id,sealed_content FROM managed_desired_users ORDER BY user_id",
                    )
                    .fetch_all(&f.pool)
                    .await
                    .unwrap();
                    assert_eq!(after, intents);
                    assert_eq!(
                        f.ss.user_client_material("alice").await.unwrap().url,
                        alice_url
                    );
                    assert_eq!(f.ss.user_client_material("bob").await.unwrap().url, bob_url);
                }
            }
        }
        f.stop().await;
    }

    #[tokio::test]
    async fn managed_revocation_udp_resets_other_users_and_refuses_removed_credentials() {
        let f = Fixture::new().await;
        for (id, byte) in [("alice", 17), ("bob", 23)] {
            completed(
                &f.apply(&parsed(serde_json::json!({
                    "id":id,"name":id,"note":null,"expires_at":null,
                    "ss":{"psk":B64.encode([byte;16])},"wg_peers":[]
                })))
                .await,
            );
        }
        let alice_url = f.ss.user_client_material("alice").await.unwrap().url;
        let bob_url = f.ss.user_client_material("bob").await.unwrap().url;
        let alice = SsDriver::connect_acceptance_udp_client_url(&alice_url)
            .await
            .unwrap();
        let bob = SsDriver::connect_acceptance_udp_client_url(&bob_url)
            .await
            .unwrap();
        let echo = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let target = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut bytes = [0; 128];
            loop {
                let (n, peer) = echo.recv_from(&mut bytes).await.unwrap();
                echo.send_to(&bytes[..n], peer).await.unwrap();
            }
        });
        let mut control = SsDriver::acceptance_udp_control();
        bob.send_with_ctrl(&target.into(), &control, b"before")
            .await
            .unwrap();
        let mut bytes = [0; 128];
        let (n, _, _, metadata) =
            tokio::time::timeout(Duration::from_secs(2), bob.recv_with_ctrl(&mut bytes))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&bytes[..n], b"before");
        let before = metadata.unwrap().server_session_id;
        control.packet_id += 1;
        bob.send_with_ctrl(&target.into(), &control, b"stable")
            .await
            .unwrap();
        let (n, _, _, metadata) =
            tokio::time::timeout(Duration::from_secs(2), bob.recv_with_ctrl(&mut bytes))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&bytes[..n], b"stable");
        assert_eq!(metadata.unwrap().server_session_id, before);
        let mut alice_control = SsDriver::acceptance_udp_control();
        alice
            .send_with_ctrl(&target.into(), &alice_control, b"alice-before")
            .await
            .unwrap();
        let (n, _, _, _) =
            tokio::time::timeout(Duration::from_secs(2), alice.recv_with_ctrl(&mut bytes))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&bytes[..n], b"alice-before");
        completed(&f.projector.reconcile("alice", None, "removed").await);
        let mut after = Vec::new();
        for packet_id in 3..=4 {
            control.packet_id = packet_id;
            bob.send_with_ctrl(&target.into(), &control, b"after")
                .await
                .unwrap();
            let (n, _, _, metadata) =
                tokio::time::timeout(Duration::from_secs(2), bob.recv_with_ctrl(&mut bytes))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&bytes[..n], b"after");
            after.push(metadata.unwrap().server_session_id);
        }
        assert_eq!(after[0], after[1]);
        assert_ne!(before, after[0]);
        assert_eq!(f.ss.user_client_material("bob").await.unwrap().url, bob_url);
        for socket in [
            alice,
            SsDriver::connect_acceptance_udp_client_url(&alice_url)
                .await
                .unwrap(),
        ] {
            alice_control.packet_id += 1;
            socket
                .send_with_ctrl(&target.into(), &alice_control, b"removed")
                .await
                .unwrap();
            assert!(tokio::time::timeout(
                Duration::from_secs(1),
                socket.recv_with_ctrl(&mut bytes)
            )
            .await
            .is_err());
            alice_control = SsDriver::acceptance_udp_control();
        }
        f.stop().await;
        echo_task.abort();
    }

    async fn assert_managed_identity_refused(
        url: &str,
        tcp_target: SocketAddr,
        udp_target: SocketAddr,
    ) {
        let tcp = tokio::time::timeout(Duration::from_secs(2), async {
            let mut stream = SsDriver::connect_acceptance_client_url(url, tcp_target).await?;
            stream.write_all(b"after!").await?;
            let mut bytes = [0; 6];
            stream.read_exact(&mut bytes).await?;
            Ok::<_, std::io::Error>(bytes)
        })
        .await;
        assert!(
            !matches!(tcp, Ok(Ok(data)) if &data == b"after!"),
            "identity-only TCP access must be refused: {tcp:?}"
        );
        let udp = SsDriver::connect_acceptance_udp_client_url(url)
            .await
            .unwrap();
        let control = SsDriver::acceptance_udp_control();
        udp.send_with_ctrl(&udp_target.into(), &control, b"identity")
            .await
            .unwrap();
        let mut bytes = [0; 128];
        assert!(
            tokio::time::timeout(Duration::from_secs(1), udp.recv_with_ctrl(&mut bytes))
                .await
                .is_err(),
            "identity-only UDP access must be refused"
        );
    }

    #[tokio::test]
    async fn managed_revocation_empty_users_refuse_identity_across_lifecycle() {
        for dedicated in [false, true] {
            let f = Fixture::new().await;
            let (tcp_target, tcp_echo) = echo().await;
            let udp = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let udp_target = udp.local_addr().unwrap();
            let udp_echo = tokio::spawn(async move {
                let mut bytes = [0; 128];
                loop {
                    let (n, peer) = udp.recv_from(&mut bytes).await.unwrap();
                    udp.send_to(&bytes[..n], peer).await.unwrap();
                }
            });
            let password = B64
                .encode(f.ss.ensure_server_psk().await.unwrap())
                .replace('+', "%2B")
                .replace('/', "%2F")
                .replace('=', "%3D");
            let identity_url = format!(
                "ss://{}:{password}@127.0.0.1:{}",
                f.ss.status().await.method,
                f.port
            );
            assert_managed_identity_refused(&identity_url, tcp_target, udp_target).await;
            let mut value = serde_json::json!({
                "id":"alice","name":"alice","note":null,"expires_at":null,
                "ss":{"psk":B64.encode([17;16])},"wg_peers":[]
            });
            if dedicated {
                value["ss"]["port"] = reserve_port().into();
            }
            completed(&f.apply(&parsed(value)).await);
            // Successful traffic establishes that both echo targets and protocol clients work.
            let url = f.ss.user_client_material("alice").await.unwrap().url;
            let mut tcp = SsDriver::connect_acceptance_client_url(&url, tcp_target)
                .await
                .unwrap();
            tcp.write_all(b"before").await.unwrap();
            let mut bytes = [0; 6];
            tokio::time::timeout(Duration::from_secs(2), tcp.read_exact(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&bytes, b"before");
            let udp = SsDriver::connect_acceptance_udp_client_url(&url)
                .await
                .unwrap();
            let control = SsDriver::acceptance_udp_control();
            udp.send_with_ctrl(&udp_target.into(), &control, b"before")
                .await
                .unwrap();
            let mut bytes = [0; 128];
            let (n, _, _, _) =
                tokio::time::timeout(Duration::from_secs(2), udp.recv_with_ctrl(&mut bytes))
                    .await
                    .unwrap_or_else(|error| {
                        panic!(
                            "positive UDP echo before revocation, dedicated={dedicated}: {error}"
                        )
                    })
                    .unwrap();
            assert_eq!(&bytes[..n], b"before");
            completed(&f.projector.reconcile("alice", None, "removed").await);
            assert_managed_identity_refused(&identity_url, tcp_target, udp_target).await;
            f.ss.stop().await.unwrap();
            f.ss.start().await.unwrap();
            assert_managed_identity_refused(&identity_url, tcp_target, udp_target).await;
            f.ss.stop().await.unwrap();
            let fresh = SsDriver::new(
                SsDriverConfig::new(Ipv4Addr::LOCALHOST.into(), f.port, "127.0.0.1".into(), 1),
                f.pool.clone(),
                f.master.clone(),
            );
            fresh.start().await.unwrap();
            assert_managed_identity_refused(&identity_url, tcp_target, udp_target).await;
            fresh.stop().await.unwrap();
            f.stop().await;
            tcp_echo.abort();
            udp_echo.abort();
        }
    }
}
