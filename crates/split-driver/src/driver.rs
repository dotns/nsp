//! Top-level split-tunnel runner.

use std::{
    mem,
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, RwLock,
    },
    time::Duration,
};

#[path = "dst_routes.rs"]
mod dst_routes;

use async_trait::async_trait;
use nsp_core::config::{SplitTunnelConfig, SplitTunnelSource};
use nsp_netctl::{
    IptablesManager, ListFilter, RegisterOptions, RuleSpec, Source as IptablesSource, StoredRule,
};
#[cfg(test)]
use tokio::sync::Notify;
use tokio::{sync::Mutex, task::JoinHandle};
use tokio_util::sync::CancellationToken;

use crate::{
    error::{Result, SplitError},
    ipset::{self, IpSetCreateOpts},
    mangle::{self, MangleInputs},
    marker::{self, IpSetBackedMarker, IpSetBackedMarkerInner},
    policy::{self, DesiredRoute, DesiredRule},
    source::{self, SourceSnapshot},
};

/// Top-level split-tunnel runner. Owns policy, ipset, iptables, source, marker
/// state, an apply lock, and the background refresh task.
pub struct SplitDriver {
    cfg: RwLock<SplitTunnelConfig>,
    ipset_mgr: Arc<dyn ipset::IpSetManager>,
    policy_mgr: Arc<dyn policy::PolicyManager>,
    dst_route_mgr: Arc<dyn dst_routes::DstRouteManager>,
    dst_routes: Mutex<Option<dst_routes::DstRoutes>>,
    iptables: Arc<dyn IptablesManager>,
    source: Arc<dyn source::SourceFetcher>,
    cache_path: PathBuf,
    load_start_cache: AtomicBool,
    refresh_pending: AtomicBool,
    marker: Arc<IpSetBackedMarker>,
    marker_state: Arc<IpSetBackedMarkerInner>,
    db: nsp_db::Pool,
    apply_lock: Arc<Mutex<()>>,
    refresh_task: Mutex<Option<JoinHandle<()>>>,
    #[cfg(test)]
    refresh_task_period: RwLock<Option<Duration>>,
    #[cfg(test)]
    refresh_task_starts: AtomicUsize,
    #[cfg(test)]
    refresh_task_abort_requests: AtomicUsize,
    #[cfg(test)]
    reload_db_load_pause: RwLock<Option<Arc<ReloadDbLoadPause>>>,
    cancel: CancellationToken,
    entry_count: AtomicUsize,
    userspace_wg_mangle_skipped: AtomicBool,
    wg_interface: RwLock<Option<String>>,
    wireguard_wan_interface: Option<String>,
    is_kernel_wg_backend: AtomicBool,
    #[cfg(test)]
    rollback_trace: Option<Arc<std::sync::Mutex<Vec<&'static str>>>>,
}

#[derive(Debug, Clone, Default)]
pub struct SplitStatus {
    pub config: SplitTunnelConfig,
    pub entries_count: u64,
    pub userspace_wg_mangle_skipped: bool,
}

#[derive(Debug, Clone)]
pub struct SplitTunnelSettingsRecord {
    pub config: SplitTunnelConfig,
    pub initialized: bool,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
struct AppliedSnapshot {
    marker: marker::IpSetBackedMarkerSnapshot,
    policy_rules: Vec<DesiredRule>,
    policy_routes: Vec<DesiredRoute>,
    dst_routes: Option<dst_routes::DstRoutes>,
    iptables_rules: Vec<StoredRule>,
    entry_count: usize,
    userspace_wg_mangle_skipped: bool,
}

#[derive(Debug, Clone, Copy)]
enum SettingsApply {
    None,
    SaveInitialized,
    SeedIfAbsent,
}

enum ReloadRollback {
    Runtime(AppliedSnapshot),
    Db(Option<SplitTunnelSettingsRecord>),
}

#[cfg(test)]
struct ReloadDbLoadPause {
    entered: Notify,
    release: Notify,
}

#[cfg(test)]
impl ReloadDbLoadPause {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            entered: Notify::new(),
            release: Notify::new(),
        })
    }

    async fn wait_entered(&self) {
        self.entered.notified().await;
    }

    fn release(&self) {
        self.release.notify_one();
    }
}

/// Owns split reload rollback across runtime side effects and split-tunnel DB
/// rows. The candidate config is staged here and published only after runtime
/// and DB work commits.
///
/// `rt_tables` is ensured during snapshot acquisition before policy-route
/// listing. It is idempotent owner metadata rather than generation state; this
/// transaction restores the nsp rules/routes that depend on those names, but
/// does not remove the table-name file after it has been made available.
struct ReloadTransaction {
    driver: Arc<SplitDriver>,
    rollback: Vec<ReloadRollback>,
    armed: usize,
    committed: bool,
    pending_cfg: Option<SplitTunnelConfig>,
}

#[async_trait]
pub trait SplitDriverHandle: Send + Sync {
    fn status_snapshot(&self) -> SplitStatus;
    async fn apply_settings(self: Arc<Self>, cfg: SplitTunnelConfig) -> Result<()>;
    async fn reload_from_db(self: Arc<Self>) -> Result<()>;
    async fn refresh_now(&self) -> Result<SourceSnapshot>;
}

impl ReloadTransaction {
    async fn begin(driver: Arc<SplitDriver>) -> Result<Self> {
        let prior_db = load_settings_record_from_db(&driver.db).await?;
        driver.policy_mgr.ensure_rt_tables_file().await?;
        let prior_runtime = driver.capture_applied_snapshot().await?;

        Ok(Self {
            driver,
            rollback: vec![
                ReloadRollback::Runtime(prior_runtime),
                ReloadRollback::Db(prior_db),
            ],
            armed: 0,
            committed: false,
            pending_cfg: None,
        })
    }

    fn stage_config(&mut self, cfg: SplitTunnelConfig) {
        self.pending_cfg = Some(cfg);
    }

    #[cfg(test)]
    fn stage_config_result(&mut self, cfg: Result<SplitTunnelConfig>) -> Result<()> {
        self.stage_config(cfg?);
        Ok(())
    }

    async fn apply_enabled_runtime(
        &mut self,
        cfg: &SplitTunnelConfig,
        wg_interface: Option<&str>,
        desired_rules: &[DesiredRule],
        desired_routes: &[DesiredRoute],
    ) -> Result<()> {
        self.armed = self.armed.max(1);
        self.driver
            .apply_enabled_config_once_locked(cfg, wg_interface, desired_rules, desired_routes)
            .await
    }

    async fn apply_disabled_runtime(&mut self, cfg: &SplitTunnelConfig) -> Result<()> {
        self.armed = self.armed.max(1);
        IpSetBackedMarker::configure(
            &self.driver.marker_state,
            cfg.mark_cn,
            cfg.mark_default,
            cfg.mark_udp_relay,
            cfg.enabled,
            cfg.mark_outbound_proxies,
        )?;
        self.driver.remove_runtime_state_once_locked().await
    }

    async fn apply_db(&mut self, settings: SettingsApply, cfg: &SplitTunnelConfig) -> Result<()> {
        let should_apply = match settings {
            SettingsApply::None => false,
            SettingsApply::SaveInitialized => true,
            SettingsApply::SeedIfAbsent => {
                matches!(self.rollback.get(1), Some(ReloadRollback::Db(None)))
            }
        };
        if !should_apply {
            return Ok(());
        }

        self.armed = self.armed.max(2);
        match settings {
            SettingsApply::SaveInitialized => save_settings_to_db(&self.driver.db, cfg).await?,
            SettingsApply::SeedIfAbsent => persist_settings(&self.driver.db, cfg, false).await?,
            SettingsApply::None => {}
        }
        Ok(())
    }

    async fn rollback_after_error(&mut self, err: &SplitError) {
        if let Err(rollback_err) = self.rollback_now().await {
            tracing::error!(
                target: "nsp::split::driver",
                error = %err,
                rollback_error = %rollback_err,
                "split reload failed and transaction rollback also failed"
            );
        }
    }

    async fn rollback_now(&mut self) -> Result<()> {
        let result =
            run_reload_rollback(self.driver.as_ref(), &mut self.rollback, self.armed).await;
        self.armed = 0;
        self.committed = true;
        result
    }

    fn commit(mut self) {
        if let Some(cfg) = self.pending_cfg.take() {
            self.driver.replace_cfg(cfg);
        }
        self.armed = 0;
        self.committed = true;
    }
}

impl Drop for ReloadTransaction {
    fn drop(&mut self) {
        if self.committed || self.armed == 0 {
            return;
        }

        let driver = self.driver.clone();
        let mut rollback = mem::take(&mut self.rollback);
        let armed = self.armed;
        self.armed = 0;
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            tracing::error!(
                target: "nsp::split::driver",
                "split reload transaction dropped without a tokio runtime for rollback"
            );
            return;
        };
        let task = handle.spawn(async move {
            if let Err(err) = run_reload_rollback(driver.as_ref(), &mut rollback, armed).await {
                tracing::error!(
                    target: "nsp::split::driver",
                    error = %err,
                    "split reload transaction drop rollback failed"
                );
            }
        });
        mem::drop(task);
    }
}

impl SplitDriver {
    pub fn new(
        cfg: SplitTunnelConfig,
        iptables: Arc<dyn IptablesManager>,
        db: nsp_db::Pool,
        wireguard_wan_interface: Option<String>,
        cache_path: PathBuf,
    ) -> Self {
        let (marker, marker_state) = IpSetBackedMarker::new(cfg.mark_cn, cfg.mark_default);
        Self {
            cfg: RwLock::new(cfg),
            ipset_mgr: Arc::new(ipset::ShellIpSetManager::new()),
            policy_mgr: Arc::new(policy::ShellPolicyManager::new()),
            dst_route_mgr: Arc::new(dst_routes::ShellDstRouteManager::new()),
            dst_routes: Mutex::new(None),
            iptables,
            source: Arc::new(source::DefaultSourceFetcher::with_marker(marker.clone())),
            cache_path,
            load_start_cache: AtomicBool::new(false),
            refresh_pending: AtomicBool::new(false),
            marker,
            marker_state,
            db,
            apply_lock: Arc::new(Mutex::new(())),
            refresh_task: Mutex::new(None),
            #[cfg(test)]
            refresh_task_period: RwLock::new(None),
            #[cfg(test)]
            refresh_task_starts: AtomicUsize::new(0),
            #[cfg(test)]
            refresh_task_abort_requests: AtomicUsize::new(0),
            #[cfg(test)]
            reload_db_load_pause: RwLock::new(None),
            cancel: CancellationToken::new(),
            entry_count: AtomicUsize::new(0),
            userspace_wg_mangle_skipped: AtomicBool::new(false),
            wg_interface: RwLock::new(None),
            wireguard_wan_interface: normalize_optional_interface(
                wireguard_wan_interface.as_deref(),
            ),
            is_kernel_wg_backend: AtomicBool::new(true),
            #[cfg(test)]
            rollback_trace: None,
        }
    }

    /// Production marker handle for ss-driver and proxy-driver.
    pub fn marker_handle(&self) -> Arc<dyn marker::SplitMarker> {
        self.marker.clone()
    }

    pub fn status_snapshot(&self) -> SplitStatus {
        SplitStatus {
            config: self.cfg_snapshot(),
            entries_count: self.entry_count.load(Ordering::Acquire) as u64,
            userspace_wg_mangle_skipped: self.userspace_wg_mangle_skipped.load(Ordering::Acquire),
        }
    }

    /// Restore routes dropped by the kernel when an egress link disappeared.
    pub async fn reapply_routes(&self) -> Result<()> {
        let _guard = self.apply_lock.lock().await;
        let cfg = self.cfg_snapshot();
        if !cfg.enabled || self.cancel.is_cancelled() {
            return Ok(());
        }
        let routes = desired_routes(&cfg, self.wireguard_wan_interface.as_deref())?;
        policy::reconcile(self.policy_mgr.as_ref(), &desired_rules(&cfg), &routes).await?;
        Ok(())
    }

    /// Start assuming the kernel WireGuard backend. Tests and callers that
    /// know the WG backend can use `start_with_kernel_wg_backend`.
    pub async fn start(self: &Arc<Self>, wg_interface: &str) -> Result<()> {
        self.start_with_kernel_wg_backend(wg_interface, true).await
    }

    /// Start the split-tunnel runtime. When WG is userspace, only WG-ingress
    /// mangle installation is skipped; ipset, policy routing, and marker
    /// refresh still run.
    pub async fn start_with_kernel_wg_backend(
        self: &Arc<Self>,
        wg_interface: &str,
        is_kernel_wg_backend: bool,
    ) -> Result<()> {
        self.set_wg_runtime(wg_interface, is_kernel_wg_backend);

        let cfg = self.cfg_snapshot();
        if !cfg.enabled {
            return Ok(());
        }

        {
            let _guard = self.apply_lock.lock().await;
            self.load_start_cache.store(true, Ordering::Release);
            self.apply_config_locked(&cfg, Some(wg_interface), SettingsApply::SeedIfAbsent)
                .await?;
        }

        if !is_kernel_wg_backend {
            tracing::warn!(
                target: "nsp::split::driver",
                "userspace WireGuard backend selected; skipping split-driver WG mangle install"
            );
        }

        self.ensure_refresh_task().await;
        Ok(())
    }

    /// Start policy routing and proxy marking without server-side WireGuard.
    pub async fn start_without_wireguard(self: &Arc<Self>) -> Result<()> {
        let cfg = self.cfg_snapshot();
        if !cfg.enabled {
            return Ok(());
        }
        {
            let _guard = self.apply_lock.lock().await;
            self.load_start_cache.store(true, Ordering::Release);
            self.apply_config_locked(&cfg, None, SettingsApply::SeedIfAbsent)
                .await?;
        }
        self.ensure_refresh_task().await;
        Ok(())
    }

    /// Stop the background task and remove split-driver-owned kernel state.
    pub async fn stop(&self) -> Result<()> {
        self.cancel.cancel();
        if let Some(task) = self.refresh_task.lock().await.take() {
            task.abort();
            let _ = task.await;
        }

        let cfg = self.cfg_snapshot();
        if !cfg.enabled {
            IpSetBackedMarker::clear(&self.marker_state);
            self.entry_count.store(0, Ordering::Release);
            self.userspace_wg_mangle_skipped
                .store(false, Ordering::Release);
            return Ok(());
        }

        let _guard = self.apply_lock.lock().await;
        let mut first_error = None;
        if let Err(err) = self
            .iptables
            .remove_by_source(IptablesSource::SplitDriver)
            .await
        {
            first_error.get_or_insert_with(|| err.into());
        }
        if let Err(err) = policy::reconcile(self.policy_mgr.as_ref(), &[], &[]).await {
            first_error.get_or_insert_with(|| err.into());
        }
        if let Err(err) = self.dst_route_mgr.rebuild(None).await {
            first_error.get_or_insert_with(|| err.into());
        } else {
            *self.dst_routes.lock().await = None;
        }
        if let Err(err) =
            destroy_ipset_if_present(self.ipset_mgr.as_ref(), ipset::PRIMARY_SET_NAME).await
        {
            first_error.get_or_insert(err);
        }
        let temp = format!("{}{}", ipset::PRIMARY_SET_NAME, ipset::TEMP_SET_SUFFIX);
        if let Err(err) = destroy_ipset_if_present(self.ipset_mgr.as_ref(), &temp).await {
            first_error.get_or_insert(err);
        }
        IpSetBackedMarker::clear(&self.marker_state);
        if let Some(err) = first_error {
            Err(err)
        } else {
            self.entry_count.store(0, Ordering::Release);
            self.userspace_wg_mangle_skipped
                .store(false, Ordering::Release);
            Ok(())
        }
    }

    /// Fetch the configured source, rebuild the kernel ipset, reload the
    /// marker state, and persist the refresh state row.
    pub async fn refresh_now(&self) -> Result<SourceSnapshot> {
        let _guard = self.apply_lock.lock().await;
        let cfg = self.cfg_snapshot();
        if !cfg.enabled {
            return Err(SplitError::Disabled);
        }
        self.refresh_now_locked(&cfg).await
    }

    pub async fn apply_settings(self: &Arc<Self>, cfg: SplitTunnelConfig) -> Result<()> {
        self.apply_settings_with_persistence(cfg, SettingsApply::SaveInitialized)
            .await
    }

    /// Apply a managed policy while its effective settings are committed by the caller.
    pub async fn apply_managed_settings(self: &Arc<Self>, cfg: SplitTunnelConfig) -> Result<()> {
        cfg.validate().map_err(SplitError::InvalidConfig)?;
        {
            let _guard = self.apply_lock.lock().await;
            if self.wg_interface_snapshot().is_none()
                && !self.cfg_snapshot().enabled
                && !cfg.enabled
            {
                IpSetBackedMarker::configure(
                    &self.marker_state,
                    cfg.mark_cn,
                    cfg.mark_default,
                    cfg.mark_udp_relay,
                    false,
                    cfg.mark_outbound_proxies,
                )?;
                self.replace_cfg(cfg);
                return Ok(());
            }
        }
        self.apply_settings_with_persistence(cfg, SettingsApply::None)
            .await
    }

    async fn apply_settings_with_persistence(
        self: &Arc<Self>,
        cfg: SplitTunnelConfig,
        persistence: SettingsApply,
    ) -> Result<()> {
        cfg.validate().map_err(SplitError::InvalidConfig)?;

        let apply_result = {
            let _guard = self.apply_lock.lock().await;
            let prior = self.cfg_snapshot();
            let interval_changed = prior.refresh_interval_secs != cfg.refresh_interval_secs;
            let was_enabled = prior.enabled;
            let wg_interface = self.wg_interface_snapshot();
            let apply_result = self
                .apply_config_locked(&cfg, wg_interface.as_deref(), persistence)
                .await;
            if apply_result.is_ok() {
                self.reconcile_refresh_task_after_apply(&cfg, interval_changed, was_enabled)
                    .await;
            }
            apply_result
        };

        if let Err(err) = apply_result {
            self.persist_reload_failure(&err).await;
            return Err(err);
        }

        Ok(())
    }

    pub async fn reload_from_db(self: &Arc<Self>) -> Result<()> {
        let apply_result = {
            let _guard = self.apply_lock.lock().await;
            let cfg = load_settings_from_db(&self.db).await?;
            #[cfg(test)]
            self.pause_after_reload_db_load().await;
            cfg.validate().map_err(SplitError::InvalidConfig)?;
            let prior = self.cfg_snapshot();
            let interval_changed = prior.refresh_interval_secs != cfg.refresh_interval_secs;
            let was_enabled = prior.enabled;
            let wg_interface = self.wg_interface_snapshot();
            let apply_result = self
                .apply_config_locked(&cfg, wg_interface.as_deref(), SettingsApply::None)
                .await;
            if apply_result.is_ok() {
                self.reconcile_refresh_task_after_apply(&cfg, interval_changed, was_enabled)
                    .await;
            }
            apply_result
        };

        if let Err(err) = apply_result {
            self.persist_reload_failure(&err).await;
            return Err(err);
        }

        Ok(())
    }

    async fn reconcile_refresh_task_after_apply(
        self: &Arc<Self>,
        cfg: &SplitTunnelConfig,
        interval_changed: bool,
        was_enabled: bool,
    ) {
        if cfg.enabled {
            if interval_changed || !was_enabled {
                self.abort_refresh_task().await;
            }
            self.ensure_refresh_task().await;
        } else {
            self.abort_refresh_task().await;
        }
    }

    #[cfg(test)]
    fn pause_next_reload_db_load(&self, pause: Arc<ReloadDbLoadPause>) {
        let mut guard = match self.reload_db_load_pause.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = Some(pause);
    }

    #[cfg(test)]
    async fn pause_after_reload_db_load(&self) {
        let pause = {
            let mut guard = match self.reload_db_load_pause.write() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.take()
        };
        if let Some(pause) = pause {
            pause.entered.notify_one();
            pause.release.notified().await;
        }
    }

    pub async fn hydrate_from_db(&self) -> Result<bool> {
        let Some(record) = load_settings_record_from_db(&self.db).await? else {
            return Ok(false);
        };
        record
            .config
            .validate()
            .map_err(SplitError::InvalidConfig)?;
        self.replace_cfg(record.config.clone());
        IpSetBackedMarker::configure(
            &self.marker_state,
            record.config.mark_cn,
            record.config.mark_default,
            record.config.mark_udp_relay,
            false,
            record.config.mark_outbound_proxies,
        )?;
        Ok(true)
    }

    async fn refresh_now_locked(&self, cfg: &SplitTunnelConfig) -> Result<SourceSnapshot> {
        IpSetBackedMarker::configure(
            &self.marker_state,
            cfg.mark_cn,
            cfg.mark_default,
            cfg.mark_udp_relay,
            cfg.enabled,
            cfg.mark_outbound_proxies,
        )?;
        let snapshot = self.source.fetch(&source_from_config(&cfg.source)).await?;
        source::write_cache(&self.cache_path, &snapshot).await?;
        let prior = self.capture_applied_snapshot().await?;
        let result = async {
            self.apply_snapshot_locked(cfg, &snapshot).await?;
            persist_state(&self.db, Some(&snapshot), false, None).await
        }
        .await;
        if let Err(err) = result {
            if let Err(restore_err) = self.restore_applied_snapshot(prior).await {
                tracing::error!(error = %restore_err, "failed to restore split set after refresh failure");
            }
            return Err(err);
        }
        Ok(snapshot)
    }

    async fn apply_snapshot_locked(
        &self,
        cfg: &SplitTunnelConfig,
        snapshot: &SourceSnapshot,
    ) -> Result<()> {
        self.ipset_mgr
            .create(ipset::PRIMARY_SET_NAME, &IpSetCreateOpts::default())
            .await?;
        ipset::rebuild_atomic(
            self.ipset_mgr.as_ref(),
            ipset::PRIMARY_SET_NAME,
            &snapshot.cidrs,
            &IpSetCreateOpts::default(),
        )
        .await?;
        let routes = dst_routes::DstRoutes {
            cidrs: snapshot.cidrs.clone(),
            dev: cfg.interface_cn.trim().to_owned(),
            gateway: route_gateway_for_dev(&read_main_default_routes(), cfg.interface_cn.trim()),
        };
        self.dst_route_mgr.rebuild(Some(&routes)).await?;
        *self.dst_routes.lock().await = Some(routes);
        IpSetBackedMarker::reload_prechecked(
            &self.marker_state,
            &snapshot.cidrs,
            cfg.mark_cn,
            cfg.mark_default,
            cfg.mark_udp_relay,
            cfg.enabled,
            cfg.mark_outbound_proxies,
        );
        self.entry_count
            .store(snapshot.cidrs.len(), Ordering::Release);
        Ok(())
    }

    async fn ensure_refresh_task(self: &Arc<Self>) {
        let mut guard = self.refresh_task.lock().await;
        if guard.as_ref().is_some_and(|task| !task.is_finished()) {
            return;
        }
        #[cfg(test)]
        {
            let period = configured_refresh_period(self);
            *self.refresh_task_period.write().unwrap() = Some(period);
            self.refresh_task_starts.fetch_add(1, Ordering::SeqCst);
        }
        *guard = Some(spawn_refresh_task(self.clone()));
    }

    async fn abort_refresh_task(&self) {
        #[cfg(test)]
        {
            self.refresh_task_abort_requests
                .fetch_add(1, Ordering::SeqCst);
            *self.refresh_task_period.write().unwrap() = None;
        }
        if let Some(task) = self.refresh_task.lock().await.take() {
            task.abort();
            let _ = task.await;
        }
    }

    async fn refresh_now_for_task(&self) -> Result<SourceSnapshot> {
        let _guard = self.apply_lock.lock().await;
        let cfg = self.cfg_snapshot();
        let result = if cfg.enabled {
            self.refresh_now_locked(&cfg).await
        } else {
            Err(SplitError::Disabled)
        };

        if let Err(err) = &result {
            let reason = err.to_string();
            if let Err(state_err) = persist_degraded_state(&self.db, &reason).await {
                tracing::warn!(
                    target: "nsp::split::driver",
                    error = %state_err,
                    "failed to persist split degraded state"
                );
            }
        }

        result
    }

    async fn apply_config_locked(
        self: &Arc<Self>,
        cfg: &SplitTunnelConfig,
        wg_interface: Option<&str>,
        settings: SettingsApply,
    ) -> Result<()> {
        let (desired_rules, desired_routes) = if cfg.enabled {
            (
                desired_rules(cfg),
                desired_routes(cfg, self.wireguard_wan_interface.as_deref())?,
            )
        } else {
            (Vec::new(), Vec::new())
        };
        let mut tx = ReloadTransaction::begin(self.clone()).await?;
        tx.stage_config(cfg.clone());

        let runtime_result = if cfg.enabled {
            tx.apply_enabled_runtime(cfg, wg_interface, &desired_rules, &desired_routes)
                .await
        } else {
            tx.apply_disabled_runtime(cfg).await
        };
        if let Err(err) = runtime_result {
            tx.rollback_after_error(&err).await;
            return Err(err);
        }

        if let Err(err) = tx.apply_db(settings, cfg).await {
            tx.rollback_after_error(&err).await;
            return Err(err);
        }

        tx.commit();
        Ok(())
    }

    async fn apply_enabled_config_once_locked(
        &self,
        cfg: &SplitTunnelConfig,
        wg_interface: Option<&str>,
        desired_rules: &[DesiredRule],
        desired_routes: &[DesiredRoute],
    ) -> Result<()> {
        persist_rules(&self.db, desired_rules, desired_routes).await?;
        self.policy_mgr.ensure_rt_tables_file().await?;
        policy::reconcile(self.policy_mgr.as_ref(), desired_rules, desired_routes).await?;
        let cached = if self.load_start_cache.swap(false, Ordering::AcqRel) {
            match source::read_cache(&self.cache_path).await {
                Ok(snapshot) => Some(snapshot),
                Err(source::SourceError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
                    None
                }
                Err(err) => {
                    tracing::warn!(path = %self.cache_path.display(), error = %err, "ignoring invalid split cache");
                    None
                }
            }
        } else {
            None
        };
        if let Some(snapshot) = cached {
            IpSetBackedMarker::probe_configured(
                &self.marker_state,
                cfg.mark_udp_relay,
                cfg.enabled,
                cfg.mark_outbound_proxies,
            )?;
            self.apply_snapshot_locked(cfg, &snapshot).await?;
            persist_state(
                &self.db,
                Some(&snapshot),
                true,
                Some("cached set awaiting source refresh"),
            )
            .await?;
            self.refresh_pending.store(true, Ordering::Release);
        } else {
            self.refresh_now_locked(cfg).await?;
        }

        self.iptables
            .remove_by_source(IptablesSource::SplitDriver)
            .await?;
        if let Some(wg_interface) =
            wg_interface.filter(|_| self.is_kernel_wg_backend.load(Ordering::Acquire))
        {
            let rules = mangle::build_wg_mangle_rules(&MangleInputs {
                wg_interface,
                ipset_name: ipset::PRIMARY_SET_NAME,
                mark_cn: cfg.mark_cn,
                mark_default: cfg.mark_default,
            });
            self.iptables
                .register(
                    IptablesSource::SplitDriver,
                    rules,
                    RegisterOptions::default(),
                )
                .await?;
            self.userspace_wg_mangle_skipped
                .store(false, Ordering::Release);
        } else {
            self.userspace_wg_mangle_skipped
                .store(true, Ordering::Release);
        }
        Ok(())
    }

    async fn remove_runtime_state_once_locked(&self) -> Result<()> {
        let mut first_error = None;
        if let Err(err) = self
            .iptables
            .remove_by_source(IptablesSource::SplitDriver)
            .await
        {
            first_error.get_or_insert_with(|| err.into());
        }
        if let Err(err) = policy::reconcile(self.policy_mgr.as_ref(), &[], &[]).await {
            first_error.get_or_insert_with(|| err.into());
        }
        if let Err(err) = self.dst_route_mgr.rebuild(None).await {
            first_error.get_or_insert_with(|| err.into());
        } else {
            *self.dst_routes.lock().await = None;
        }
        if let Err(err) =
            destroy_ipset_if_present(self.ipset_mgr.as_ref(), ipset::PRIMARY_SET_NAME).await
        {
            first_error.get_or_insert(err);
        }
        let temp = format!("{}{}", ipset::PRIMARY_SET_NAME, ipset::TEMP_SET_SUFFIX);
        if let Err(err) = destroy_ipset_if_present(self.ipset_mgr.as_ref(), &temp).await {
            first_error.get_or_insert(err);
        }
        IpSetBackedMarker::clear(&self.marker_state);
        self.entry_count.store(0, Ordering::Release);
        self.userspace_wg_mangle_skipped
            .store(false, Ordering::Release);
        if let Some(err) = first_error {
            Err(err)
        } else {
            Ok(())
        }
    }

    async fn persist_reload_failure(&self, err: &SplitError) {
        let reason = err.to_string();
        if let Err(state_err) = persist_degraded_state(&self.db, &reason).await {
            tracing::warn!(
                target: "nsp::split::driver",
                error = %state_err,
                "failed to persist split degraded state after reload failure"
            );
        }
    }

    async fn capture_applied_snapshot(&self) -> Result<AppliedSnapshot> {
        Ok(AppliedSnapshot {
            marker: IpSetBackedMarker::snapshot(&self.marker_state),
            policy_rules: self.policy_mgr.list_nsp_rules().await?,
            policy_routes: self.policy_mgr.list_nsp_routes().await?,
            dst_routes: self.dst_routes.lock().await.clone(),
            iptables_rules: self
                .iptables
                .list(ListFilter {
                    source: Some(IptablesSource::SplitDriver),
                })
                .await?,
            entry_count: self.entry_count.load(Ordering::Acquire),
            userspace_wg_mangle_skipped: self.userspace_wg_mangle_skipped.load(Ordering::Acquire),
        })
    }

    async fn restore_applied_snapshot(&self, snapshot: AppliedSnapshot) -> Result<()> {
        let mut first_error = None;
        if let Err(err) = self.restore_iptables_rules(&snapshot.iptables_rules).await {
            first_error.get_or_insert(err);
        }
        if let Err(err) = self
            .dst_route_mgr
            .rebuild(snapshot.dst_routes.as_ref())
            .await
        {
            first_error.get_or_insert_with(|| err.into());
        } else {
            *self.dst_routes.lock().await = snapshot.dst_routes.clone();
        }
        if let Err(err) = self.restore_marker_ipset(&snapshot).await {
            first_error.get_or_insert(err);
        }
        if let Err(err) = policy::reconcile(
            self.policy_mgr.as_ref(),
            &snapshot.policy_rules,
            &snapshot.policy_routes,
        )
        .await
        {
            first_error.get_or_insert_with(|| err.into());
        }
        if let Some(err) = first_error {
            Err(err)
        } else {
            Ok(())
        }
    }

    async fn restore_iptables_rules(&self, rules: &[StoredRule]) -> Result<()> {
        self.iptables
            .remove_by_source(IptablesSource::SplitDriver)
            .await?;
        if rules.is_empty() {
            return Ok(());
        }
        let specs = rules
            .iter()
            .map(|rule| RuleSpec {
                table: rule.table.clone(),
                chain: rule.chain.clone(),
                spec: rule.spec.clone(),
                comment: rule.comment.clone(),
                priority: rule.priority,
            })
            .collect();
        self.iptables
            .register(
                IptablesSource::SplitDriver,
                specs,
                RegisterOptions::default(),
            )
            .await?;
        Ok(())
    }

    async fn restore_marker_ipset(&self, snapshot: &AppliedSnapshot) -> Result<()> {
        let mut first_error = None;
        if snapshot.marker.enabled {
            if let Err(err) = self
                .ipset_mgr
                .create(ipset::PRIMARY_SET_NAME, &IpSetCreateOpts::default())
                .await
            {
                first_error.get_or_insert_with(|| err.into());
            } else if let Err(err) = ipset::rebuild_atomic(
                self.ipset_mgr.as_ref(),
                ipset::PRIMARY_SET_NAME,
                &snapshot.marker.cidrs,
                &IpSetCreateOpts::default(),
            )
            .await
            {
                first_error.get_or_insert(err.into());
            }
        } else {
            if let Err(err) =
                destroy_ipset_if_present(self.ipset_mgr.as_ref(), ipset::PRIMARY_SET_NAME).await
            {
                first_error.get_or_insert(err);
            }
            let temp = format!("{}{}", ipset::PRIMARY_SET_NAME, ipset::TEMP_SET_SUFFIX);
            if let Err(err) = destroy_ipset_if_present(self.ipset_mgr.as_ref(), &temp).await {
                first_error.get_or_insert(err);
            }
        }
        IpSetBackedMarker::restore(&self.marker_state, &snapshot.marker);
        self.entry_count
            .store(snapshot.entry_count, Ordering::Release);
        self.userspace_wg_mangle_skipped
            .store(snapshot.userspace_wg_mangle_skipped, Ordering::Release);
        if let Some(err) = first_error {
            Err(err)
        } else {
            Ok(())
        }
    }

    fn set_wg_runtime(&self, wg_interface: &str, is_kernel_wg_backend: bool) {
        let mut guard = match self.wg_interface.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = Some(wg_interface.to_owned());
        self.is_kernel_wg_backend
            .store(is_kernel_wg_backend, Ordering::Release);
    }

    fn wg_interface_snapshot(&self) -> Option<String> {
        match self.wg_interface.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn cfg_snapshot(&self) -> SplitTunnelConfig {
        match self.cfg.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn replace_cfg(&self, cfg: SplitTunnelConfig) {
        let mut guard = match self.cfg.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = cfg;
    }

    #[cfg(test)]
    fn record_rollback_layer(&self, layer: &'static str) {
        if let Some(trace) = &self.rollback_trace {
            trace.lock().unwrap().push(layer);
        }
    }
}

#[async_trait]
impl SplitDriverHandle for SplitDriver {
    fn status_snapshot(&self) -> SplitStatus {
        SplitDriver::status_snapshot(self)
    }

    async fn apply_settings(self: Arc<Self>, cfg: SplitTunnelConfig) -> Result<()> {
        SplitDriver::apply_settings(&self, cfg).await
    }

    async fn reload_from_db(self: Arc<Self>) -> Result<()> {
        SplitDriver::reload_from_db(&self).await
    }

    async fn refresh_now(&self) -> Result<SourceSnapshot> {
        SplitDriver::refresh_now(self).await
    }
}

async fn run_reload_rollback(
    driver: &SplitDriver,
    rollback: &mut Vec<ReloadRollback>,
    mut armed: usize,
) -> Result<()> {
    let mut first_error = None;
    while armed > 0 {
        armed -= 1;
        let step = rollback.remove(armed);
        match step {
            ReloadRollback::Runtime(snapshot) => {
                #[cfg(test)]
                driver.record_rollback_layer("runtime");
                if let Err(err) = driver.restore_applied_snapshot(snapshot).await {
                    first_error.get_or_insert(err);
                }
            }
            ReloadRollback::Db(snapshot) => {
                #[cfg(test)]
                driver.record_rollback_layer("db");
                if let Err(err) = restore_settings_record_to_db(&driver.db, snapshot.as_ref()).await
                {
                    first_error.get_or_insert(err);
                }
            }
        }
    }

    if let Some(err) = first_error {
        Err(err)
    } else {
        Ok(())
    }
}

fn configured_refresh_period(driver: &SplitDriver) -> Duration {
    Duration::from_secs(driver.cfg_snapshot().refresh_interval_secs.max(1))
}

fn spawn_refresh_task(driver: Arc<SplitDriver>) -> JoinHandle<()> {
    let period = configured_refresh_period(&driver);
    spawn_refresh_task_with_period(driver, period)
}

fn spawn_refresh_task_with_period(driver: Arc<SplitDriver>, period: Duration) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut delay = if driver.refresh_pending.swap(false, Ordering::AcqRel) {
            Duration::ZERO
        } else {
            period
        };
        loop {
            #[cfg(test)]
            {
                *driver.refresh_task_period.write().unwrap() = Some(delay);
            }
            tokio::select! {
                _ = driver.cancel.cancelled() => break,
                _ = tokio::time::sleep(delay) => {
                    if driver.cancel.is_cancelled() {
                        break;
                    }
                    delay = match driver.refresh_now_for_task().await {
                        Ok(_) => period,
                        Err(err) => {
                            tracing::warn!(
                                target: "nsp::split::driver",
                                error = %err,
                                "split source refresh failed"
                            );
                            Duration::from_secs(300)
                        }
                    };
                }
            }
        }
    })
}

fn source_from_config(source: &SplitTunnelSource) -> source::Source {
    match source {
        SplitTunnelSource::Auto => source::Source::ApnicLatest,
        SplitTunnelSource::File(path) => source::Source::File(path.clone()),
    }
}

fn desired_rules(cfg: &SplitTunnelConfig) -> Vec<DesiredRule> {
    vec![
        DesiredRule {
            priority: policy::RULE_PRIORITY_BAND_MIN,
            fwmark: cfg.mark_cn,
            fwmark_mask: u32::MAX,
            table: policy::TABLE_NSP_CN,
        },
        DesiredRule {
            priority: policy::RULE_PRIORITY_BAND_MIN + 1,
            fwmark: cfg.mark_default,
            fwmark_mask: u32::MAX,
            table: policy::TABLE_NSP_DEFAULT,
        },
        DesiredRule {
            priority: policy::RULE_PRIORITY_BAND_MIN + 2,
            fwmark: cfg.mark_udp_relay,
            fwmark_mask: u32::MAX,
            table: policy::TABLE_NSP_CN_DST,
        },
        DesiredRule {
            priority: policy::RULE_PRIORITY_BAND_MIN + 3,
            fwmark: cfg.mark_udp_relay,
            fwmark_mask: u32::MAX,
            table: policy::TABLE_NSP_DEFAULT,
        },
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MainDefaultRoute {
    interface: String,
    gateway: Option<IpAddr>,
}

fn desired_routes(
    cfg: &SplitTunnelConfig,
    wireguard_wan_interface: Option<&str>,
) -> Result<Vec<DesiredRoute>> {
    let main_defaults = read_main_default_routes();
    desired_routes_with_main_defaults(cfg, wireguard_wan_interface, &main_defaults)
}

fn desired_routes_with_main_defaults(
    cfg: &SplitTunnelConfig,
    wireguard_wan_interface: Option<&str>,
    main_defaults: &[MainDefaultRoute],
) -> Result<Vec<DesiredRoute>> {
    let cn_dev = trimmed_non_empty(&cfg.interface_cn, "split_tunnel.interface_cn")?;
    let default_dev =
        resolve_interface_default(cfg, wireguard_wan_interface, main_defaults, &cn_dev);
    let cn_gateway = route_gateway_for_dev(main_defaults, &cn_dev);
    let default_gateway = route_gateway_for_dev(main_defaults, &default_dev);
    log_missing_route_gateway(policy::TABLE_NSP_CN, &cn_dev, cn_gateway);
    log_missing_route_gateway(policy::TABLE_NSP_DEFAULT, &default_dev, default_gateway);

    Ok(vec![
        DesiredRoute {
            table: policy::TABLE_NSP_CN,
            kind: None,
            metric: None,
            dst: "default".to_owned(),
            gateway: cn_gateway,
            dev: cn_dev,
        },
        DesiredRoute {
            table: policy::TABLE_NSP_DEFAULT,
            kind: None,
            metric: None,
            dst: "default".to_owned(),
            gateway: default_gateway,
            dev: default_dev,
        },
        unreachable_default(policy::TABLE_NSP_CN),
        unreachable_default(policy::TABLE_NSP_DEFAULT),
    ])
}

fn unreachable_default(table: &'static str) -> DesiredRoute {
    DesiredRoute {
        table,
        kind: Some("unreachable".into()),
        dst: "default".into(),
        gateway: None,
        dev: String::new(),
        metric: Some(u32::MAX),
    }
}

fn resolve_interface_default(
    cfg: &SplitTunnelConfig,
    wireguard_wan_interface: Option<&str>,
    main_defaults: &[MainDefaultRoute],
    cn_dev: &str,
) -> String {
    // Default egress interface priority is deterministic:
    // 1. explicit split_tunnel.interface_default
    // 2. wireguard.wan_interface
    // 3. /proc/net/route default-route auto-detect
    normalize_optional_interface(Some(&cfg.interface_default))
        .or_else(|| normalize_optional_interface(wireguard_wan_interface))
        .or_else(|| main_defaults.first().map(|route| route.interface.clone()))
        .unwrap_or_else(|| cn_dev.to_owned())
}

fn route_gateway_for_dev(main_defaults: &[MainDefaultRoute], dev: &str) -> Option<IpAddr> {
    main_defaults
        .iter()
        .find(|route| route.interface == dev && route.gateway.is_some())
        .and_then(|route| route.gateway)
}

fn log_missing_route_gateway(table: &str, dev: &str, gateway: Option<IpAddr>) {
    if gateway.is_none() {
        tracing::debug!(
            target: "nsp::split::driver",
            table,
            dev,
            "main-table default route gateway not found; installing direct default route"
        );
    }
}

fn trimmed_non_empty(value: &str, name: &str) -> Result<String> {
    let value = value.trim();
    if value.is_empty() {
        Err(SplitError::InvalidConfig(format!("{name} is required")))
    } else {
        Ok(value.to_owned())
    }
}

fn normalize_optional_interface(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

fn read_main_default_routes() -> Vec<MainDefaultRoute> {
    std::fs::read_to_string("/proc/net/route")
        .map(|content| parse_main_default_routes(&content))
        .unwrap_or_default()
}

fn parse_main_default_routes(content: &str) -> Vec<MainDefaultRoute> {
    content
        .lines()
        .skip(1)
        .filter_map(parse_proc_net_route_line)
        .collect()
}

fn parse_proc_net_route_line(line: &str) -> Option<MainDefaultRoute> {
    const RTF_GATEWAY: u32 = 0x2;

    let mut fields = line.split_whitespace();
    let interface = fields.next()?;
    let destination = fields.next()?;
    let gateway_hex = fields.next()?;
    let flags = fields
        .next()
        .and_then(|value| u32::from_str_radix(value, 16).ok())
        .unwrap_or_default();

    if destination != "00000000" {
        return None;
    }

    let gateway = parse_proc_net_route_ipv4(gateway_hex)
        .filter(|gateway| !gateway.is_unspecified() && flags & RTF_GATEWAY != 0)
        .map(IpAddr::V4);

    Some(MainDefaultRoute {
        interface: interface.to_owned(),
        gateway,
    })
}

fn parse_proc_net_route_ipv4(value: &str) -> Option<Ipv4Addr> {
    let raw = u32::from_str_radix(value, 16).ok()?;
    Some(Ipv4Addr::from(raw.to_le_bytes()))
}

async fn destroy_ipset_if_present(mgr: &dyn ipset::IpSetManager, name: &str) -> Result<()> {
    match mgr.destroy(name).await {
        // With no executable there are no split sets to remove. Creation still fails.
        Ok(()) | Err(ipset::IpSetError::NotFound { .. } | ipset::IpSetError::NotInstalled) => {
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

pub async fn load_settings_from_db(db: &nsp_db::Pool) -> Result<SplitTunnelConfig> {
    Ok(load_settings_record_from_db(db)
        .await?
        .map(|record| record.config)
        .unwrap_or_default())
}

pub async fn load_effective_settings_from_db(
    db: &nsp_db::Pool,
    fallback: &SplitTunnelConfig,
) -> Result<SplitTunnelConfig> {
    Ok(load_settings_record_from_db(db)
        .await?
        .map(|record| record.config)
        .unwrap_or_else(|| fallback.clone()))
}

pub async fn load_settings_record_from_db(
    db: &nsp_db::Pool,
) -> Result<Option<SplitTunnelSettingsRecord>> {
    let row = sqlx::query_as::<
        _,
        (
            i64,
            String,
            String,
            String,
            Option<String>,
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
        ),
    >(
        r"
        SELECT
            enabled, interface_cn, interface_default, source_kind, source_value,
            refresh_interval_secs, mark_outbound_proxies, mark_cn, mark_default, mark_udp_relay,
            initialized, updated_at
        FROM split_tunnel_settings
        WHERE id = 1
        ",
    )
    .fetch_optional(db)
    .await?;

    let Some((
        enabled,
        interface_cn,
        interface_default,
        source_kind,
        source_value,
        refresh_interval_secs,
        mark_outbound_proxies,
        mark_cn,
        mark_default,
        mark_udp_relay,
        initialized,
        updated_at,
    )) = row
    else {
        return Ok(None);
    };

    let record = SplitTunnelSettingsRecord {
        config: SplitTunnelConfig {
            enabled: enabled != 0,
            interface_cn,
            interface_default,
            source: split_source_from_columns(&source_kind, source_value)?,
            refresh_interval_secs: refresh_interval_secs.try_into().map_err(|_| {
                SplitError::InvalidConfig("split_tunnel.refresh_interval_secs overflow".to_owned())
            })?,
            mark_outbound_proxies: mark_outbound_proxies != 0,
            mark_cn: mark_cn.try_into().map_err(|_| {
                SplitError::InvalidConfig("split_tunnel.mark_cn overflow".to_owned())
            })?,
            mark_default: mark_default.try_into().map_err(|_| {
                SplitError::InvalidConfig("split_tunnel.mark_default overflow".to_owned())
            })?,
            mark_udp_relay: mark_udp_relay.try_into().map_err(|_| {
                SplitError::InvalidConfig("split_tunnel.mark_udp_relay overflow".to_owned())
            })?,
        },
        initialized: initialized != 0,
        updated_at,
    };
    record
        .config
        .validate()
        .map_err(SplitError::InvalidConfig)?;
    Ok(Some(record))
}

pub async fn save_settings_to_db(db: &nsp_db::Pool, cfg: &SplitTunnelConfig) -> Result<()> {
    persist_settings(db, cfg, true).await
}

pub async fn restore_settings_record_to_db(
    db: &nsp_db::Pool,
    record: Option<&SplitTunnelSettingsRecord>,
) -> Result<()> {
    let Some(record) = record else {
        sqlx::query("DELETE FROM split_tunnel_settings WHERE id = 1")
            .execute(db)
            .await?;
        return Ok(());
    };
    persist_settings_at(db, &record.config, record.initialized, record.updated_at).await
}

fn split_source_from_columns(
    source_kind: &str,
    source_value: Option<String>,
) -> Result<SplitTunnelSource> {
    match source_kind {
        "auto" => Ok(SplitTunnelSource::Auto),
        "file" => {
            let path = source_value.ok_or_else(|| {
                SplitError::InvalidConfig(
                    "split_tunnel.source_value is required when source_kind is file".to_owned(),
                )
            })?;
            if path.trim().is_empty() {
                return Err(SplitError::InvalidConfig(
                    "split_tunnel.source file path must not be empty".to_owned(),
                ));
            }
            Ok(SplitTunnelSource::File(path.into()))
        }
        other => Err(SplitError::InvalidConfig(format!(
            "unsupported split_tunnel.source_kind `{other}`"
        ))),
    }
}

async fn persist_settings(
    db: &nsp_db::Pool,
    cfg: &SplitTunnelConfig,
    initialized: bool,
) -> Result<()> {
    persist_settings_at(db, cfg, initialized, epoch_seconds()).await
}

async fn persist_settings_at(
    db: &nsp_db::Pool,
    cfg: &SplitTunnelConfig,
    initialized: bool,
    updated_at: i64,
) -> Result<()> {
    let (source_kind, source_value) = source_columns(&cfg.source);
    sqlx::query(
        r"
        INSERT INTO split_tunnel_settings (
            id, enabled, interface_cn, interface_default, source_kind, source_value,
            refresh_interval_secs, mark_outbound_proxies, mark_cn, mark_default, mark_udp_relay,
            initialized, updated_at
        )
        VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            enabled = excluded.enabled,
            interface_cn = excluded.interface_cn,
            interface_default = excluded.interface_default,
            source_kind = excluded.source_kind,
            source_value = excluded.source_value,
            refresh_interval_secs = excluded.refresh_interval_secs,
            mark_outbound_proxies = excluded.mark_outbound_proxies,
            mark_cn = excluded.mark_cn,
            mark_default = excluded.mark_default,
            mark_udp_relay = excluded.mark_udp_relay,
            initialized = excluded.initialized,
            updated_at = excluded.updated_at
        ",
    )
    .bind(bool_i64(cfg.enabled))
    .bind(cfg.interface_cn.trim())
    .bind(cfg.interface_default.trim())
    .bind(source_kind)
    .bind(source_value)
    .bind(refresh_interval_secs_db_value(cfg.refresh_interval_secs)?)
    .bind(bool_i64(cfg.mark_outbound_proxies))
    .bind(cfg.mark_cn as i64)
    .bind(cfg.mark_default as i64)
    .bind(cfg.mark_udp_relay as i64)
    .bind(bool_i64(initialized))
    .bind(updated_at)
    .execute(db)
    .await?;
    Ok(())
}

fn refresh_interval_secs_db_value(value: u64) -> Result<i64> {
    value.try_into().map_err(|_| {
        SplitError::InvalidConfig("split_tunnel.refresh_interval_secs overflow".to_owned())
    })
}

fn source_columns(source: &SplitTunnelSource) -> (&'static str, Option<String>) {
    match source {
        SplitTunnelSource::Auto => ("auto", None),
        SplitTunnelSource::File(path) => ("file", Some(path.to_string_lossy().into_owned())),
    }
}

async fn persist_rules(
    db: &nsp_db::Pool,
    rules: &[DesiredRule],
    routes: &[DesiredRoute],
) -> Result<()> {
    let now = epoch_seconds();
    sqlx::query("DELETE FROM split_tunnel_rules")
        .execute(db)
        .await?;

    for rule in rules {
        sqlx::query(
            r"
            INSERT INTO split_tunnel_rules (
                id, kind, rule_priority, rule_fwmark, rule_table, created_at, updated_at
            )
            VALUES (?, 'rule', ?, ?, ?, ?, ?)
            ",
        )
        .bind(format!("rule-{}", rule.priority))
        .bind(rule.priority as i64)
        .bind(rule.fwmark as i64)
        .bind(rule.table)
        .bind(now)
        .bind(now)
        .execute(db)
        .await?;
    }

    // The fixed unreachable defaults are regenerated with every split config.
    for route in routes.iter().filter(|route| route.kind.is_none()) {
        sqlx::query(
            r"
            INSERT INTO split_tunnel_rules (
                id, kind, route_table, route_dst, route_gw, route_dev, created_at, updated_at
            )
            VALUES (?, 'route', ?, ?, ?, ?, ?, ?)
            ",
        )
        .bind(format!("route-{}-{}", route.table, route.dst))
        .bind(route.table)
        .bind(&route.dst)
        .bind(route.gateway.map(|addr| addr.to_string()))
        .bind(&route.dev)
        .bind(now)
        .bind(now)
        .execute(db)
        .await?;
    }

    Ok(())
}

async fn persist_state(
    db: &nsp_db::Pool,
    snapshot: Option<&SourceSnapshot>,
    degraded: bool,
    degraded_reason: Option<&str>,
) -> Result<()> {
    let now = epoch_seconds();
    let last_refresh_at = snapshot.map(|snapshot| snapshot.fetched_at);
    let content_hash = snapshot.map(|snapshot| snapshot.content_hash.as_str());
    sqlx::query(
        r"
        INSERT INTO split_tunnel_state (
            id, last_refresh_at, content_hash, degraded, degraded_reason, updated_at
        )
        VALUES (1, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            last_refresh_at = COALESCE(excluded.last_refresh_at, split_tunnel_state.last_refresh_at),
            content_hash = COALESCE(excluded.content_hash, split_tunnel_state.content_hash),
            degraded = excluded.degraded,
            degraded_reason = excluded.degraded_reason,
            updated_at = excluded.updated_at
        ",
    )
    .bind(last_refresh_at)
    .bind(content_hash)
    .bind(bool_i64(degraded))
    .bind(degraded_reason)
    .bind(now)
    .execute(db)
    .await?;
    Ok(())
}

async fn persist_degraded_state(db: &nsp_db::Pool, reason: &str) -> Result<()> {
    persist_state(db, None, true, Some(reason)).await
}

fn bool_i64(value: bool) -> i64 {
    i64::from(value)
}

fn epoch_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    mod executable_writer_lifetime {
        use std::{
            future::Future,
            io::{Read, Write},
            os::unix::{fs::PermissionsExt, process::CommandExt},
            task::Poll,
        };

        use crate::ipset::{IpSetError, IpSetManager, ShellIpSetManager, PRIMARY_SET_NAME};

        #[tokio::test]
        #[allow(unsafe_code)]
        async fn disabled_cleanup_waits_for_a_short_lived_inherited_ipset_writer() {
            let directory = tempfile::tempdir().unwrap();
            let executable = directory.path().join("ipset");
            let marker = directory.path().join("executed");
            let set = directory.path().join(PRIMARY_SET_NAME);
            let script = format!(
                "#!/bin/sh\nprintf 'owned-ipset-script\\n' >> '{}'\n/bin/rm -f -- '{}/'\"$2\"\n",
                marker.display(),
                directory.path().display()
            );
            std::fs::write(&executable, &script).unwrap();
            std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755)).unwrap();
            let manager = ShellIpSetManager::with_test_path(directory.path().to_owned());

            // Control: the real cleanup path executes this exact script and removes the set.
            std::fs::write(&set, "existing set").unwrap();
            super::destroy_ipset_if_present(&manager, PRIMARY_SET_NAME)
                .await
                .unwrap();
            assert!(!set.exists());
            assert_eq!(
                std::fs::read_to_string(&marker).unwrap(),
                "owned-ipset-script\n"
            );
            assert_eq!(std::fs::read_to_string(&executable).unwrap(), script);

            // Controls distinguish unrelated exec failures from an inherited writer.
            std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(
                manager.destroy(PRIMARY_SET_NAME).await,
                Err(IpSetError::Io(error)) if error.kind() == std::io::ErrorKind::PermissionDenied
            ));
            std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755)).unwrap();
            let parked = directory.path().join("parked");
            std::fs::rename(&executable, &parked).unwrap();
            assert!(matches!(
                manager.destroy(PRIMARY_SET_NAME).await,
                Err(IpSetError::NotInstalled)
            ));
            std::fs::rename(&parked, &executable).unwrap();
            std::fs::write(&marker, "").unwrap();
            std::fs::write(&set, "existing set").unwrap();

            let mut writer = std::fs::File::create(&executable).unwrap();
            let (mut parent, mut child) = std::os::unix::net::UnixStream::pair().unwrap();
            parent
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            child
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let fork = std::thread::spawn(move || {
                let mut command = std::process::Command::new("/bin/true");
                // SAFETY: the child only exchanges fixed bytes over an existing socket before exec.
                unsafe {
                    command.pre_exec(move || {
                        child.write_all(&[1])?;
                        child.read_exact(&mut [0])?;
                        Ok(())
                    });
                }
                command.status()
            });
            parent.read_exact(&mut [0]).unwrap();
            writer.write_all(script.as_bytes()).unwrap();
            writer
                .set_permissions(std::fs::Permissions::from_mode(0o755))
                .unwrap();
            drop(writer);
            let excluded = std::process::Command::new(&executable)
                .arg("destroy")
                .arg(PRIMARY_SET_NAME)
                .output();

            let mut cleanup = Box::pin(super::destroy_ipset_if_present(&manager, PRIMARY_SET_NAME));
            let first = std::future::poll_fn(|cx| Poll::Ready(cleanup.as_mut().poll(cx))).await;
            // Release and reap the child before any assertion on the tested failure.
            parent.write_all(&[1]).unwrap();
            assert!(fork.join().unwrap().unwrap().success());
            assert_eq!(excluded.unwrap_err().raw_os_error(), Some(26));
            let result = match first {
                Poll::Ready(result) => result,
                Poll::Pending => cleanup.await,
            };
            eprintln!("transient inherited writer: cleanup={result:?}");

            // The same artifact executes once the inherited descriptor closes.
            super::destroy_ipset_if_present(&manager, PRIMARY_SET_NAME)
                .await
                .unwrap();
            assert!(!set.exists());
            assert!(std::fs::read_to_string(&marker)
                .unwrap()
                .contains("owned-ipset-script\n"));
            assert_eq!(std::fs::read_to_string(&executable).unwrap(), script);
            assert!(
                result.is_ok(),
                "disabled cleanup must survive the inherited-writer interval: {result:?}"
            );
        }
    }
    use super::*;

    use std::{
        collections::HashSet,
        path::PathBuf,
        sync::{
            atomic::{AtomicU64, AtomicUsize, Ordering},
            Mutex as StdMutex,
        },
    };

    use async_trait::async_trait;
    use ipnetwork::Ipv4Network;
    use nsp_netctl::{ListFilter, NetctlError, Result as NetctlResult, RuleSpec, StoredRule};

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum IpSetCall {
        Create(String),
        AddBatch(String, usize),
        Swap(String, String),
        Destroy(String),
    }

    #[derive(Default)]
    struct MockIpSetManager {
        calls: StdMutex<Vec<IpSetCall>>,
    }

    impl MockIpSetManager {
        fn calls(&self) -> Vec<IpSetCall> {
            self.calls.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl ipset::IpSetManager for MockIpSetManager {
        async fn create(
            &self,
            name: &str,
            _opts: &IpSetCreateOpts,
        ) -> std::result::Result<(), ipset::IpSetError> {
            self.calls
                .lock()
                .unwrap()
                .push(IpSetCall::Create(name.to_owned()));
            Ok(())
        }

        async fn add_batch(
            &self,
            name: &str,
            cidrs: &[Ipv4Network],
        ) -> std::result::Result<(), ipset::IpSetError> {
            self.calls
                .lock()
                .unwrap()
                .push(IpSetCall::AddBatch(name.to_owned(), cidrs.len()));
            Ok(())
        }

        async fn swap(
            &self,
            name_a: &str,
            name_b: &str,
        ) -> std::result::Result<(), ipset::IpSetError> {
            self.calls
                .lock()
                .unwrap()
                .push(IpSetCall::Swap(name_a.to_owned(), name_b.to_owned()));
            Ok(())
        }

        async fn destroy(&self, name: &str) -> std::result::Result<(), ipset::IpSetError> {
            self.calls
                .lock()
                .unwrap()
                .push(IpSetCall::Destroy(name.to_owned()));
            Ok(())
        }

        async fn exists(&self, _name: &str) -> std::result::Result<bool, ipset::IpSetError> {
            Ok(false)
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum PolicyCall {
        EnsureRtTables,
        AddRule(u32),
        DelRule(u32),
        AddRoute(String),
        DelRoute(String),
    }

    #[derive(Default)]
    struct MockDstRouteManager {
        calls: StdMutex<Vec<Option<dst_routes::DstRoutes>>>,
    }

    #[async_trait]
    impl dst_routes::DstRouteManager for MockDstRouteManager {
        async fn rebuild(
            &self,
            routes: Option<&dst_routes::DstRoutes>,
        ) -> std::result::Result<(), policy::PolicyError> {
            self.calls.lock().unwrap().push(routes.cloned());
            Ok(())
        }
    }

    #[derive(Default)]
    struct MockPolicyManager {
        route_reader: Option<policy::ShellPolicyManager>,
        calls: StdMutex<Vec<PolicyCall>>,
        rules: StdMutex<Vec<DesiredRule>>,
        routes: StdMutex<Vec<DesiredRoute>>,
    }

    impl MockPolicyManager {
        fn calls(&self) -> Vec<PolicyCall> {
            self.calls.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl policy::PolicyManager for MockPolicyManager {
        async fn ensure_rt_tables_file(&self) -> std::result::Result<bool, policy::PolicyError> {
            self.calls.lock().unwrap().push(PolicyCall::EnsureRtTables);
            Ok(true)
        }

        async fn add_rule(
            &self,
            rule: DesiredRule,
        ) -> std::result::Result<(), policy::PolicyError> {
            self.calls
                .lock()
                .unwrap()
                .push(PolicyCall::AddRule(rule.fwmark));
            self.rules.lock().unwrap().push(rule);
            Ok(())
        }

        async fn del_rule(
            &self,
            rule: DesiredRule,
        ) -> std::result::Result<(), policy::PolicyError> {
            self.calls
                .lock()
                .unwrap()
                .push(PolicyCall::DelRule(rule.fwmark));
            self.rules.lock().unwrap().retain(|live| live != &rule);
            Ok(())
        }

        async fn list_nsp_rules(
            &self,
        ) -> std::result::Result<Vec<DesiredRule>, policy::PolicyError> {
            Ok(self.rules.lock().unwrap().clone())
        }

        async fn add_route(
            &self,
            route: DesiredRoute,
        ) -> std::result::Result<(), policy::PolicyError> {
            self.calls
                .lock()
                .unwrap()
                .push(PolicyCall::AddRoute(route.table.to_owned()));
            self.routes.lock().unwrap().push(route);
            Ok(())
        }

        async fn del_route(
            &self,
            route: DesiredRoute,
        ) -> std::result::Result<(), policy::PolicyError> {
            self.calls
                .lock()
                .unwrap()
                .push(PolicyCall::DelRoute(route.table.to_owned()));
            self.routes.lock().unwrap().retain(|live| live != &route);
            Ok(())
        }

        async fn list_nsp_routes(
            &self,
        ) -> std::result::Result<Vec<DesiredRoute>, policy::PolicyError> {
            if let Some(reader) = &self.route_reader {
                return policy::PolicyManager::list_nsp_routes(reader).await;
            }
            Ok(self.routes.lock().unwrap().clone())
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum IptablesCall {
        Register(IptablesSource, usize),
        Remove(IptablesSource),
    }

    #[derive(Default)]
    struct MockIptablesManager {
        calls: StdMutex<Vec<IptablesCall>>,
        rows: StdMutex<Vec<StoredRule>>,
        next_id: AtomicUsize,
        fail_next_register: AtomicBool,
        panic_next_register: AtomicBool,
    }

    impl MockIptablesManager {
        fn calls(&self) -> Vec<IptablesCall> {
            self.calls.lock().unwrap().clone()
        }

        fn fail_next_register(&self) {
            self.fail_next_register.store(true, Ordering::SeqCst);
        }

        fn panic_next_register(&self) {
            self.panic_next_register.store(true, Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl IptablesManager for MockIptablesManager {
        async fn register(
            &self,
            source: IptablesSource,
            rules: Vec<RuleSpec>,
            _opts: RegisterOptions,
        ) -> NetctlResult<Vec<StoredRule>> {
            self.calls
                .lock()
                .unwrap()
                .push(IptablesCall::Register(source, rules.len()));
            assert!(
                !self.panic_next_register.swap(false, Ordering::SeqCst),
                "mock register panic"
            );
            if self.fail_next_register.swap(false, Ordering::SeqCst) {
                return Err(NetctlError::Rejected("mock register failure".to_owned()));
            }
            let mut rows = self.rows.lock().unwrap();
            let now = self.next_id.load(Ordering::SeqCst) as i64;
            let stored = rules
                .into_iter()
                .map(|rule| {
                    let id = format!("mock-{}", self.next_id.fetch_add(1, Ordering::SeqCst));
                    StoredRule {
                        id,
                        source,
                        priority: rule.priority,
                        table: rule.table,
                        chain: rule.chain,
                        spec: rule.spec,
                        comment: rule.comment,
                        created_at: now,
                        updated_at: now,
                    }
                })
                .collect::<Vec<_>>();
            rows.extend(stored.clone());
            Ok(stored)
        }

        async fn remove_by_source(&self, source: IptablesSource) -> NetctlResult<usize> {
            self.calls
                .lock()
                .unwrap()
                .push(IptablesCall::Remove(source));
            let mut rows = self.rows.lock().unwrap();
            let before = rows.len();
            rows.retain(|row| row.source != source);
            Ok(before - rows.len())
        }

        async fn remove_user_rule(&self, _id: &str) -> NetctlResult<()> {
            Err(NetctlError::Forbidden("not used".to_owned()))
        }

        async fn remove_control_rule(&self, _id: &str) -> NetctlResult<()> {
            Err(NetctlError::Forbidden("not used".to_owned()))
        }

        async fn list(&self, filter: ListFilter) -> NetctlResult<Vec<StoredRule>> {
            let rows = self.rows.lock().unwrap();
            Ok(rows
                .iter()
                .filter(|row| filter.source.is_none_or(|source| row.source == source))
                .cloned()
                .collect())
        }

        async fn verify(&self, _spec: &RuleSpec, _opts: RegisterOptions) -> NetctlResult<()> {
            Ok(())
        }

        async fn reconcile(&self) -> NetctlResult<nsp_netctl::ReconcileReport> {
            Ok(nsp_netctl::ReconcileReport::default())
        }
    }

    struct MockSourceFetcher {
        snapshot: SourceSnapshot,
        calls: AtomicUsize,
        active: AtomicUsize,
        max_active: AtomicUsize,
        delay_ms: AtomicU64,
        fail: AtomicBool,
    }

    impl MockSourceFetcher {
        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }

        fn active(&self) -> usize {
            self.active.load(Ordering::SeqCst)
        }

        fn set_delay_ms(&self, delay_ms: u64) {
            self.delay_ms.store(delay_ms, Ordering::SeqCst);
        }

        fn max_active(&self) -> usize {
            self.max_active.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl source::SourceFetcher for MockSourceFetcher {
        async fn fetch(
            &self,
            _source: &source::Source,
        ) -> std::result::Result<SourceSnapshot, source::SourceError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_active.fetch_max(active, Ordering::SeqCst);
            let delay_ms = self.delay_ms.load(Ordering::SeqCst);
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            self.active.fetch_sub(1, Ordering::SeqCst);
            if self.fail.load(Ordering::SeqCst) {
                return Err(source::SourceError::Http("offline".to_owned()));
            }
            Ok(self.snapshot.clone())
        }
    }

    struct DriverParts {
        driver: Arc<SplitDriver>,
        ipset: Arc<MockIpSetManager>,
        policy: Arc<MockPolicyManager>,
        dst_routes: Arc<MockDstRouteManager>,
        iptables: Arc<MockIptablesManager>,
        source: Arc<MockSourceFetcher>,
        rollback_trace: Arc<StdMutex<Vec<&'static str>>>,
        _dir: tempfile::TempDir,
    }

    async fn test_driver(mut cfg: SplitTunnelConfig, cidrs: Vec<Ipv4Network>) -> DriverParts {
        if cfg.interface_cn.is_empty() {
            cfg.interface_cn = "cn0".to_owned();
        }
        if cfg.interface_default.is_empty() {
            cfg.interface_default = "eth0".to_owned();
        }
        cfg.source = SplitTunnelSource::File(PathBuf::from("/tmp/cn.txt"));
        let ipset = Arc::new(MockIpSetManager::default());
        let policy = Arc::new(MockPolicyManager::default());
        let dst_routes = Arc::new(MockDstRouteManager::default());
        let iptables = Arc::new(MockIptablesManager::default());
        let (marker, marker_state) =
            IpSetBackedMarker::new_with_probe(cfg.mark_cn, cfg.mark_default, |_| Ok(()));
        let source = Arc::new(MockSourceFetcher {
            snapshot: snapshot(cidrs),
            calls: AtomicUsize::new(0),
            active: AtomicUsize::new(0),
            max_active: AtomicUsize::new(0),
            delay_ms: AtomicU64::new(0),
            fail: AtomicBool::new(false),
        });
        let rollback_trace = Arc::new(StdMutex::new(Vec::new()));
        let (dir, db) = test_db().await;
        let driver = Arc::new(SplitDriver {
            cfg: RwLock::new(cfg),
            ipset_mgr: ipset.clone(),
            policy_mgr: policy.clone(),
            dst_route_mgr: dst_routes.clone(),
            dst_routes: Mutex::new(None),
            iptables: iptables.clone(),
            source: source.clone(),
            cache_path: dir.path().join("split/cn-ipv4.cidr"),
            load_start_cache: AtomicBool::new(false),
            refresh_pending: AtomicBool::new(false),
            marker,
            marker_state,
            db,
            apply_lock: Arc::new(Mutex::new(())),
            refresh_task: Mutex::new(None),
            refresh_task_period: RwLock::new(None),
            refresh_task_starts: AtomicUsize::new(0),
            refresh_task_abort_requests: AtomicUsize::new(0),
            reload_db_load_pause: RwLock::new(None),
            cancel: CancellationToken::new(),
            entry_count: AtomicUsize::new(0),
            userspace_wg_mangle_skipped: AtomicBool::new(false),
            wg_interface: RwLock::new(None),
            wireguard_wan_interface: None,
            is_kernel_wg_backend: AtomicBool::new(true),
            rollback_trace: Some(rollback_trace.clone()),
        });
        DriverParts {
            _dir: dir,
            driver,
            ipset,
            policy,
            dst_routes,
            iptables,
            source,
            rollback_trace,
        }
    }

    #[tokio::test]
    async fn successful_refresh_writes_cache() {
        let parts = test_driver(reload_cfg(0x100, "cn0"), vec![cidr("1.0.1.0/24")]).await;
        let snapshot = parts.driver.refresh_now().await.unwrap();
        let body = tokio::fs::read_to_string(parts._dir.path().join("split/cn-ipv4.cidr"))
            .await
            .unwrap();
        assert!(body.contains(&format!("fetched_at={}", snapshot.fetched_at)));
        assert!(body.contains(&format!("content_hash={}", snapshot.content_hash)));
        assert!(body.ends_with("1.0.1.0/24\n"));
    }

    #[tokio::test]
    async fn startup_applies_cache_before_offline_background_refresh() {
        let parts = test_driver(reload_cfg(0x100, "cn0"), vec![cidr("2.0.0.0/24")]).await;
        let previous = test_driver(reload_cfg(0x100, "cn0"), vec![cidr("1.0.1.0/24")]).await;
        previous.driver.start_without_wireguard().await.unwrap();
        previous.driver.stop().await.unwrap();
        let cache = parts._dir.path().join("split/cn-ipv4.cidr");
        tokio::fs::create_dir_all(cache.parent().unwrap())
            .await
            .unwrap();
        tokio::fs::copy(&previous.driver.cache_path, &cache)
            .await
            .unwrap();
        parts.source.fail.store(true, Ordering::SeqCst);
        parts.driver.start_without_wireguard().await.unwrap();
        assert_eq!(
            IpSetBackedMarker::snapshot(&parts.driver.marker_state).cidrs,
            vec![cidr("1.0.1.0/24")]
        );
        assert_eq!(parts.source.calls(), 0);
        parts.driver.stop().await.unwrap();
    }

    #[tokio::test]
    async fn startup_without_cache_fails_offline_and_ignores_corrupt_cache() {
        for contents in [
            None,
            Some("# fetched_at=123 content_hash=broken\ninvalid\n"),
        ] {
            let parts = test_driver(reload_cfg(0x100, "cn0"), vec![cidr("1.0.1.0/24")]).await;
            if let Some(contents) = contents {
                let cache = parts._dir.path().join("split/cn-ipv4.cidr");
                tokio::fs::create_dir_all(cache.parent().unwrap())
                    .await
                    .unwrap();
                tokio::fs::write(cache, contents).await.unwrap();
            }
            parts.source.fail.store(true, Ordering::SeqCst);
            assert!(parts.driver.start_without_wireguard().await.is_err());
            assert_eq!(parts.source.calls(), 1);
        }
    }

    #[tokio::test]
    async fn background_failure_keeps_set_retries_and_recovers() {
        let parts = test_driver(reload_cfg(0x100, "cn0"), vec![cidr("1.0.1.0/24")]).await;
        parts.driver.start_without_wireguard().await.unwrap();
        parts.driver.abort_refresh_task().await;
        parts.source.fail.store(true, Ordering::SeqCst);
        let before = IpSetBackedMarker::snapshot(&parts.driver.marker_state);
        parts.driver.start_without_wireguard().await.unwrap();
        let applied = parts.ipset.calls().len();
        for _ in 0..1000 {
            if *parts.driver.refresh_task_period.read().unwrap() == Some(Duration::from_secs(300)) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(
            *parts.driver.refresh_task_period.read().unwrap(),
            Some(Duration::from_secs(300))
        );
        let state: (bool, Option<String>) =
            sqlx::query_as("SELECT degraded, degraded_reason FROM split_tunnel_state WHERE id = 1")
                .fetch_one(&parts.driver.db)
                .await
                .unwrap();
        assert!(state.0);
        assert!(state.1.unwrap().contains("offline"));
        assert_eq!(
            IpSetBackedMarker::snapshot(&parts.driver.marker_state),
            before
        );
        assert_eq!(parts.ipset.calls().len(), applied);
        let calls = parts.source.calls();
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(299)).await;
        tokio::task::yield_now().await;
        assert_eq!(parts.source.calls(), calls);
        parts.source.fail.store(false, Ordering::SeqCst);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::resume();
        for _ in 0..1000 {
            if *parts.driver.refresh_task_period.read().unwrap()
                == Some(Duration::from_secs(86_400))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(parts.source.calls(), calls + 1);
        assert_eq!(
            *parts.driver.refresh_task_period.read().unwrap(),
            Some(Duration::from_secs(86_400))
        );
        let state: (bool, Option<String>) =
            sqlx::query_as("SELECT degraded, degraded_reason FROM split_tunnel_state WHERE id = 1")
                .fetch_one(&parts.driver.db)
                .await
                .unwrap();
        assert_eq!(state, (false, None));
        parts.driver.stop().await.unwrap();
    }

    #[tokio::test]
    async fn background_apply_failure_restores_applied_set() {
        let parts = test_driver(reload_cfg(0x100, "cn0"), vec![cidr("1.0.1.0/24")]).await;
        parts.driver.start_without_wireguard().await.unwrap();
        parts.driver.abort_refresh_task().await;
        parts
            .driver
            .apply_snapshot_locked(
                &parts.driver.cfg_snapshot(),
                &snapshot(vec![cidr("2.0.0.0/24")]),
            )
            .await
            .unwrap();
        let prior = IpSetBackedMarker::snapshot(&parts.driver.marker_state);
        let routes = parts.driver.dst_routes.lock().await.clone();
        sqlx::query(
            "CREATE TRIGGER fail_refresh BEFORE UPDATE ON split_tunnel_state \
            WHEN NEW.degraded = 0 BEGIN SELECT RAISE(ABORT, 'state write failed'); END",
        )
        .execute(&parts.driver.db)
        .await
        .unwrap();
        assert!(parts.driver.refresh_now_for_task().await.is_err());
        assert_eq!(
            IpSetBackedMarker::snapshot(&parts.driver.marker_state),
            prior
        );
        assert_eq!(*parts.driver.dst_routes.lock().await, routes);
        let degraded: (bool,) =
            sqlx::query_as("SELECT degraded FROM split_tunnel_state WHERE id = 1")
                .fetch_one(&parts.driver.db)
                .await
                .unwrap();
        assert!(degraded.0);
        parts.driver.stop().await.unwrap();
    }

    #[tokio::test]
    async fn settings_apply_does_not_substitute_cache_for_source() {
        let parts = test_driver(reload_cfg(0x100, "cn0"), vec![cidr("1.0.1.0/24")]).await;
        parts.driver.refresh_now().await.unwrap();
        parts.source.fail.store(true, Ordering::SeqCst);
        assert!(parts
            .driver
            .apply_settings(reload_cfg(0x200, "cn0"))
            .await
            .is_err());
        assert_eq!(parts.source.calls(), 2);
    }

    async fn test_db() -> (tempfile::TempDir, nsp_db::Pool) {
        let dir = tempfile::tempdir().unwrap();
        let db = nsp_db::open(&dir.path().join("test.db")).await.unwrap();
        (dir, db)
    }

    fn snapshot(cidrs: Vec<Ipv4Network>) -> SourceSnapshot {
        SourceSnapshot {
            content_hash: format!(
                "blake3:{}",
                blake3::hash(
                    cidrs
                        .iter()
                        .map(|cidr| format!("{cidr}\n"))
                        .collect::<String>()
                        .as_bytes()
                )
            ),
            fetched_at: 123,
            cidrs,
        }
    }

    fn cidr(value: &str) -> Ipv4Network {
        value.parse().unwrap()
    }

    fn reload_cfg(mark_cn: u32, interface_cn: &str) -> SplitTunnelConfig {
        SplitTunnelConfig {
            enabled: true,
            interface_cn: interface_cn.to_owned(),
            interface_default: "eth0".to_owned(),
            source: SplitTunnelSource::File(PathBuf::from("/tmp/cn.txt")),
            refresh_interval_secs: 86_400,
            mark_outbound_proxies: true,
            mark_cn,
            mark_default: mark_cn + 1,
            mark_udp_relay: mark_cn + 2,
        }
    }

    fn rollback_trace(parts: &DriverParts) -> Vec<&'static str> {
        parts.rollback_trace.lock().unwrap().clone()
    }

    async fn wait_for_rollback_trace(parts: &DriverParts, expected: &[&'static str]) {
        for _ in 0..100 {
            if rollback_trace(parts) == expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(rollback_trace(parts), expected);
    }

    async fn wait_for_source_fetch(parts: &DriverParts) {
        for _ in 0..100 {
            if parts.source.active() > 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("timed out waiting for split source fetch");
    }

    async fn fail_settings_save_for_interface(db: &nsp_db::Pool, interface_cn: &str) {
        let interface_cn = interface_cn.replace('\'', "''");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            r"
            CREATE TRIGGER fail_split_settings_save
            BEFORE INSERT ON split_tunnel_settings
            WHEN NEW.interface_cn = '{interface_cn}'
            BEGIN
                SELECT RAISE(FAIL, 'mock settings failure');
            END
            ",
        )))
        .execute(db)
        .await
        .unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            r"
            CREATE TRIGGER fail_split_settings_update
            BEFORE UPDATE ON split_tunnel_settings
            WHEN NEW.interface_cn = '{interface_cn}'
            BEGIN
                SELECT RAISE(FAIL, 'mock settings failure');
            END
            ",
        )))
        .execute(db)
        .await
        .unwrap();
    }

    async fn started_parts() -> DriverParts {
        let parts = test_driver(
            SplitTunnelConfig {
                enabled: true,
                ..SplitTunnelConfig::default()
            },
            vec![cidr("1.2.3.0/24")],
        )
        .await;
        parts.driver.start("wg0").await.unwrap();
        parts
    }

    fn install_isolated_ipset_path(parts: &mut DriverParts) {
        Arc::get_mut(&mut parts.driver).unwrap().ipset_mgr = Arc::new(
            ipset::ShellIpSetManager::with_test_path(parts._dir.path().to_owned()),
        );
    }

    #[tokio::test]
    async fn absent_ipset_enabled_managed_policy_still_fails() {
        let mut parts = test_driver(SplitTunnelConfig::default(), vec![]).await;
        install_isolated_ipset_path(&mut parts);
        parts.driver.start("wg0").await.unwrap();
        let mut next = parts.driver.cfg_snapshot();
        next.enabled = true;
        let error = parts.driver.apply_managed_settings(next).await.unwrap_err();
        assert!(matches!(
            error,
            SplitError::IpSet(ipset::IpSetError::NotInstalled)
        ));
        assert!(!parts.driver.cfg_snapshot().enabled);
    }

    #[tokio::test]
    async fn absent_ipset_disabled_managed_policy_applies() {
        let mut parts = test_driver(SplitTunnelConfig::default(), vec![]).await;
        install_isolated_ipset_path(&mut parts);
        parts.driver.start("wg0").await.unwrap();
        let mut next = parts.driver.cfg_snapshot();
        next.mark_cn = 0x200;
        next.mark_default = 0x201;
        parts.driver.apply_managed_settings(next).await.unwrap();
        let config = parts.driver.cfg_snapshot();
        assert!(!config.enabled);
        assert_eq!((config.mark_cn, config.mark_default), (0x200, 0x201));
    }

    #[tokio::test]
    async fn absent_ipset_disabled_policy_compensation_completes() {
        let mut parts = test_driver(SplitTunnelConfig::default(), vec![]).await;
        let prior = parts.driver.capture_applied_snapshot().await.unwrap();
        let marker = prior.marker.clone();
        install_isolated_ipset_path(&mut parts);
        IpSetBackedMarker::configure(
            &parts.driver.marker_state,
            0x200,
            0x201,
            0x202,
            false,
            false,
        )
        .unwrap();
        let mut transaction = ReloadTransaction {
            driver: parts.driver.clone(),
            rollback: vec![ReloadRollback::Runtime(prior)],
            armed: 1,
            committed: false,
            pending_cfg: None,
        };
        transaction.rollback_now().await.unwrap();
        assert_eq!(
            IpSetBackedMarker::snapshot(&parts.driver.marker_state),
            marker
        );
        assert_eq!(rollback_trace(&parts), ["runtime"]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn disabled_ipset_cleanup_preserves_command_failure() {
        use std::os::unix::fs::PermissionsExt;
        let mut parts = test_driver(SplitTunnelConfig::default(), vec![]).await;
        let bin = parts._dir.path().join("ipset");
        std::fs::write(
            &bin,
            "#!/bin/sh\nprintf 'permission denied\\n' >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        install_isolated_ipset_path(&mut parts);
        parts.driver.start("wg0").await.unwrap();
        let result = parts
            .driver
            .apply_managed_settings(parts.driver.cfg_snapshot())
            .await;
        assert!(
            matches!(result, Err(SplitError::IpSet(ipset::IpSetError::Command(detail))) if detail.contains("permission denied"))
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn disabled_ipset_cleanup_removes_existing_primary_and_temporary_sets() {
        use std::os::unix::fs::PermissionsExt;
        let mut parts = test_driver(SplitTunnelConfig::default(), vec![]).await;
        let directory = parts._dir.path();
        let primary = directory.join(ipset::PRIMARY_SET_NAME);
        let temporary = directory.join(format!(
            "{}{}",
            ipset::PRIMARY_SET_NAME,
            ipset::TEMP_SET_SUFFIX
        ));
        std::fs::write(&primary, "existing set").unwrap();
        std::fs::write(&temporary, "existing set").unwrap();
        let bin = directory.join("ipset");
        std::fs::write(
            &bin,
            format!(
                r#"#!/bin/sh
case "$1" in
  destroy) /bin/rm -- '{}/'"$2" ;;
  *) printf 'unexpected command\n' >&2; exit 9 ;;
esac
"#,
                directory.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        install_isolated_ipset_path(&mut parts);
        parts.driver.start("wg0").await.unwrap();
        parts
            .driver
            .apply_managed_settings(parts.driver.cfg_snapshot())
            .await
            .unwrap();
        assert!(!primary.exists());
        assert!(!temporary.exists());
    }

    #[cfg(unix)]
    fn install_cold_route_reader(parts: &mut DriverParts) {
        use std::os::unix::fs::PermissionsExt;
        let bin = parts._dir.path().join("ip");
        std::fs::write(
            &bin,
            r#"#!/bin/sh
case "$*" in
  "-j route show table all") printf '[]' ;;
  "-j route show table nsp_cn"|"-j route show table nsp_default")
    printf '[]\n'
    printf 'Error: ipv4: FIB table does not exist.\nDump terminated\n' >&2
    exit 2 ;;
  *) printf 'unexpected command\n' >&2; exit 9 ;;
esac
"#,
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        parts.policy = Arc::new(MockPolicyManager {
            route_reader: Some(policy::ShellPolicyManager::with_test_binary(
                bin.to_string_lossy().into_owned(),
            )),
            ..MockPolicyManager::default()
        });
        Arc::get_mut(&mut parts.driver).unwrap().policy_mgr = parts.policy.clone();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cold_route_tables_allow_disabled_managed_policy_apply() {
        let mut parts = test_driver(SplitTunnelConfig::default(), vec![]).await;
        install_cold_route_reader(&mut parts);
        parts.driver.start("wg0").await.unwrap();
        let mut next = parts.driver.cfg_snapshot();
        next.mark_cn = 0x200;
        next.mark_default = 0x201;
        parts
            .driver
            .apply_managed_settings(next.clone())
            .await
            .unwrap();
        let applied = parts.driver.cfg_snapshot();
        assert!(!applied.enabled);
        assert_eq!(
            (applied.mark_cn, applied.mark_default),
            (next.mark_cn, next.mark_default)
        );
        assert!(parts.policy.rules.lock().unwrap().is_empty());
        assert!(parts.policy.routes.lock().unwrap().is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cold_route_tables_allow_disabled_policy_compensation() {
        let mut parts = test_driver(SplitTunnelConfig::default(), vec![]).await;
        let prior = parts.driver.capture_applied_snapshot().await.unwrap();
        let expected_marker = prior.marker.clone();
        install_cold_route_reader(&mut parts);
        IpSetBackedMarker::configure(
            &parts.driver.marker_state,
            0x200,
            0x201,
            0x202,
            false,
            false,
        )
        .unwrap();
        let mut transaction = ReloadTransaction {
            driver: parts.driver.clone(),
            rollback: vec![ReloadRollback::Runtime(prior)],
            armed: 1,
            committed: false,
            pending_cfg: None,
        };
        transaction.rollback_now().await.unwrap();
        assert_eq!(
            IpSetBackedMarker::snapshot(&parts.driver.marker_state),
            expected_marker
        );
        assert_eq!(rollback_trace(&parts), ["runtime"]);
    }

    #[tokio::test]
    async fn managed_settings_apply_enabled_split_routing_keeps_settings_staged() {
        let parts = started_parts().await;
        let prior = load_settings_from_db(&parts.driver.db).await.unwrap();
        let mut next = parts.driver.status_snapshot().config;
        next.mark_cn = 0x200;
        next.mark_default = 0x201;
        sqlx::query("CREATE TRIGGER reject_split_mirror BEFORE UPDATE ON split_tunnel_settings BEGIN SELECT RAISE(ABORT, 'settings must remain staged'); END")
            .execute(&parts.driver.db).await.unwrap();
        parts.driver.apply_managed_settings(next).await.unwrap();
        assert_eq!(parts.driver.status_snapshot().config.mark_cn, 0x200);
        let marker = parts.driver.marker_handle();
        assert_eq!(marker.mark_for("1.2.3.4".parse().unwrap()), Some(0x200));
        assert_eq!(marker.mark_for("8.8.8.8".parse().unwrap()), Some(0x201));
        assert!(parts.policy.calls().contains(&PolicyCall::AddRule(0x200)));
        assert_eq!(
            load_settings_from_db(&parts.driver.db)
                .await
                .unwrap()
                .mark_cn,
            prior.mark_cn
        );
        sqlx::query("DROP TRIGGER reject_split_mirror")
            .execute(&parts.driver.db)
            .await
            .unwrap();
        parts
            .driver
            .apply_managed_settings(prior.clone())
            .await
            .unwrap();
        assert_eq!(parts.driver.status_snapshot().config.mark_cn, prior.mark_cn);
        assert_eq!(
            marker.mark_for("1.2.3.4".parse().unwrap()),
            Some(prior.mark_cn)
        );
        parts.driver.stop().await.unwrap();
    }

    #[tokio::test]
    async fn start_is_noop_when_disabled() {
        let parts = test_driver(
            SplitTunnelConfig {
                enabled: false,
                ..SplitTunnelConfig::default()
            },
            vec![cidr("1.2.3.0/24")],
        )
        .await;

        parts.driver.start("wg0").await.unwrap();

        assert!(parts.ipset.calls().is_empty());
        assert!(parts.policy.calls().is_empty());
        assert!(parts.iptables.calls().is_empty());
    }

    #[tokio::test]
    async fn start_applies_policy_mangle_and_ipset_when_enabled() {
        let parts = test_driver(
            SplitTunnelConfig {
                enabled: true,
                ..SplitTunnelConfig::default()
            },
            vec![cidr("1.2.3.0/24"), cidr("10.0.0.0/8"), cidr("8.8.8.0/24")],
        )
        .await;

        parts.driver.start("wg0").await.unwrap();

        let ipset_calls = parts.ipset.calls();
        assert!(ipset_calls.contains(&IpSetCall::Create("nsp_cn".to_owned())));
        assert!(ipset_calls.contains(&IpSetCall::AddBatch("nsp_cn_new".to_owned(), 3)));
        assert!(ipset_calls.contains(&IpSetCall::Swap(
            "nsp_cn".to_owned(),
            "nsp_cn_new".to_owned()
        )));
        assert!(ipset_calls.contains(&IpSetCall::Destroy("nsp_cn_new".to_owned())));

        let policy_calls = parts.policy.calls();
        assert!(policy_calls.contains(&PolicyCall::AddRule(0x100)));
        assert!(policy_calls.contains(&PolicyCall::AddRule(0x101)));
        assert!(parts
            .iptables
            .calls()
            .contains(&IptablesCall::Register(IptablesSource::SplitDriver, 2)));

        parts.driver.stop().await.unwrap();
    }

    #[tokio::test]
    async fn stop_removes_owned_rows() {
        let parts = test_driver(
            SplitTunnelConfig {
                enabled: true,
                ..SplitTunnelConfig::default()
            },
            vec![cidr("1.2.3.0/24")],
        )
        .await;

        parts.driver.start("wg0").await.unwrap();
        parts.driver.stop().await.unwrap();

        assert!(parts
            .iptables
            .calls()
            .contains(&IptablesCall::Remove(IptablesSource::SplitDriver)));
        let policy_calls = parts.policy.calls();
        assert!(policy_calls.contains(&PolicyCall::DelRule(0x100)));
        assert!(policy_calls.contains(&PolicyCall::DelRule(0x101)));
        assert!(policy_calls.contains(&PolicyCall::DelRoute(policy::TABLE_NSP_CN.to_owned())));
        assert!(policy_calls.contains(&PolicyCall::DelRoute(policy::TABLE_NSP_DEFAULT.to_owned())));
        assert!(parts
            .ipset
            .calls()
            .contains(&IpSetCall::Destroy("nsp_cn".to_owned())));
    }

    #[tokio::test]
    async fn userspace_start_skips_mangle_install_only() {
        let parts = test_driver(
            SplitTunnelConfig {
                enabled: true,
                ..SplitTunnelConfig::default()
            },
            vec![cidr("1.2.3.0/24")],
        )
        .await;

        parts
            .driver
            .start_with_kernel_wg_backend("wg0", false)
            .await
            .unwrap();

        assert!(parts.ipset.calls().contains(&IpSetCall::Swap(
            "nsp_cn".to_owned(),
            "nsp_cn_new".to_owned()
        )));
        assert!(parts.policy.calls().contains(&PolicyCall::AddRule(0x100)));
        assert!(parts
            .iptables
            .calls()
            .contains(&IptablesCall::Remove(IptablesSource::SplitDriver)));
        assert!(!parts
            .iptables
            .calls()
            .iter()
            .any(|call| matches!(call, IptablesCall::Register(_, _))));

        parts.driver.stop().await.unwrap();
    }

    #[tokio::test]
    async fn refresh_now_reloads_marker() {
        let parts = test_driver(
            SplitTunnelConfig {
                enabled: true,
                ..SplitTunnelConfig::default()
            },
            vec![cidr("1.2.3.0/24")],
        )
        .await;

        parts.driver.refresh_now().await.unwrap();
        let marker = parts.driver.marker_handle();

        assert_eq!(
            marker.mark_for("1.2.3.4".parse().unwrap()),
            Some(parts.driver.cfg_snapshot().mark_cn)
        );
        assert_eq!(
            marker.mark_for("8.8.8.8".parse().unwrap()),
            Some(parts.driver.cfg_snapshot().mark_default)
        );
    }

    #[tokio::test]
    async fn refresh_now_rechecks_enabled_after_waiting_for_apply_lock() {
        let parts = test_driver(
            SplitTunnelConfig {
                enabled: true,
                ..SplitTunnelConfig::default()
            },
            vec![cidr("1.2.3.0/24")],
        )
        .await;
        let guard = parts.driver.apply_lock.lock().await;
        let driver = parts.driver.clone();
        let refresh = tokio::spawn(async move { driver.refresh_now().await });
        tokio::task::yield_now().await;

        parts.driver.replace_cfg(SplitTunnelConfig {
            enabled: false,
            ..SplitTunnelConfig::default()
        });
        drop(guard);

        let err = refresh.await.unwrap().unwrap_err();
        assert!(matches!(err, SplitError::Disabled));
        assert_eq!(parts.source.calls(), 0);
    }

    #[tokio::test]
    async fn start_then_refresh_then_stop_lifecycle() {
        let parts = test_driver(
            SplitTunnelConfig {
                enabled: true,
                ..SplitTunnelConfig::default()
            },
            vec![
                cidr("1.2.3.0/24"),
                cidr("10.0.0.0/8"),
                cidr("203.0.113.0/24"),
            ],
        )
        .await;

        parts.driver.start("wg0").await.unwrap();
        parts.driver.refresh_now().await.unwrap();
        parts.driver.stop().await.unwrap();

        assert_eq!(parts.driver.status_snapshot().entries_count, 0);
        assert!(parts.driver.refresh_task.lock().await.is_none());
        assert_eq!(
            parts
                .driver
                .marker_handle()
                .mark_for("1.2.3.4".parse().unwrap()),
            None
        );
        assert!(parts.policy.rules.lock().unwrap().is_empty());
        assert!(parts.policy.routes.lock().unwrap().is_empty());
        assert!(parts.source.calls() >= 2);
        assert!(parts
            .ipset
            .calls()
            .contains(&IpSetCall::Destroy("nsp_cn".to_owned())));
    }

    #[tokio::test]
    async fn reload_from_db_picks_up_setting_changes() {
        let parts = test_driver(
            SplitTunnelConfig {
                enabled: true,
                ..SplitTunnelConfig::default()
            },
            vec![cidr("1.2.3.0/24")],
        )
        .await;
        parts.driver.start("wg0").await.unwrap();
        let cfg = SplitTunnelConfig {
            enabled: true,
            interface_cn: "cn0".to_owned(),
            interface_default: "eth0".to_owned(),
            source: SplitTunnelSource::File(PathBuf::from("/tmp/cn.txt")),
            refresh_interval_secs: 86_400,
            mark_outbound_proxies: true,
            mark_cn: 0x200,
            mark_default: 0x201,
            mark_udp_relay: 0x202,
        };
        save_settings_to_db(&parts.driver.db, &cfg).await.unwrap();

        parts.driver.clone().reload_from_db().await.unwrap();

        assert_eq!(
            parts
                .driver
                .marker_handle()
                .mark_for("1.2.3.4".parse().unwrap()),
            Some(0x200)
        );
    }

    #[tokio::test]
    async fn marker_handle_survives_outbound_marking_toggle() {
        let parts = test_driver(
            SplitTunnelConfig {
                enabled: true,
                mark_outbound_proxies: false,
                ..SplitTunnelConfig::default()
            },
            vec![cidr("1.2.3.0/24")],
        )
        .await;
        parts.driver.start("wg0").await.unwrap();
        let marker = parts.driver.marker_handle();
        assert_eq!(marker.mark_for("1.2.3.4".parse().unwrap()), None);

        let cfg = SplitTunnelConfig {
            enabled: true,
            interface_cn: "cn0".to_owned(),
            interface_default: "eth0".to_owned(),
            source: SplitTunnelSource::File(PathBuf::from("/tmp/cn.txt")),
            refresh_interval_secs: 86_400,
            mark_outbound_proxies: true,
            mark_cn: 0x200,
            mark_default: 0x201,
            mark_udp_relay: 0x202,
        };
        save_settings_to_db(&parts.driver.db, &cfg).await.unwrap();

        parts.driver.clone().reload_from_db().await.unwrap();

        assert_eq!(marker.mark_for("1.2.3.4".parse().unwrap()), Some(0x200));
        assert_eq!(marker.mark_for("8.8.8.8".parse().unwrap()), Some(0x201));
    }

    #[tokio::test]
    async fn reload_succeeds_commits_all_layers_no_rollback() {
        let parts = started_parts().await;
        let cfg = reload_cfg(0x200, "cn1");

        parts
            .driver
            .clone()
            .apply_settings(cfg.clone())
            .await
            .unwrap();

        assert!(rollback_trace(&parts).is_empty());
        assert_eq!(parts.driver.cfg_snapshot().mark_cn, 0x200);
        let stored = load_settings_from_db(&parts.driver.db).await.unwrap();
        assert_eq!(
            (stored.interface_cn, stored.mark_cn),
            (cfg.interface_cn, 0x200)
        );
    }

    #[tokio::test]
    async fn reload_fails_while_staging_config_publishes_nothing() {
        let parts = test_driver(
            SplitTunnelConfig {
                enabled: true,
                ..SplitTunnelConfig::default()
            },
            vec![cidr("1.2.3.0/24")],
        )
        .await;
        let prior = parts.driver.cfg_snapshot();
        let _guard = parts.driver.apply_lock.lock().await;
        let mut tx = ReloadTransaction::begin(parts.driver.clone())
            .await
            .unwrap();

        let err = tx
            .stage_config_result(Err(SplitError::InvalidConfig("layer 1".to_owned())))
            .unwrap_err();
        tx.rollback_now().await.unwrap();

        assert!(err.to_string().contains("layer 1"));
        assert!(rollback_trace(&parts).is_empty());
        assert_eq!(parts.driver.cfg_snapshot().mark_cn, prior.mark_cn);
    }

    #[tokio::test]
    async fn reload_fails_at_runtime_layer_rolls_back_runtime_only() {
        let parts = started_parts().await;
        let old_cfg = parts.driver.cfg_snapshot();
        parts.iptables.fail_next_register();

        let err = parts
            .driver
            .clone()
            .apply_settings(reload_cfg(0x200, "cn1"))
            .await
            .unwrap_err();

        assert!(err.to_string().contains("mock register failure"));
        assert_eq!(rollback_trace(&parts), vec!["runtime"]);
        assert_eq!(parts.driver.cfg_snapshot().mark_cn, old_cfg.mark_cn);
        let calls = parts.dst_routes.calls.lock().unwrap();
        assert_eq!(calls[calls.len() - 2].as_ref().unwrap().dev, "cn1");
        assert_eq!(
            calls.last().unwrap().as_ref().unwrap().dev,
            old_cfg.interface_cn
        );
        assert_eq!(
            parts.driver.marker_handle().udp_relay_mark(),
            Some(old_cfg.mark_udp_relay)
        );
    }

    #[tokio::test]
    async fn status_snapshot_keeps_committed_config_until_failed_apply_rolls_back() {
        let parts = started_parts().await;
        let old_cfg = parts.driver.status_snapshot().config;
        parts.source.set_delay_ms(250);
        parts.iptables.fail_next_register();
        let driver = parts.driver.clone();

        let apply =
            tokio::spawn(async move { driver.apply_settings(reload_cfg(0x200, "cn1")).await });
        wait_for_source_fetch(&parts).await;

        let in_flight = parts.driver.status_snapshot().config;
        assert_eq!(in_flight.interface_cn, old_cfg.interface_cn);
        assert_eq!(in_flight.mark_cn, old_cfg.mark_cn);

        let err = apply.await.unwrap().unwrap_err();
        assert!(err.to_string().contains("mock register failure"));
        let final_cfg = parts.driver.status_snapshot().config;
        assert_eq!(final_cfg.interface_cn, old_cfg.interface_cn);
        assert_eq!(final_cfg.mark_cn, old_cfg.mark_cn);
    }

    #[tokio::test]
    async fn reload_fails_at_db_layer_rolls_back_db_then_runtime() {
        let parts = started_parts().await;
        let old_cfg = parts.driver.cfg_snapshot();
        fail_settings_save_for_interface(&parts.driver.db, "db-fail-cn0").await;

        let err = parts
            .driver
            .clone()
            .apply_settings(reload_cfg(0x200, "db-fail-cn0"))
            .await
            .unwrap_err();

        assert!(err.to_string().contains("mock settings failure"));
        assert_eq!(rollback_trace(&parts), vec!["db", "runtime"]);
        assert_eq!(parts.driver.cfg_snapshot().mark_cn, old_cfg.mark_cn);
        let stored = load_settings_from_db(&parts.driver.db).await.unwrap();
        assert_eq!(stored.mark_cn, old_cfg.mark_cn);
    }

    #[tokio::test]
    async fn reload_panic_mid_flight_raii_drop_runs_rollback() {
        let parts = started_parts().await;
        let old_cfg = parts.driver.cfg_snapshot();
        parts.iptables.panic_next_register();
        let driver = parts.driver.clone();

        let panic =
            tokio::spawn(async move { driver.apply_settings(reload_cfg(0x200, "cn1")).await })
                .await
                .unwrap_err();

        assert!(panic.is_panic());
        wait_for_rollback_trace(&parts, &["runtime"]).await;
        assert_eq!(parts.driver.cfg_snapshot().mark_cn, old_cfg.mark_cn);
    }

    #[tokio::test]
    async fn reload_concurrency_serializer_holds_no_interleaving() {
        let parts = started_parts().await;
        parts.source.set_delay_ms(50);
        fail_settings_save_for_interface(&parts.driver.db, "fail-cn0").await;

        let first_driver = parts.driver.clone();
        let first = tokio::spawn(async move {
            first_driver
                .apply_settings(reload_cfg(0x200, "fail-cn0"))
                .await
        });
        tokio::task::yield_now().await;
        let second_driver = parts.driver.clone();
        let second = tokio::spawn(async move {
            second_driver
                .apply_settings(reload_cfg(0x300, "ok-cn0"))
                .await
        });

        assert!(first.await.unwrap().is_err());
        second.await.unwrap().unwrap();

        assert_eq!(parts.source.max_active(), 1);
        assert_eq!(rollback_trace(&parts), vec!["db", "runtime"]);
        assert_eq!(parts.driver.cfg_snapshot().mark_cn, 0x300);
        let stored = load_settings_from_db(&parts.driver.db).await.unwrap();
        assert_eq!(stored.mark_cn, 0x300);
        assert_eq!(stored.interface_cn, "ok-cn0");
    }

    #[tokio::test]
    async fn concurrent_apply_settings_restarts_refresh_for_last_interval() {
        let parts = test_driver(
            SplitTunnelConfig {
                enabled: true,
                refresh_interval_secs: 60,
                ..SplitTunnelConfig::default()
            },
            vec![cidr("1.2.3.0/24")],
        )
        .await;
        parts.driver.start("wg0").await.unwrap();
        let initial_starts = parts.driver.refresh_task_starts.load(Ordering::SeqCst);
        let guard = parts.driver.apply_lock.lock().await;

        let mut first_cfg = parts.driver.cfg_snapshot();
        first_cfg.refresh_interval_secs = 120;
        let mut second_cfg = parts.driver.cfg_snapshot();
        second_cfg.refresh_interval_secs = 60;

        let first_driver = parts.driver.clone();
        let first = tokio::spawn(async move { first_driver.apply_settings(first_cfg).await });
        tokio::task::yield_now().await;
        let second_driver = parts.driver.clone();
        let second = tokio::spawn(async move { second_driver.apply_settings(second_cfg).await });
        tokio::task::yield_now().await;
        drop(guard);

        first.await.unwrap().unwrap();
        second.await.unwrap().unwrap();

        assert_eq!(parts.driver.cfg_snapshot().refresh_interval_secs, 60);
        assert_eq!(
            *parts.driver.refresh_task_period.read().unwrap(),
            Some(Duration::from_secs(60))
        );
        assert_eq!(
            parts.driver.refresh_task_starts.load(Ordering::SeqCst),
            initial_starts + 2
        );
        parts.driver.stop().await.unwrap();
    }

    #[tokio::test]
    async fn concurrent_apply_settings_restarts_refresh_for_last_enabled_state() {
        let parts = test_driver(
            SplitTunnelConfig {
                enabled: true,
                refresh_interval_secs: 60,
                ..SplitTunnelConfig::default()
            },
            vec![cidr("1.2.3.0/24")],
        )
        .await;
        parts.driver.start("wg0").await.unwrap();
        let initial_abort_requests = parts
            .driver
            .refresh_task_abort_requests
            .load(Ordering::SeqCst);
        let guard = parts.driver.apply_lock.lock().await;

        let mut first_cfg = parts.driver.cfg_snapshot();
        first_cfg.enabled = false;
        let mut second_cfg = parts.driver.cfg_snapshot();
        second_cfg.enabled = true;

        let first_driver = parts.driver.clone();
        let first = tokio::spawn(async move { first_driver.apply_settings(first_cfg).await });
        tokio::task::yield_now().await;
        let second_driver = parts.driver.clone();
        let second = tokio::spawn(async move { second_driver.apply_settings(second_cfg).await });
        tokio::task::yield_now().await;
        drop(guard);

        first.await.unwrap().unwrap();
        second.await.unwrap().unwrap();

        assert!(parts.driver.cfg_snapshot().enabled);
        assert_eq!(
            parts
                .driver
                .refresh_task_abort_requests
                .load(Ordering::SeqCst),
            initial_abort_requests + 2
        );
        assert_eq!(
            *parts.driver.refresh_task_period.read().unwrap(),
            Some(Duration::from_secs(60))
        );
        let task_is_running = parts
            .driver
            .refresh_task
            .lock()
            .await
            .as_ref()
            .is_some_and(|task| !task.is_finished());
        assert!(task_is_running);
        parts.driver.stop().await.unwrap();
    }

    #[tokio::test]
    async fn apply_settings_disable_wins_after_refresh_abort_window() {
        let parts = test_driver(
            SplitTunnelConfig {
                enabled: true,
                refresh_interval_secs: 60,
                ..SplitTunnelConfig::default()
            },
            vec![cidr("1.2.3.0/24")],
        )
        .await;
        parts.driver.start("wg0").await.unwrap();
        let old_task = parts.driver.refresh_task.lock().await.take().unwrap();
        old_task.abort();
        let _ = old_task.await;
        let (release_abort, abort_released) = std::sync::mpsc::channel();
        let blocking_task = tokio::task::spawn_blocking(move || {
            let _ = abort_released.recv();
        });
        *parts.driver.refresh_task.lock().await = Some(blocking_task);
        *parts.driver.refresh_task_period.write().unwrap() = Some(Duration::from_secs(60));
        let initial_abort_requests = parts
            .driver
            .refresh_task_abort_requests
            .load(Ordering::SeqCst);

        let mut first_cfg = parts.driver.cfg_snapshot();
        first_cfg.refresh_interval_secs = 120;
        let mut second_cfg = parts.driver.cfg_snapshot();
        second_cfg.enabled = false;

        let first_driver = parts.driver.clone();
        let first = tokio::spawn(async move { first_driver.apply_settings(first_cfg).await });
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if parts
                    .driver
                    .refresh_task_abort_requests
                    .load(Ordering::SeqCst)
                    > initial_abort_requests
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            parts
                .driver
                .refresh_task_abort_requests
                .load(Ordering::SeqCst),
            initial_abort_requests + 1
        );

        let second_driver = parts.driver.clone();
        let second = tokio::spawn(async move { second_driver.apply_settings(second_cfg).await });
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(!second.is_finished());

        release_abort.send(()).unwrap();
        first.await.unwrap().unwrap();
        second.await.unwrap().unwrap();

        assert!(!parts.driver.cfg_snapshot().enabled);
        let stored = load_settings_from_db(&parts.driver.db).await.unwrap();
        assert!(!stored.enabled);
        assert!(parts.driver.refresh_task.lock().await.is_none());
        parts.driver.stop().await.unwrap();
    }

    #[tokio::test]
    async fn reload_from_db_cannot_apply_stale_snapshot_after_writer_commit() {
        let parts = started_parts().await;
        let pause = ReloadDbLoadPause::new();
        parts.driver.pause_next_reload_db_load(pause.clone());

        let reload_driver = parts.driver.clone();
        let reload = tokio::spawn(async move { reload_driver.reload_from_db().await });
        pause.wait_entered().await;

        let writer_cfg = reload_cfg(0x300, "writer-cn0");
        let writer_driver = parts.driver.clone();
        let writer = tokio::spawn(async move { writer_driver.apply_settings(writer_cfg).await });
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(!writer.is_finished());

        pause.release();
        reload.await.unwrap().unwrap();
        writer.await.unwrap().unwrap();

        let got = parts.driver.cfg_snapshot();
        assert_eq!(got.mark_cn, 0x300);
        assert_eq!(got.interface_cn, "writer-cn0");
        let stored = load_settings_from_db(&parts.driver.db).await.unwrap();
        assert_eq!(stored.mark_cn, 0x300);
        assert_eq!(stored.interface_cn, "writer-cn0");
        parts.driver.stop().await.unwrap();
    }

    #[tokio::test]
    async fn hydrate_from_db_prefers_existing_settings_over_constructor_cfg() {
        let parts = test_driver(
            SplitTunnelConfig {
                enabled: false,
                ..SplitTunnelConfig::default()
            },
            vec![cidr("1.2.3.0/24")],
        )
        .await;
        let stored = SplitTunnelConfig {
            enabled: true,
            interface_cn: "wan-cn".to_owned(),
            interface_default: "wan-default".to_owned(),
            source: SplitTunnelSource::File(PathBuf::from("/tmp/cn.txt")),
            refresh_interval_secs: 3600,
            mark_outbound_proxies: true,
            mark_cn: 0x300,
            mark_default: 0x301,
            mark_udp_relay: 0x302,
        };
        save_settings_to_db(&parts.driver.db, &stored)
            .await
            .unwrap();

        assert!(parts.driver.hydrate_from_db().await.unwrap());

        let got = parts.driver.cfg_snapshot();
        assert!(got.enabled);
        assert_eq!(got.interface_cn, "wan-cn");
        assert_eq!(got.mark_cn, 0x300);
    }

    #[tokio::test]
    async fn startup_uses_db_persisted_enabled_when_present_overriding_toml_disabled() {
        let (_dir, db) = test_db().await;
        let toml = SplitTunnelConfig {
            enabled: false,
            interface_cn: "toml-cn".to_owned(),
            interface_default: "toml-default".to_owned(),
            mark_cn: 0x200,
            mark_default: 0x201,
            ..SplitTunnelConfig::default()
        };
        let stored = SplitTunnelConfig {
            enabled: true,
            interface_cn: "db-cn".to_owned(),
            interface_default: "db-default".to_owned(),
            source: SplitTunnelSource::File(PathBuf::from("/tmp/db-cn.txt")),
            refresh_interval_secs: 3600,
            mark_outbound_proxies: false,
            mark_cn: 0x300,
            mark_default: 0x301,
            mark_udp_relay: 0x302,
        };
        save_settings_to_db(&db, &stored).await.unwrap();

        let effective = load_effective_settings_from_db(&db, &toml).await.unwrap();

        assert!(effective.enabled);
        assert_eq!(effective.interface_cn, "db-cn");
        assert_eq!(effective.interface_default, "db-default");
        assert_eq!(effective.mark_cn, 0x300);
        assert!(!effective.mark_outbound_proxies);
    }

    #[tokio::test]
    async fn startup_falls_back_to_toml_when_no_db_row() {
        let (_dir, db) = test_db().await;
        let toml = SplitTunnelConfig {
            enabled: true,
            interface_cn: "toml-cn".to_owned(),
            interface_default: "toml-default".to_owned(),
            source: SplitTunnelSource::File(PathBuf::from("/tmp/toml-cn.txt")),
            refresh_interval_secs: 7200,
            mark_outbound_proxies: false,
            mark_cn: 0x400,
            mark_default: 0x401,
            mark_udp_relay: 0x402,
        };

        let effective = load_effective_settings_from_db(&db, &toml).await.unwrap();

        assert!(effective.enabled);
        assert_eq!(effective.interface_cn, "toml-cn");
        assert_eq!(effective.interface_default, "toml-default");
        assert_eq!(effective.mark_cn, 0x400);
        assert_eq!(effective.refresh_interval_secs, 7200);
        assert!(!effective.mark_outbound_proxies);
    }

    #[tokio::test]
    async fn save_settings_to_db_marks_row_initialized() {
        let (_dir, db) = test_db().await;
        save_settings_to_db(&db, &SplitTunnelConfig::default())
            .await
            .unwrap();

        let row: (i64,) =
            sqlx::query_as("SELECT initialized FROM split_tunnel_settings WHERE id = 1")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(row.0, 1);
    }

    #[tokio::test]
    async fn refresh_task_respects_cancellation() {
        let parts = test_driver(
            SplitTunnelConfig {
                enabled: true,
                ..SplitTunnelConfig::default()
            },
            vec![cidr("1.2.3.0/24")],
        )
        .await;
        let handle =
            spawn_refresh_task_with_period(parts.driver.clone(), Duration::from_millis(100));

        parts.driver.cancel.cancel();

        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn refresh_task_persists_state_row_on_each_tick() {
        let parts = test_driver(
            SplitTunnelConfig {
                enabled: true,
                ..SplitTunnelConfig::default()
            },
            vec![cidr("1.2.3.0/24")],
        )
        .await;
        sqlx::query("CREATE TABLE split_state_writes (id INTEGER PRIMARY KEY AUTOINCREMENT)")
            .execute(&parts.driver.db)
            .await
            .unwrap();
        sqlx::query(
            "CREATE TRIGGER split_state_writes_insert AFTER INSERT ON split_tunnel_state \
             BEGIN INSERT INTO split_state_writes (id) VALUES (NULL); END",
        )
        .execute(&parts.driver.db)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TRIGGER split_state_writes_update AFTER UPDATE ON split_tunnel_state \
             BEGIN INSERT INTO split_state_writes (id) VALUES (NULL); END",
        )
        .execute(&parts.driver.db)
        .await
        .unwrap();
        let handle =
            spawn_refresh_task_with_period(parts.driver.clone(), Duration::from_millis(10));

        tokio::task::yield_now().await;
        wait_for_state_writes(&parts.driver.db, 1).await;
        tokio::task::yield_now().await;
        wait_for_state_writes(&parts.driver.db, 2).await;
        parts.driver.cancel.cancel();
        handle.await.unwrap();

        let writes = state_write_count(&parts.driver.db).await;
        assert!(
            writes >= 2,
            "expected at least two state writes, got {}",
            writes
        );
        assert!(parts.source.calls() >= 2);
    }

    async fn wait_for_state_writes(db: &nsp_db::Pool, expected: i64) {
        for _ in 0..200 {
            if state_write_count(db).await >= expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("timed out waiting for {expected} split_tunnel_state writes");
    }

    async fn state_write_count(db: &nsp_db::Pool) -> i64 {
        let writes: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM split_state_writes")
            .fetch_one(db)
            .await
            .unwrap();
        writes.0
    }

    #[test]
    fn split_routes_always_include_unreachable_defaults() {
        let routes =
            desired_routes_with_main_defaults(&route_cfg("cn0", "btun0"), None, &[]).unwrap();
        for table in [policy::TABLE_NSP_CN, policy::TABLE_NSP_DEFAULT] {
            assert!(routes.iter().any(|r| r.table == table
                && r.kind.as_deref() == Some("unreachable")
                && r.dst == "default"
                && r.metric == Some(u32::MAX)
                && r.dev.is_empty()
                && r.gateway.is_none()));
        }
    }

    #[tokio::test]
    async fn split_without_wireguard_starts_and_restores_routes() {
        let parts = test_driver(
            SplitTunnelConfig {
                enabled: true,
                ..Default::default()
            },
            vec![cidr("1.2.3.0/24")],
        )
        .await;
        parts.driver.start_without_wireguard().await.unwrap();
        assert!(parts
            .ipset
            .calls()
            .contains(&IpSetCall::Swap("nsp_cn".into(), "nsp_cn_new".into())));
        assert!(!parts
            .iptables
            .calls()
            .iter()
            .any(|call| matches!(call, IptablesCall::Register(_, _))));
        assert_eq!(
            parts
                .driver
                .marker_handle()
                .mark_for("1.2.3.4".parse().unwrap()),
            Some(0x100)
        );
        let expected = parts.policy.routes.lock().unwrap().clone();
        assert!(!expected.is_empty());
        parts.policy.routes.lock().unwrap().clear();
        parts.driver.reapply_routes().await.unwrap();
        assert_eq!(parts.policy.routes.lock().unwrap().len(), expected.len());
        parts.driver.stop().await.unwrap();
    }

    #[tokio::test]
    async fn reapply_routes_restores_lost_default() {
        let parts = test_driver(
            SplitTunnelConfig {
                enabled: true,
                ..Default::default()
            },
            vec![],
        )
        .await;
        parts.driver.start("wg0").await.unwrap();
        let expected = parts.policy.routes.lock().unwrap().clone();
        parts
            .policy
            .routes
            .lock()
            .unwrap()
            .retain(|r| r.kind.is_some());
        parts.driver.reapply_routes().await.unwrap();
        let actual = parts.policy.routes.lock().unwrap().clone();
        assert_eq!(actual.len(), expected.len());
        assert!(expected.iter().all(|r| actual.contains(r)));
        parts.driver.stop().await.unwrap();
        parts.driver.reapply_routes().await.unwrap();
        assert!(parts.policy.routes.lock().unwrap().is_empty());
    }

    fn route_cfg(interface_cn: &str, interface_default: &str) -> SplitTunnelConfig {
        SplitTunnelConfig {
            interface_cn: interface_cn.to_owned(),
            interface_default: interface_default.to_owned(),
            ..SplitTunnelConfig::default()
        }
    }

    fn route_for_table<'a>(routes: &'a [DesiredRoute], table: &str) -> &'a DesiredRoute {
        routes
            .iter()
            .find(|route| route.table == table)
            .expect("route table should be present")
    }

    #[tokio::test]
    async fn relay_probe_failure_rejects_reload_and_restores_previous_runtime() {
        let mut parts = test_driver(reload_cfg(0x100, "cn0"), vec![cidr("1.0.1.0/24")]).await;
        let (marker, state) = IpSetBackedMarker::new_with_probe(0x100, 0x101, |mark| {
            if mark == 0x102 {
                Ok(())
            } else {
                Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
            }
        });
        let driver = Arc::get_mut(&mut parts.driver).unwrap();
        driver.marker = marker;
        driver.marker_state = state;
        parts.driver.start("wg0").await.unwrap();
        let err = parts
            .driver
            .clone()
            .apply_settings(reload_cfg(0x200, "cn1"))
            .await
            .unwrap_err();
        assert!(
            matches!(err, SplitError::Io(ref err) if err.kind() == std::io::ErrorKind::PermissionDenied)
        );
        assert_eq!(parts.driver.marker_handle().udp_relay_mark(), Some(0x102));
        assert_eq!(parts.driver.cfg_snapshot().mark_udp_relay, 0x102);
        assert_eq!(
            parts
                .dst_routes
                .calls
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .as_ref()
                .unwrap()
                .dev,
            "cn0"
        );
        parts.driver.stop().await.unwrap();
    }

    #[tokio::test]
    async fn refresh_rebuilds_destination_routes_and_stop_flushes() {
        let parts = test_driver(reload_cfg(0x100, "cn0"), vec![cidr("1.0.1.0/24")]).await;
        parts.driver.refresh_now().await.unwrap();
        let calls = parts.dst_routes.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 1);
        let routes = calls[0].as_ref().unwrap();
        assert_eq!(routes.cidrs, vec![cidr("1.0.1.0/24")]);
        assert_eq!(routes.dev, "cn0");
        parts.driver.refresh_now().await.unwrap();
        parts.driver.stop().await.unwrap();
        let calls = parts.dst_routes.calls.lock().unwrap();
        assert_eq!(calls.len(), 3);
        assert!(calls[2].is_none());
    }

    #[tokio::test]
    async fn relay_mark_settings_round_trip_and_collision_rejected() {
        let (_dir, db) = test_db().await;
        let mut cfg = reload_cfg(0x100, "cn0");
        cfg.mark_udp_relay = 0x302;
        save_settings_to_db(&db, &cfg).await.unwrap();
        assert_eq!(
            load_settings_from_db(&db).await.unwrap().mark_udp_relay,
            0x302
        );
        sqlx::query("UPDATE split_tunnel_settings SET mark_udp_relay = mark_cn")
            .execute(&db)
            .await
            .unwrap();
        assert!(load_settings_from_db(&db).await.is_err());
    }

    #[test]
    fn relay_rules_follow_tcp_rules_in_priority_order() {
        let rules = desired_rules(&SplitTunnelConfig::default());
        assert_eq!(
            rules
                .iter()
                .map(|r| (r.priority, r.fwmark, r.table))
                .collect::<Vec<_>>(),
            vec![
                (30000, 256, "nsp_cn"),
                (30001, 257, "nsp_default"),
                (30002, 258, "nsp_cn_dst"),
                (30003, 258, "nsp_default")
            ]
        );
    }

    #[test]
    fn route_gateway_populated_when_main_table_has_default() {
        let cfg = route_cfg("cn0", "eth0");
        let main_defaults = parse_main_default_routes(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
             cn0\t00000000\t0100400A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
             eth0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n",
        );

        let routes = desired_routes_with_main_defaults(&cfg, None, &main_defaults).unwrap();

        assert_eq!(
            route_for_table(&routes, policy::TABLE_NSP_CN).gateway,
            Some(IpAddr::V4(Ipv4Addr::new(10, 64, 0, 1)))
        );
        assert_eq!(
            route_for_table(&routes, policy::TABLE_NSP_DEFAULT).gateway,
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))
        );
    }

    #[test]
    fn route_gateway_none_when_no_main_default() {
        let cfg = route_cfg("ppp0", "");
        let main_defaults = parse_main_default_routes(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
             ppp0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n",
        );

        let routes = desired_routes_with_main_defaults(&cfg, None, &main_defaults).unwrap();

        let cn_route = route_for_table(&routes, policy::TABLE_NSP_CN);
        let default_route = route_for_table(&routes, policy::TABLE_NSP_DEFAULT);
        assert_eq!(cn_route.dev, "ppp0");
        assert_eq!(default_route.dev, "ppp0");
        assert_eq!(cn_route.gateway, None);
        assert_eq!(default_route.gateway, None);
    }

    #[test]
    fn interface_default_prefers_explicit_override_over_wg_wan() {
        let cfg = route_cfg("cn0", " explicit0 ");
        let main_defaults = vec![MainDefaultRoute {
            interface: "proc0".to_owned(),
            gateway: None,
        }];

        let routes =
            desired_routes_with_main_defaults(&cfg, Some("wg-wan0"), &main_defaults).unwrap();

        assert_eq!(
            route_for_table(&routes, policy::TABLE_NSP_DEFAULT).dev,
            "explicit0"
        );
    }

    #[test]
    fn interface_default_falls_back_to_wg_wan_when_no_override() {
        let cfg = route_cfg("cn0", "");
        let main_defaults = vec![MainDefaultRoute {
            interface: "proc0".to_owned(),
            gateway: None,
        }];

        let routes =
            desired_routes_with_main_defaults(&cfg, Some(" wg-wan0 "), &main_defaults).unwrap();

        assert_eq!(
            route_for_table(&routes, policy::TABLE_NSP_DEFAULT).dev,
            "wg-wan0"
        );
    }

    #[test]
    fn interface_default_falls_back_to_proc_route_when_neither_set() {
        let cfg = route_cfg("cn0", "");
        let main_defaults = vec![MainDefaultRoute {
            interface: "proc0".to_owned(),
            gateway: None,
        }];

        let routes = desired_routes_with_main_defaults(&cfg, None, &main_defaults).unwrap();

        assert_eq!(
            route_for_table(&routes, policy::TABLE_NSP_DEFAULT).dev,
            "proc0"
        );
    }

    #[test]
    fn desired_rule_priorities_are_unique() {
        let rules = desired_rules(&SplitTunnelConfig::default());
        let priorities = rules
            .iter()
            .map(|rule| rule.priority)
            .collect::<HashSet<_>>();
        assert_eq!(priorities.len(), rules.len());
    }
}
