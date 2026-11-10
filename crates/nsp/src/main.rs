//! nsp binary entry point.
//!
//! Loads config (defaults -> toml -> NSP_* env / CLI), initialises tracing, opens
//! the SQLite pool, bootstraps admin if needed, spawns the (stub) data-plane
//! drivers, and serves the axum router over TLS until a shutdown signal.

#![forbid(unsafe_code)]

mod backup;
mod cli;
mod control;
mod descriptor;
mod enroll;
mod expiry;
mod managed_policy;
pub mod managed_users;
mod newv;
mod observability;
mod outline_metrics;
mod plain_http;
mod server;
mod tls;
mod tracing_init;

use std::sync::Arc;

use anyhow::{anyhow, Context};
use clap::Parser as _;
use dns_driver::DnsDriver;
use nsp_api::state::ObfuscationApiState;
use nsp_core::{
    auth,
    config::{DnsConfig, DnsUpstream, ProxyConfig, TlsConfig},
    crypto::MasterKey,
    driver::Driver,
    reconciler::{ReconcileTarget, ReconcilerConfig},
    spawn_reconciler,
};
use nsp_netctl::{DefaultManager, IptablesManager, ProcessBackend, ShellTcManager};
use nsp_proxy_driver::{ProxyDriver, ProxyDriverConfig};
use nsp_split_driver::{
    driver::load_effective_settings_from_db, IpSetBackedMarker, SplitDriver, SplitMarker,
};
use nsp_ss_driver::{SsDriver, SsDriverConfig};
use nsp_wg_driver::upstream::UpstreamTunnel;
use nsp_wg_driver::{BackendKind, SqlitePskResolver, WgConfig, WgDriver};
use secrecy::{ExposeSecret, SecretString};

const VERSION: &str = env!("CARGO_PKG_VERSION");

struct UpstreamReconcile {
    tunnel: Arc<UpstreamTunnel>,
    split: Option<Arc<SplitDriver>>,
    routes_pending: tokio::sync::Mutex<bool>,
}

#[async_trait::async_trait]
impl ReconcileTarget for UpstreamReconcile {
    fn name(&self) -> &'static str {
        "upstream"
    }

    async fn sync_from_db(&self) -> Result<(), String> {
        let mut pending = self.routes_pending.lock().await;
        *pending |= self.tunnel.ensure().await.map_err(|err| err.to_string())?;
        if *pending {
            if let Some(split) = &self.split {
                split
                    .reapply_routes()
                    .await
                    .map_err(|err| err.to_string())?;
            }
            *pending = false;
        }
        Ok(())
    }
}

fn ss_driver_config_from_proxy_config(
    config: &ProxyConfig,
    tc_manager: Arc<ShellTcManager>,
) -> SsDriverConfig {
    SsDriverConfig::from_proxy_config(config).with_tc_manager(tc_manager)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = cli::Cli::parse();
    match cli
        .command
        .unwrap_or_else(|| cli::Command::Serve(Box::new(cli.serve.clone())))
    {
        cli::Command::Serve(args) => run_serve(*args).await,
        cli::Command::GenerateKey => run_generate_key(),
    }
}

fn run_generate_key() -> anyhow::Result<()> {
    let k = MasterKey::generate();
    println!("{}", k.to_base64());
    Ok(())
}

async fn run_serve(args: cli::ServeArgs) -> anyhow::Result<()> {
    let mut config = cli::load_config(&args).context("load config")?;
    tracing_init::init(&config.logging).context("init tracing")?;
    tracing::info!(version = VERSION, "nsp starting");

    // Install the rustls `ring` provider once, up front. The TLS listener
    // builder also calls this lazily, but the control-center poller's
    // reqwest client needs a default provider available before its first
    // request, regardless of whether inbound TLS is enabled.
    tls::install_default_crypto_provider();

    // Install the Prometheus recorder as early as possible so subsequent
    // metric calls (e.g. driver start-up counters) find a recorder.
    let mut obs = observability::Observability::install(
        &config.metrics,
        config.tls.enabled || config.obfuscation.enabled,
    )
    .context("install metrics")?;
    observability::note_config_reload("startup");

    let master_key = Arc::new(
        config
            .security
            .master_key
            .as_ref()
            .map(MasterKey::from_base64)
            .transpose()
            .context("decode master key")?
            .unwrap_or_else(MasterKey::disabled),
    );
    if master_key.encryption_enabled() {
        tracing::info!("data-at-rest encryption enabled");
    } else if config.security.allow_insecure_no_master_key {
        // The dev override disables data-at-rest encryption and signs JWTs
        // with a per-process ephemeral key. Refuse to expose such an
        // instance on a non-loopback address unless a second explicit
        // override is set, so an insecure dev node is not bound publicly by
        // accident.
        if config.security.api.binds_listener()
            && !config.http.listen.ip().is_loopback()
            && !config.security.allow_insecure_public_bind
        {
            return Err(anyhow!(
                "refusing to bind the admin listener on a non-loopback address \
                 ({}) without a master key: set NSP_MASTER_KEY, bind a loopback \
                 address, or set NSP_ALLOW_INSECURE_PUBLIC_BIND=true to accept \
                 the risk (local development only)",
                config.http.listen
            ));
        }
        tracing::warn!(
            "data-at-rest encryption disabled by explicit dev override; JWTs are \
             signed with a per-process ephemeral key (sessions reset on restart)"
        );
    } else {
        return Err(anyhow!(
            "NSP_MASTER_KEY is required; set NSP_ALLOW_INSECURE_NO_MASTER_KEY=true only for local development"
        ));
    }

    let pool = nsp_db::open(&config.storage.db_path)
        .await
        .context("open sqlite")?;

    if !config.control.enabled
        && nsp_db::ManagedEnrollmentRepo::new(&pool)
            .get()
            .await
            .context("read enrollment state")?
            .state
            .is_managed()
    {
        return Err(anyhow!(
            "control is disabled on a managed database; enable control or provision a separate empty database"
        ));
    }

    bootstrap_admin(&pool, config.security.admin_password.as_ref())
        .await
        .context("bootstrap admin")?;

    // Overlay the settings singleton onto the loaded config. Once a user
    // has edited /api/settings the DB row takes precedence over toml; the
    // toml still provides defaults for fields the user hasn't set.
    let mut host_http = config.http.clone();
    if !managed_policy::hydrate(&pool, &mut config).await? {
        host_http = config.http.clone();
    }
    server::validate_obfuscation_config(&config.obfuscation, &config.wireguard)
        .context("validate obfuscation config")?;

    // Split API settings must be effective before dependency gates decide startup.
    config.split_tunnel = load_effective_settings_from_db(&pool, &config.split_tunnel)
        .await
        .context("load effective split_tunnel_settings")?;
    config
        .split_tunnel
        .validate()
        .map_err(|err| anyhow!("validate split_tunnel_settings: {err}"))?;
    config.validate_upstream().map_err(anyhow::Error::msg)?;
    config
        .validate_outline_metrics()
        .map_err(anyhow::Error::msg)?;

    // Probe for the `iptables` binary. When present, construct the unified
    // rule manager and reconcile any persisted rules that may be missing
    // from the kernel after a crash restart. A missing or unusable backend
    // is not fatal: the HTTP routes return 503 when `state.iptables` is
    // `None`.
    let iptables: Option<Arc<dyn IptablesManager>> = match probe_iptables(&pool).await {
        Ok(mgr) => Some(mgr),
        Err(err) => {
            tracing::warn!(%err, "iptables manager disabled");
            None
        }
    };
    let tc_manager = Arc::new(ShellTcManager::new(pool.clone()));

    let (tunnel_reap_tx, tunnel_reap_rx) = if config.tls.enabled || config.obfuscation.enabled {
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };

    let wg: Option<WgDriver> = if config.wireguard.enabled {
        let wg_cfg = WgConfig::from_core(&config.wireguard, config.http.domain.clone())
            .context("build wg config")?;
        let mut wg = WgDriver::new_with_max_peers_per_user(
            wg_cfg,
            pool.clone(),
            master_key.clone(),
            config.wireguard.max_peers_per_user,
            tunnel_reap_tx.clone(),
        )
        .with_tc_manager(tc_manager.clone());
        if let Some(private) = config
            .wireguard
            .server_private_key()
            .map_err(anyhow::Error::msg)?
        {
            wg = wg.with_server_private_key(private);
        }
        if let Some(mss) = config.wireguard.tcp_mss {
            wg = wg.with_tcp_mss(mss);
        }
        if let Some(target) = config.wireguard.dns_redirect {
            wg = wg.with_dns_redirect(target);
        }
        if let Some(mgr) = iptables.clone() {
            wg.set_iptables(mgr).await;
        }
        tracing::info!(
            requested = wg.requested_backend_kind().label(),
            effective = wg.backend_kind().label(),
            "wireguard backend selected",
        );
        match wg.spawn_real().await {
            Ok(()) => tracing::info!("wireguard driver up"),
            Err(err) => {
                tracing::warn!(
                    %err,
                    "wireguard spawn_real failed (likely missing kernel module / NET_ADMIN); falling back to prepare-only mode"
                );
                wg.spawn().await.context("prepare wg driver")?;
            }
        }
        Some(wg)
    } else {
        tracing::info!("wireguard driver disabled by config");
        None
    };

    let upstream = if config.upstream.enabled {
        let tunnel = Arc::new(UpstreamTunnel::new(config.upstream.clone())?);
        tunnel.ensure().await.context("start upstream tunnel")?;
        Some(tunnel)
    } else {
        None
    };

    let (split_driver, split_marker): (Option<Arc<SplitDriver>>, Arc<dyn SplitMarker>) =
        if let Some(iptables_mgr) = iptables.clone() {
            let split_driver = Arc::new(SplitDriver::new(
                config.split_tunnel.clone(),
                iptables_mgr,
                pool.clone(),
                config.wireguard.wan_interface.clone(),
                config.storage.work_dir.join("split/cn-ipv4.cidr"),
            ));
            split_driver
                .hydrate_from_db()
                .await
                .context("hydrate split_tunnel_settings")?;
            let split_marker = split_driver.marker_handle();
            if let Some(wg_driver) = wg.as_ref() {
                split_driver
                    .start_with_kernel_wg_backend(
                        wg_driver.interface(),
                        matches!(wg_driver.backend_kind(), BackendKind::Kernel),
                    )
                    .await
                    .context("start split driver")?;
            } else if config.split_tunnel.enabled {
                split_driver
                    .start_without_wireguard()
                    .await
                    .context("start split driver")?;
            }
            (Some(split_driver), split_marker)
        } else if config.split_tunnel.enabled {
            return Err(anyhow!("split_tunnel.enabled requires iptables manager"));
        } else {
            let (marker, _) = IpSetBackedMarker::new(
                config.split_tunnel.mark_cn,
                config.split_tunnel.mark_default,
            );
            (None, marker)
        };

    // DNS forwarder. The `dns_settings` row is the runtime source of
    // truth — the toml [dns] block is documentation / initial seed
    // only. The P7 migration seeds the row with DnsConfig::default() so
    // first-boot behaviour is unchanged; any operator change made via
    // PUT /api/dns is authoritative on every subsequent start. WG is
    // borrowed for subnet-derived bind defaults and to reserve the
    // secondary bind in IPAM. Failures here are non-fatal — the rest
    // of the data plane keeps running.
    let mut dns_settings = nsp_db::dns::load_dns_settings_with_state(&pool)
        .await
        .context("load dns_settings")?;
    if should_seed_dns_settings_from_toml(&dns_settings, &config.dns) {
        nsp_db::dns::save_dns_settings_with_state(&pool, &config.dns, true)
            .await
            .context("seed dns_settings from nsp.toml")?;
        dns_settings = nsp_db::dns::load_dns_settings_with_state(&pool)
            .await
            .context("reload dns_settings after nsp.toml seed")?;
        tracing::info!("seeded dns_settings from nsp.toml [dns] block (first init)");
    }
    let dns_cfg = dns_settings.config;
    // Always construct the driver — even when DNS is disabled at boot —
    // so PUT /api/dns can bring listeners up without a process restart.
    // `DnsDriver::spawn` with `enabled = false` returns an Arc with no
    // listeners; `apply()` later promotes it to an active configuration.
    //
    // P2.8: if spawn fails (e.g. WG IPAM reservation rejected, bind
    // conflict on the configured ports) we install a `DnsDriver::disabled`
    // placeholder instead of `None`. The persisted `dns_cfg` is dropped
    // for this run, but the operator can `PUT /api/dns` with a corrected
    // configuration and `apply()` will spawn listeners from the disabled
    // state. Without this fallback, the API would return 503 on every
    // PUT and the only recovery would be a process restart.
    let dns_driver: Option<Arc<DnsDriver>> = match DnsDriver::spawn(&dns_cfg, wg.as_ref()).await {
        Ok(d) => {
            if dns_cfg.enabled {
                tracing::info!("dns forwarder started");
            } else {
                tracing::info!("dns forwarder registered (disabled by config)");
            }
            Some(d)
        }
        Err(err) => {
            tracing::warn!(
                %err,
                "dns forwarder spawn failed; installing disabled placeholder so PUT /api/dns can recover without process restart"
            );
            Some(DnsDriver::disabled(wg.as_ref()))
        }
    };

    // The api lockdown switch and the control-center poller are
    // **independent**. Log both up front so an operator can
    // immediately see which combination is in effect without
    // hunting through later log lines. See `docs/api-lockdown.md`
    // for all six valid combinations.
    tracing::info!(
        api = ?config.security.api,
        listener_will_bind = config.security.api.binds_listener(),
        control_enabled = config.control.enabled,
        "admin surface configured",
    );

    let obfuscation_policy = Arc::new(std::sync::RwLock::new(config.obfuscation.clone()));
    let mut app_state = nsp_api::AppState::from_db(
        pool.clone(),
        master_key.clone(),
        config.security.jwt_ttl_secs,
        VERSION,
    )
    .await
    .context("load managed enrollment")?
    .with_api_mode(config.security.api)
    .with_obfuscation(ObfuscationApiState {
        policy: obfuscation_policy.clone(),
        cert_source: cert_source_for_config(&config.tls),
    });
    if let Some(wg) = wg.clone() {
        app_state = app_state.with_wg(wg);
    }
    if let Some(mgr) = iptables.clone() {
        app_state = app_state.with_iptables(mgr);
    }
    if let Some(split) = split_driver.clone() {
        app_state = app_state.with_split_driver(split);
    }
    if let Some(dns) = dns_driver.clone() {
        app_state = app_state.with_dns_driver(dns);
    }

    let outline_exporter = outline_metrics::Exporter::new(&config.shadowsocks);
    let ss_driver: Option<SsDriver> = if config.shadowsocks.enabled {
        let mut ss_cfg = ss_driver_config_from_proxy_config(&config, tc_manager);
        ss_cfg.outline_metrics = outline_exporter
            .as_ref()
            .map(|exporter| exporter.metrics.clone());
        let ss = SsDriver::with_marker(
            ss_cfg,
            pool.clone(),
            master_key.clone(),
            split_marker.clone(),
        );
        ss.spawn().await.context("spawn ss driver")?;
        app_state = app_state.with_ss_driver(ss.clone());
        Some(ss)
    } else {
        tracing::info!("shadowsocks driver disabled by config");
        None
    };

    let proxy_driver: Option<ProxyDriver> = if config.proxy.enabled {
        let host = config
            .http
            .domain
            .clone()
            .unwrap_or_else(|| config.proxy.bind.to_string());
        let mut proxy_cfg = ProxyDriverConfig::new(
            config.proxy.bind,
            config.proxy.socks5_port,
            config.proxy.http_port,
            host,
            config.proxy.apply_debounce_ms,
        );
        proxy_cfg.block_private_destinations = config.proxy.block_private_destinations;
        proxy_cfg.max_inflight = config.proxy.max_inflight;
        let proxy = ProxyDriver::with_marker(
            proxy_cfg,
            pool.clone(),
            master_key.clone(),
            split_marker.clone(),
        );
        match proxy.start().await {
            Ok(()) => tracing::info!("proxy driver up"),
            Err(err) => {
                // Refuse to fail the whole startup when the proxy
                // ports are unavailable — the operator can fix the
                // bind via /api/settings or env and restart, but other
                // protocols should keep working in the meantime.
                tracing::warn!(%err, "proxy spawn failed; driver registered in paused state");
            }
        }
        app_state = app_state.with_proxy(proxy.clone());
        Some(proxy)
    } else {
        tracing::info!("proxy driver disabled by config");
        None
    };

    // Background reconciler: converges drivers toward the DB-desired
    // state whenever the API writes or a driver comes up. Drivers are
    // handed the notifier so they can wake the loop after `start`.
    let mut reconcile_targets: Vec<Arc<dyn ReconcileTarget>> = Vec::new();
    if let Some(ss) = ss_driver.clone() {
        reconcile_targets.push(Arc::new(ss) as Arc<dyn ReconcileTarget>);
    }
    if let Some(wg) = wg.clone() {
        reconcile_targets.push(Arc::new(wg) as Arc<dyn ReconcileTarget>);
    }
    if let Some(p) = proxy_driver.clone() {
        reconcile_targets.push(Arc::new(p) as Arc<dyn ReconcileTarget>);
    }
    if let Some(tunnel) = upstream.clone() {
        reconcile_targets.push(Arc::new(UpstreamReconcile {
            tunnel,
            split: split_driver.clone(),
            routes_pending: tokio::sync::Mutex::new(false),
        }));
    }
    let (reconciler, reconciler_task) =
        spawn_reconciler(reconcile_targets, ReconcilerConfig::default());
    let notify = reconciler.notify_handle();
    if let Some(ss) = ss_driver.as_ref() {
        ss.set_reconcile_notify(notify.clone()).await;
    }
    if let Some(wg) = wg.as_ref() {
        wg.set_reconcile_notify(notify.clone()).await;
    }
    if let Some(p) = proxy_driver.as_ref() {
        p.set_reconcile_notify(notify.clone()).await;
    }
    app_state = app_state.with_reconciler(reconciler);

    let state = Arc::new(app_state);
    let bind_listener = config.security.api.binds_listener();

    // Start gauge refresher once drivers are up. Independent of
    // the listener: gauges feed the in-process Prometheus recorder
    // either way; the `/metrics` route is only attached below when
    // we're actually binding a listener to expose it.
    if obs.enabled {
        obs.spawn_refresher(
            pool.clone(),
            ss_driver.clone(),
            wg.clone(),
            upstream.clone(),
            config.tls.enabled || config.obfuscation.enabled,
        )
        .context("spawn metrics refresher")?;
    }

    // Hourly SQLite backup.
    let backup_task = if config.backup.enabled {
        tracing::info!(
            dir = %config.backup.dir.display(),
            interval_secs = config.backup.interval_secs,
            retention_days = config.backup.retention_days,
            "backup scheduler enabled"
        );
        Some(backup::spawn(pool.clone(), config.backup.clone()))
    } else {
        tracing::info!("backup scheduler disabled by config");
        None
    };

    // Periodic user-expiry sweeper. Soft-disables users whose
    // `expires_at` has elapsed by clearing every protocol enable
    // flag and dropping the user's wg_peers / proxy_credentials
    // rows; per-protocol reconcilers pick up the live data-plane
    // change. The reconciler handle is threaded in so a sweep tick
    // can wake the WG / proxy drivers immediately instead of leaving
    // an expired user usable until the next periodic tick.
    let expiry_task = if config.expiry.enabled {
        tracing::info!(
            interval_secs = config.expiry.interval_secs,
            "expiry sweeper enabled"
        );
        Some(expiry::spawn(
            pool.clone(),
            config.expiry.clone(),
            state.reconciler.clone(),
        ))
    } else {
        tracing::info!("expiry sweeper disabled by config");
        None
    };

    let mut tls_bundle = if bind_listener || config.obfuscation.enabled || config.tls.enabled {
        Some(
            tls::build(&host_http, &config.tls)
                .await
                .context("listener setup")?,
        )
    } else {
        None
    };

    let service = if config.control.enabled {
        descriptor::build(
            &config,
            ss_driver.as_ref(),
            wg.as_ref(),
            tls_bundle.as_ref().and_then(|bundle| bundle.pin.as_deref()),
        )
        .await
        .context("build control service descriptor")?
    } else {
        serde_json::Value::Null
    };
    let identity = enroll::resolve(&state, &config.control, &master_key, &service)
        .await
        .context("resolve managed identity")?;
    let _managed_runtime = if identity.is_some() {
        Some(
            managed_users::start(
                pool.clone(),
                master_key.clone(),
                ss_driver.clone(),
                proxy_driver.clone(),
                wg.clone(),
                &service,
            )
            .await
            .context("start managed protocol runtime")?,
        )
    } else {
        None
    };
    let _managed_policy_runtime = if identity.is_some() {
        managed_policy::start(
            true,
            pool.clone(),
            config.clone(),
            dns_driver.clone(),
            split_driver.clone(),
            wg.clone(),
            ss_driver.clone(),
            proxy_driver.clone(),
            iptables.clone(),
            &service,
        )
        .map_err(|code| anyhow::anyhow!(code.as_str()))?
    } else {
        None
    };
    config.control.bootstrap_token = None;
    let control_task = identity
        .map(|identity| {
            control::spawn(
                pool.clone(),
                control::ServiceSource {
                    config: config.clone(),
                    quic_pin: tls_bundle.as_ref().and_then(|bundle| bundle.pin.clone()),
                },
                identity,
                control::Projectors {
                    key: master_key.data_key(),
                    users: _managed_runtime
                        .as_ref()
                        .expect("enrolled user runtime")
                        .projector
                        .clone(),
                    policy: _managed_policy_runtime
                        .as_ref()
                        .expect("enrolled policy runtime")
                        .projector
                        .clone(),
                    proxy: proxy_driver.clone(),
                },
                iptables.clone(),
                ss_driver.clone(),
                wg.clone(),
            )
        })
        .transpose()
        .context("start managed control client")?;

    let newv_tasks = newv::spawn(
        &config,
        pool.clone(),
        wg.clone(),
        ss_driver.clone(),
        dns_driver.clone(),
        upstream.clone(),
        state.reconciler.clone(),
    )
    .await
    .context("start the newv module")?;

    if let (Some(bundle), Some(wg_driver)) = (tls_bundle.as_ref(), wg.as_ref()) {
        server::publish_quic_certificate_metadata(
            wg_driver,
            bundle.tls_quic.as_ref(),
            bundle.cert_source.as_str(),
            bundle.pin.clone(),
        )
        .await;
    }

    let obfuscation_gateway = if config.tls.enabled || config.obfuscation.enabled {
        let bridge_reap =
            tunnel_reap_rx.ok_or_else(|| anyhow!("obfuscation bridge reap receiver missing"))?;
        let tls_quic = tls_bundle
            .as_ref()
            .and_then(|bundle| bundle.tls_quic.clone())
            .ok_or_else(|| anyhow!("obfuscation.enabled requires tls.enabled=true"))?;
        Some(server::ObfuscationGateway {
            config: config.obfuscation.clone(),
            policy: obfuscation_policy,
            wireguard_port: config.wireguard.port,
            tls_quic,
            psk_resolver: Arc::new(SqlitePskResolver::new(pool.clone(), master_key.clone())),
            bridge_reap,
        })
    } else {
        None
    };

    let outline_metrics_task = match &outline_exporter {
        Some(exporter) => Some(exporter.serve(&config.shadowsocks).await?),
        None => None,
    };

    // Stopped before the drivers and the pool on shutdown, so none of them
    // still serves once the pool is closed.
    let background: Vec<_> = std::iter::once(reconciler_task)
        .chain(backup_task)
        .chain(expiry_task)
        .chain(control_task)
        .chain(newv_tasks)
        .chain(outline_metrics_task)
        .collect();
    let result = if bind_listener {
        // Build the router only when we'll actually bind a
        // listener. In `Disabled` mode the entire router (and the
        // metrics route, and the SPA static assets) is skipped so
        // there is genuinely nothing inbound on this process.
        let router = nsp_api::router(state.clone());
        let router = router.layer(axum::middleware::from_fn(observability::track_http));
        let router = if obs.enabled {
            observability::attach_metrics_route(
                router,
                obs.handle.clone(),
                obs.auth.clone(),
                state.clone(),
            )
        } else {
            router
        };

        let tls_bundle = tls_bundle
            .take()
            .ok_or_else(|| anyhow!("listener TLS bundle missing"))?;
        let acceptor = tls_bundle.acceptor;
        tracing::info!(
            mode = acceptor.kind(),
            protocol = acceptor.protocol(),
            api = ?config.security.api,
            "listener mode selected",
        );
        server::serve(
            config.http.listen,
            acceptor,
            router,
            background,
            pool,
            ss_driver,
            split_driver,
            upstream,
            wg,
            proxy_driver,
            obfuscation_gateway,
        )
        .await
    } else {
        // Headless mode (`api = "disabled"`): no router, no
        // listener, no port bound. `nmap` / `ss -lntp` will not see
        // the admin port at all. The process is kept alive by the
        // background tasks (control poller, backup, metrics
        // refresher) until SIGINT/SIGTERM. This decision is purely
        // local — independent of whether the control center is
        // configured. A node with `NSP_CONTROL=false` and
        // `NSP_API=disabled` runs as a passive data plane with no
        // admin channel at all (legitimate, if unusual).
        tracing::info!("api=disabled — listener not bound; admin port is not present on this host");
        server::wait_for_shutdown_signal(
            background,
            pool,
            ss_driver,
            split_driver,
            upstream,
            wg,
            proxy_driver,
            obfuscation_gateway,
        )
        .await
    };

    if let Some(d) = dns_driver {
        d.abort().await;
    }

    // Hold `obs` (and its renewal task) alive for the whole server lifetime.
    drop(obs);
    result
}

/// Probe `iptables -V`. When present, construct the manager and run an
/// initial `reconcile` so crash-recovered rows re-appear in the kernel.
async fn probe_iptables(pool: &nsp_db::Pool) -> anyhow::Result<Arc<dyn IptablesManager>> {
    let output = tokio::process::Command::new("iptables")
        .arg("-V")
        .output()
        .await
        .context("spawn iptables -V")?;
    if !output.status.success() {
        return Err(anyhow!("iptables -V exit {:?}", output.status.code()));
    }
    let backend = Arc::new(ProcessBackend::new());
    let mgr: Arc<dyn IptablesManager> = Arc::new(DefaultManager::new(backend, pool.clone()));
    match mgr.reconcile().await {
        Ok(report) => tracing::info!(
            reinserted = report.reinserted,
            pruned = report.pruned,
            kept = report.kept,
            "iptables reconcile complete"
        ),
        Err(err) => tracing::warn!(%err, "iptables reconcile failed on boot"),
    }
    Ok(mgr)
}

fn should_seed_dns_settings_from_toml(stored: &nsp_db::dns::DnsSettings, toml: &DnsConfig) -> bool {
    !stored.initialized
        && dns_configs_equal(&stored.config, &DnsConfig::default())
        && !dns_configs_equal(toml, &DnsConfig::default())
}

fn dns_configs_equal(left: &DnsConfig, right: &DnsConfig) -> bool {
    left.enabled == right.enabled
        && left.port == right.port
        && left.primary_bind == right.primary_bind
        && left.secondary_bind == right.secondary_bind
        && left.query_timeout_ms == right.query_timeout_ms
        && dns_upstreams_equal(&left.primary_upstreams, &right.primary_upstreams)
        && dns_upstreams_equal(&left.secondary_upstreams, &right.secondary_upstreams)
        && left.hosts == right.hosts
}

fn dns_upstreams_equal(left: &[DnsUpstream], right: &[DnsUpstream]) -> bool {
    left.len() == right.len()
        && left.iter().zip(right.iter()).all(|(left, right)| {
            left.url == right.url
                && left.tls_insecure == right.tls_insecure
                && left.tls_server_name == right.tls_server_name
                && left.tls_ca == right.tls_ca
                && left.tls_client_cert == right.tls_client_cert
                && left.tls_client_key == right.tls_client_key
                && left.fallback == right.fallback
        })
}

fn cert_source_for_config(tls: &TlsConfig) -> &'static str {
    if !tls.enabled {
        "plain"
    } else if tls.acme.enabled {
        "acme"
    } else if tls.cert_path.is_some() && tls.key_path.is_some() {
        "static"
    } else {
        "self-signed"
    }
}

/// Overlay persisted settings onto `config`. Any field the user has set in
/// the singleton row takes precedence over its toml / CLI value; when the
/// row is still pristine (first boot) we push the toml `wg_subnet` back
/// into the row so subsequent boots see a consistent source of truth.
///
/// Listen ports are node configuration: the configured SS and WireGuard
/// ports are written into the row on every boot and never read back from
/// it, so the row (and the service descriptor built from it) reports the
/// ports actually in use.
async fn hydrate_config_from_settings(
    pool: &nsp_db::Pool,
    config: &mut nsp_core::config::ProxyConfig,
) -> anyhow::Result<()> {
    use nsp_db::{SettingsPatch, SettingsRepo};

    let repo = SettingsRepo::new(pool);
    let row = repo.get().await?;

    // On first boot the row carries seeded defaults (ss/wg ports) but no
    // subnet / domain. Seed those from toml so the `/api/settings` view is
    // correct on the first UI load.
    let mut seed = SettingsPatch::default();
    if row.wg_subnet.is_none() && !config.wireguard.subnet.trim().is_empty() {
        seed.wg_subnet = Some(Some(config.wireguard.subnet.clone()));
    }
    if row.domain.is_none() {
        if let Some(d) = config.http.domain.as_ref() {
            seed.domain = Some(Some(d.clone()));
        }
    }
    if row.ss_listen_port != i64::from(config.shadowsocks.port) {
        seed.ss_listen_port = Some(i64::from(config.shadowsocks.port));
    }
    if row.wg_listen_port != i64::from(config.wireguard.port) {
        seed.wg_listen_port = Some(i64::from(config.wireguard.port));
    }
    let row = if seed.is_empty() {
        row
    } else {
        repo.patch_host_seed(seed).await?
    };

    if let Some(d) = row.domain.as_ref() {
        config.http.domain = Some(d.clone());
    }
    if let Some(s) = row.wg_subnet.as_ref() {
        config.wireguard.subnet = s.clone();
    } else {
        config.wireguard.subnet = String::new();
    }
    Ok(())
}

async fn bootstrap_admin(
    pool: &nsp_db::Pool,
    password: Option<&SecretString>,
) -> anyhow::Result<()> {
    use nsp_db::{SettingsPatch, SettingsRepo};

    let settings = SettingsRepo::new(pool);
    let row = settings.get().await?;
    if row.admin_password_hash.is_some() {
        tracing::info!("admin credentials already set");
        return Ok(());
    }
    let Some(password) = password else {
        tracing::warn!(
            "no admin password configured yet; set NSP_ADMIN_PASSWORD or POST /api/auth/bootstrap in a future release"
        );
        return Ok(());
    };
    if password.expose_secret().trim().is_empty() {
        return Err(anyhow!("admin bootstrap password is empty"));
    }
    let phc = auth::hash_password(password).context("hash admin password")?;
    settings
        .patch(SettingsPatch {
            admin_password_hash: Some(phc),
            ..Default::default()
        })
        .await?;
    tracing::info!("admin bootstrap password installed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nsp_core::config::PortRange;

    #[tokio::test]
    async fn configured_shadowsocks_port_range_reaches_driver() {
        let mut config = ProxyConfig::default();
        config.shadowsocks.port = 5000;
        config.shadowsocks.port_range = PortRange {
            low: 5000,
            high: 5099,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let pool = nsp_db::open(&dir.path().join("test.db"))
            .await
            .expect("open db");
        let tc_manager = Arc::new(ShellTcManager::new(pool.clone()));
        let driver = SsDriver::new(
            ss_driver_config_from_proxy_config(&config, tc_manager),
            pool,
            Arc::new(MasterKey::disabled()),
        );

        assert_eq!(
            driver.port_range(),
            PortRange {
                low: 5000,
                high: 5099
            }
        );
    }

    #[tokio::test]
    async fn configured_shadowsocks_tc_settings_reach_driver_config() {
        let mut config = ProxyConfig::default();
        config.shadowsocks.ingress_devs = vec!["eth0".to_owned()];
        config.wireguard.wan_interface = Some("wan0".to_owned());

        let dir = tempfile::tempdir().expect("tempdir");
        let pool = nsp_db::open(&dir.path().join("test.db"))
            .await
            .expect("open db");
        let cfg = ss_driver_config_from_proxy_config(&config, Arc::new(ShellTcManager::new(pool)));

        assert_eq!(cfg.ingress_devs, ["eth0"]);
        assert_eq!(cfg.wan_interface.as_deref(), Some("wan0"));
        assert!(cfg.tc_manager.is_some());
    }

    #[tokio::test]
    async fn empty_shadowsocks_ingress_devs_still_reaches_driver_config() {
        let config = ProxyConfig::default();

        let dir = tempfile::tempdir().expect("tempdir");
        let pool = nsp_db::open(&dir.path().join("test.db"))
            .await
            .expect("open db");
        let cfg = ss_driver_config_from_proxy_config(&config, Arc::new(ShellTcManager::new(pool)));

        assert!(cfg.ingress_devs.is_empty());
        assert!(cfg.wan_interface.is_none());
        assert!(cfg.tc_manager.is_some());
    }

    #[tokio::test]
    async fn settings_hydrate_replaces_a_stored_port_with_the_configured_one() {
        let mut config = ProxyConfig::default();
        config.shadowsocks.port = 5000;
        config.shadowsocks.port_range = PortRange {
            low: 5000,
            high: 5099,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let pool = nsp_db::open(&dir.path().join("test.db"))
            .await
            .expect("open db");
        nsp_db::SettingsRepo::new(&pool)
            .patch(nsp_db::SettingsPatch {
                ss_listen_port: Some(4433),
                ..Default::default()
            })
            .await
            .expect("store settings");

        hydrate_config_from_settings(&pool, &mut config)
            .await
            .expect("hydrate settings");

        assert_eq!(config.shadowsocks.port, 5000);
        let row = nsp_db::SettingsRepo::new(&pool).get().await.expect("row");
        assert_eq!(row.ss_listen_port, 5000);
    }

    #[tokio::test]
    async fn settings_hydrate_keeps_configured_listen_ports_and_records_them() {
        let mut config = ProxyConfig::default();
        config.wireguard.port = 19740;
        config.shadowsocks.port = 4500;

        let dir = tempfile::tempdir().expect("tempdir");
        let pool = nsp_db::open(&dir.path().join("test.db"))
            .await
            .expect("open db");
        hydrate_config_from_settings(&pool, &mut config)
            .await
            .expect("hydrate settings");

        assert_eq!(config.wireguard.port, 19740);
        assert_eq!(config.shadowsocks.port, 4500);
        let row = nsp_db::SettingsRepo::new(&pool).get().await.expect("row");
        assert_eq!(row.wg_listen_port, 19740);
        assert_eq!(row.ss_listen_port, 4500);
    }

    #[tokio::test]
    async fn managed_enrollment_host_seed_does_not_mark_business_override() {
        let mut config = ProxyConfig::default();
        config.http.domain = Some("node.example.invalid".into());
        config.wireguard.subnet = "10.99.99.0/24".into();

        let dir = tempfile::tempdir().expect("tempdir");
        let pool = nsp_db::open(&dir.path().join("test.db"))
            .await
            .expect("open db");
        hydrate_config_from_settings(&pool, &mut config)
            .await
            .expect("hydrate settings");

        let marker: i64 =
            sqlx::query_scalar("SELECT business_override_written FROM settings WHERE id = 1")
                .fetch_one(&pool)
                .await
                .expect("read business override marker");
        assert_eq!(marker, 0);
    }

    #[test]
    fn should_seed_dns_settings_from_toml_only_when_uninitialized_and_toml_non_default() {
        let defaults = DnsConfig::default();
        let uninitialized = nsp_db::dns::DnsSettings {
            config: defaults.clone(),
            initialized: false,
        };
        assert!(!should_seed_dns_settings_from_toml(
            &uninitialized,
            &defaults
        ));

        let toml = DnsConfig {
            enabled: true,
            port: Some(5353),
            primary_upstreams: vec![DnsUpstream {
                url: "udp://1.1.1.1:53".into(),
                tls_insecure: false,
                tls_server_name: None,
                ..DnsUpstream::default()
            }],
            ..DnsConfig::default()
        };
        assert!(should_seed_dns_settings_from_toml(&uninitialized, &toml));

        let hosts_only = DnsConfig {
            hosts: [(
                "k.cloud.com".to_owned(),
                std::net::Ipv4Addr::new(22, 0, 0, 1),
            )]
            .into(),
            ..DnsConfig::default()
        };
        assert!(should_seed_dns_settings_from_toml(
            &uninitialized,
            &hosts_only
        ));

        let stored_non_default = nsp_db::dns::DnsSettings {
            config: DnsConfig {
                port: Some(53),
                ..DnsConfig::default()
            },
            initialized: false,
        };
        assert!(!should_seed_dns_settings_from_toml(
            &stored_non_default,
            &toml
        ));

        let initialized = nsp_db::dns::DnsSettings {
            config: DnsConfig {
                port: Some(53),
                ..DnsConfig::default()
            },
            initialized: true,
        };
        assert!(!should_seed_dns_settings_from_toml(&initialized, &toml));
    }

    #[test]
    fn existing_non_default_dns_settings_block_toml_seed_after_upgrade() {
        let stored = nsp_db::dns::DnsSettings {
            config: DnsConfig {
                enabled: true,
                port: Some(5300),
                primary_bind: Some("127.0.0.1".parse().unwrap()),
                primary_upstreams: vec![DnsUpstream {
                    url: "udp://9.9.9.9:53".into(),
                    tls_insecure: false,
                    tls_server_name: None,
                    ..DnsUpstream::default()
                }],
                ..DnsConfig::default()
            },
            initialized: false,
        };
        let toml = DnsConfig {
            enabled: true,
            port: Some(5353),
            primary_upstreams: vec![DnsUpstream {
                url: "udp://1.1.1.1:53".into(),
                tls_insecure: false,
                tls_server_name: None,
                ..DnsUpstream::default()
            }],
            ..DnsConfig::default()
        };

        assert!(!should_seed_dns_settings_from_toml(&stored, &toml));
    }

    #[test]
    fn dns_config_equality_covers_persisted_seed_fields() {
        let defaults = DnsConfig::default();
        assert!(dns_configs_equal(&defaults, &DnsConfig::default()));

        let changed = DnsConfig {
            port: Some(53),
            ..DnsConfig::default()
        };
        assert!(!dns_configs_equal(&changed, &defaults));
    }
}
