//! Shared router state. Cheap to clone via `Arc`.

use std::sync::Arc;

use dns_driver::DnsDriver;
use nsp_core::config::{ApiMode, ObfuscationMode};
use nsp_core::crypto::{JwtKey, MasterKey};
use nsp_core::ReconcilerHandle;
use nsp_db::Pool;
use nsp_netctl::IptablesManager;
use nsp_proxy_driver::ProxyDriver;
use nsp_split_driver::SplitDriverHandle;
use nsp_ss_driver::SsDriver;
use nsp_wg_driver::WgDriver;

use crate::throttle::LoginThrottle;

pub struct AppState {
    pub db: Pool,
    pub jwt_key: JwtKey,
    /// Master key is retained only for deriving further subkeys on demand.
    pub master_key: Arc<MasterKey>,
    pub jwt_ttl_secs: u64,
    pub version: &'static str,
    /// Populated once the Shadowsocks driver has been constructed.
    /// `None` during bootstrap or when the driver is disabled.
    pub ss_driver: Option<SsDriver>,
    /// Optional WireGuard driver. `None` when WG is disabled by config.
    pub wg: Option<WgDriver>,
    /// Optional SOCKS5 + HTTP CONNECT proxy driver. `None` when the
    /// proxy is disabled by config.
    pub proxy: Option<ProxyDriver>,
    /// DNS forwarder driver handle. Populated for the lifetime of the
    /// process even when the config has `enabled = false`, so PUT
    /// /api/dns can bring listeners up without a restart.
    /// `None` only during tests / bootstrap that skip the DNS wiring.
    pub dns_driver: Option<Arc<DnsDriver>>,
    /// Unified iptables manager. `None` when the host lacks the `iptables`
    /// binary or the necessary capabilities; the `/api/iptables/*` routes
    /// return 503 in that case.
    pub iptables: Option<Arc<dyn IptablesManager>>,
    /// Optional split-tunnel runtime. `None` when no split driver was
    /// constructed for this process.
    pub split_driver: Option<Arc<dyn SplitDriverHandle>>,
    /// Handle to the background reconciler. API writers poke it after a
    /// successful DB update so the convergence loop runs without waiting
    /// for the periodic tick. `None` during tests or bootstrap.
    pub reconciler: Option<ReconcilerHandle>,
    /// Lockdown stance for the `/api/*` surface. Applied at the
    /// router level via the `enforce_api_mode` middleware.
    pub api_mode: ApiMode,
    /// Serializes the `PUT /api/dns` flow (load → save → apply →
    /// rollback) so two concurrent writers cannot interleave their
    /// rollbacks. Without this lock, A's rollback can overwrite B's
    /// successful apply when both observe the same prior snapshot.
    /// Held ONLY for the duration of one PUT request; reads and every
    /// other handler are unaffected.
    pub dns_put_lock: tokio::sync::Mutex<()>,
    pub obfuscation: ObfuscationApiState,
    /// Rate limiter for `POST /api/auth/login`. Shared across the process so
    /// the global cap bounds total argon2 work regardless of which router
    /// clone serves a request.
    pub login_throttle: Arc<LoginThrottle>,
}

#[derive(Debug, Clone)]
pub struct ObfuscationApiState {
    pub enabled: bool,
    pub listen: std::net::SocketAddr,
    pub upstream: std::net::SocketAddr,
    pub mode: ObfuscationMode,
    pub cert_source: &'static str,
}

impl Default for ObfuscationApiState {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: std::net::SocketAddr::from(([0, 0, 0, 0], 443)),
            upstream: std::net::SocketAddr::from(([127, 0, 0, 1], 51820)),
            mode: ObfuscationMode::Auto,
            cert_source: "disabled",
        }
    }
}

impl AppState {
    pub fn new(
        db: Pool,
        master_key: Arc<MasterKey>,
        jwt_ttl_secs: u64,
        version: &'static str,
    ) -> Self {
        let jwt_key = master_key.jwt_key();
        Self {
            db,
            jwt_key,
            master_key,
            jwt_ttl_secs,
            version,
            ss_driver: None,
            wg: None,
            proxy: None,
            dns_driver: None,
            iptables: None,
            split_driver: None,
            reconciler: None,
            api_mode: ApiMode::default(),
            dns_put_lock: tokio::sync::Mutex::new(()),
            obfuscation: ObfuscationApiState::default(),
            login_throttle: Arc::new(LoginThrottle::new()),
        }
    }

    pub fn with_api_mode(mut self, mode: ApiMode) -> Self {
        self.api_mode = mode;
        self
    }

    pub fn with_ss_driver(mut self, ss: SsDriver) -> Self {
        self.ss_driver = Some(ss);
        self
    }

    pub fn with_wg(mut self, wg: WgDriver) -> Self {
        self.wg = Some(wg);
        self
    }

    pub fn with_proxy(mut self, proxy: ProxyDriver) -> Self {
        self.proxy = Some(proxy);
        self
    }

    pub fn with_dns_driver(mut self, dns: Arc<DnsDriver>) -> Self {
        self.dns_driver = Some(dns);
        self
    }

    pub fn with_iptables(mut self, mgr: Arc<dyn IptablesManager>) -> Self {
        self.iptables = Some(mgr);
        self
    }

    pub fn with_split_driver(mut self, driver: Arc<dyn SplitDriverHandle>) -> Self {
        self.split_driver = Some(driver);
        self
    }

    pub fn with_reconciler(mut self, handle: ReconcilerHandle) -> Self {
        self.reconciler = Some(handle);
        self
    }

    pub fn with_obfuscation(mut self, state: ObfuscationApiState) -> Self {
        self.obfuscation = state;
        self
    }

    /// Poke the reconciler if one is wired. Idempotent and cheap — safe to
    /// call after every DB write.
    pub fn notify_reconciler(&self) {
        if let Some(r) = self.reconciler.as_ref() {
            r.notify();
        }
    }
}
