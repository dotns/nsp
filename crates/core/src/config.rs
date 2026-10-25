//! Runtime configuration for nsp.
//!
//! Layering (loaded in `nsp::main`, highest precedence last):
//! `Defaults -> /etc/nsp/nsp.toml -> NSP_* env / CLI args`.

use std::{
    collections::{BTreeMap, HashSet},
    fmt,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
};

use ipnetwork::IpNetwork;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};

/// Fully resolved configuration after figment merging.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ProxyConfig {
    /// HTTP / TLS listener binding.
    #[serde(default)]
    pub http: HttpConfig,
    /// TLS / ACME settings.
    #[serde(default)]
    pub tls: TlsConfig,
    /// Persistent state location.
    #[serde(default)]
    pub storage: StorageConfig,
    /// Master-key + auth material.
    #[serde(default)]
    pub security: SecurityConfig,
    /// Shadowsocks data plane (stub in M1).
    #[serde(default)]
    pub shadowsocks: ShadowsocksConfig,
    /// WireGuard data plane (stub in M1).
    #[serde(default)]
    pub wireguard: WireguardConfig,
    /// Owned upstream WireGuard client tunnel.
    #[serde(default)]
    pub upstream: UpstreamConfig,
    /// QUIC/TLS obfuscation gateway in front of WireGuard.
    #[serde(default)]
    pub obfuscation: ObfuscationConfig,
    /// Split-tunnel policy-routing data plane.
    #[serde(default)]
    pub split_tunnel: SplitTunnelConfig,
    /// DNS forwarder data plane.
    #[serde(default)]
    pub dns: DnsConfig,
    /// SOCKS5 + HTTP CONNECT proxy data plane.
    #[serde(default)]
    pub proxy: ProxyServerConfig,
    /// Structured logging.
    #[serde(default)]
    pub logging: LoggingConfig,
    /// Observability (Prometheus /metrics).
    #[serde(default)]
    pub metrics: MetricsConfig,
    /// SQLite online backup scheduler.
    #[serde(default)]
    pub backup: BackupConfig,
    /// Periodic user-expiry reconciler. Sweeps `users.expires_at` and
    /// soft-disables expired rows by clearing every protocol flag.
    #[serde(default)]
    pub expiry: ExpiryConfig,
    /// Reverse-API control-center poller. When `enabled = true` the binary
    /// periodically pulls settings + user list from a remote control plane
    /// and reconciles them into the local SQLite database.
    #[serde(default)]
    pub control: ControlConfig,
    #[serde(default)]
    pub newv: NewvConfig,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ProxyConfigUnchecked {
    http: HttpConfig,
    tls: TlsConfig,
    storage: StorageConfig,
    security: SecurityConfig,
    shadowsocks: ShadowsocksConfig,
    wireguard: WireguardConfig,
    upstream: UpstreamConfig,
    obfuscation: ObfuscationConfig,
    split_tunnel: SplitTunnelConfig,
    dns: DnsConfig,
    proxy: ProxyServerConfig,
    logging: LoggingConfig,
    metrics: MetricsConfig,
    backup: BackupConfig,
    expiry: ExpiryConfig,
    control: ControlConfig,
    newv: NewvConfig,
}

impl From<ProxyConfigUnchecked> for ProxyConfig {
    fn from(value: ProxyConfigUnchecked) -> Self {
        Self {
            http: value.http,
            tls: value.tls,
            storage: value.storage,
            security: value.security,
            shadowsocks: value.shadowsocks,
            wireguard: value.wireguard,
            upstream: value.upstream,
            obfuscation: value.obfuscation,
            split_tunnel: value.split_tunnel,
            dns: value.dns,
            proxy: value.proxy,
            logging: value.logging,
            metrics: value.metrics,
            backup: value.backup,
            expiry: value.expiry,
            control: value.control,
            newv: value.newv,
        }
    }
}

impl<'de> Deserialize<'de> for ProxyConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let config = Self::from(ProxyConfigUnchecked::deserialize(deserializer)?);
        config.validate().map_err(serde::de::Error::custom)?;
        Ok(config)
    }
}

impl ProxyConfig {
    pub fn validate(&self) -> Result<(), String> {
        self.wireguard.validate()?;
        self.validate_upstream()?;
        self.obfuscation.validate()?;
        self.split_tunnel.validate()?;
        self.validate_outline_metrics()?;
        self.validate_newv()
    }

    /// Validate the standalone Outline metrics listener after config overrides.
    pub fn validate_outline_metrics(&self) -> Result<(), String> {
        let ss = &self.shadowsocks;
        if !ss.outline_compat {
            return Ok(());
        }
        if !ss.enabled {
            return Err("shadowsocks.outline_compat requires shadowsocks.enabled".into());
        }
        let addr = ss
            .metrics_listen
            .ok_or("shadowsocks.outline_compat requires shadowsocks.metrics_listen")?;
        let port = addr.port();
        if port == 0
            || (ss.port_range.low..=ss.port_range.high).contains(&port)
            || port == ss.port
            || port == self.http.listen.port()
            || port == self.wireguard.port
            || port == self.upstream.listen_port
            || (self.newv.enabled
                && self.newv.mode == NewvMode::Wg
                && (port == self.newv.listen.port()
                    || self
                        .newv
                        .metrics_listen
                        .is_some_and(|addr| addr.port() == port)))
        {
            return Err(
                "shadowsocks.metrics_listen requires a nonzero, non-conflicting port".into(),
            );
        }
        Ok(())
    }

    /// Check again after environment, CLI and persisted split settings overrides.
    pub fn validate_upstream(&self) -> Result<(), String> {
        let upstream = &self.upstream;
        if !upstream.enabled {
            if self.split_tunnel.interface_default.trim() == upstream.interface {
                return Err("split_tunnel.interface_default requires upstream.enabled".into());
            }
            return Ok(());
        }
        upstream.validate()?;
        if upstream.interface == self.wireguard.interface
            || upstream.interface == self.split_tunnel.interface_cn.trim()
        {
            return Err(
                "upstream.interface clashes with wireguard or split_tunnel.interface_cn".into(),
            );
        }
        if upstream.listen_port != 0 && upstream.listen_port == self.wireguard.port {
            return Err("upstream.listen_port clashes with wireguard.port".into());
        }
        Ok(())
    }

    /// Checks the `[newv]` section against the rest of the configuration.
    /// Run again after command-line and environment overrides.
    pub fn validate_newv(&self) -> Result<(), String> {
        let newv = &self.newv;
        if !newv.enabled {
            return Ok(());
        }
        if self.control.enabled {
            return Err("newv.enabled cannot be combined with control.enabled".to_owned());
        }
        if newv.mode == NewvMode::Ol {
            if !self.shadowsocks.enabled {
                return Err("newv.mode ol requires shadowsocks.enabled".into());
            }
            if newv.route_id.as_deref().is_none_or(|id| {
                id.rsplit_once(':').is_none_or(|(host, port)| {
                    host.is_empty() || port.parse::<u16>().map_or(true, |p| p == 0)
                })
            }) {
                return Err("newv.mode ol requires newv.route_id in host:port form".into());
            }
            if newv
                .line_api_key
                .as_ref()
                .is_none_or(|s| s.expose_secret().is_empty())
            {
                return Err("newv.mode ol requires newv.line_api_key".into());
            }
            return newv.ol.validate();
        }
        if !self.wireguard.enabled {
            return Err("newv.enabled requires wireguard.enabled".to_owned());
        }
        if newv
            .verify_key
            .as_ref()
            .is_none_or(|key| key.expose_secret().is_empty())
        {
            return Err("newv.enabled requires a non-empty newv.verify_key".to_owned());
        }
        if newv.peer_rate_kbps > 1_000_000 {
            return Err("newv.peer_rate_kbps must be between 0 and 1000000".to_owned());
        }
        if newv.line_api_url.is_some() && newv.line_api_key.is_none() {
            return Err("newv.line_api_url requires newv.line_api_key".to_owned());
        }
        let reports = newv.report_url.is_some() || newv.line_api_url.is_some();
        if reports && self.newv_route_id().is_none() {
            return Err("newv reports need newv.route_id or http.domain".to_owned());
        }
        Ok(())
    }

    /// Line id sent in the newv reports: `newv.route_id`, otherwise
    /// `<http.domain>:<wireguard.port>`.
    pub fn newv_route_id(&self) -> Option<String> {
        self.newv.route_id.clone().or_else(|| {
            self.http
                .domain
                .as_ref()
                .map(|domain| format!("{domain}:{}", self.wireguard.port))
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct HttpConfig {
    pub listen: SocketAddr,
    pub domain: Option<String>,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([0, 0, 0, 0], 443)),
            domain: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct StorageConfig {
    pub db_path: PathBuf,
    pub work_dir: PathBuf,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            db_path: PathBuf::from("/work/data/proxy.db"),
            work_dir: PathBuf::from("/work"),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SecurityConfig {
    /// 32-byte master key, base64-encoded. Required at runtime; optional in
    /// deserialization so that `--generate-key` and default configs work.
    #[serde(
        default,
        deserialize_with = "de_opt_secret",
        serialize_with = "ser_opt_secret"
    )]
    pub master_key: Option<SecretString>,
    /// Admin password; consumed on first startup then discarded.
    #[serde(
        default,
        deserialize_with = "de_opt_secret",
        serialize_with = "ser_opt_secret"
    )]
    pub admin_password: Option<SecretString>,
    /// JWT lifetime in seconds.
    #[serde(default = "default_jwt_ttl")]
    pub jwt_ttl_secs: u64,
    /// Explicit local-development escape hatch for running without a master key.
    #[serde(default)]
    pub allow_insecure_no_master_key: bool,
    /// Second explicit override that, together with
    /// `allow_insecure_no_master_key`, permits binding the admin listener on
    /// a non-loopback address while data-at-rest encryption is disabled.
    /// Without it the binary refuses a non-loopback bind in no-master-key
    /// mode, so an insecure dev instance is not accidentally exposed.
    #[serde(default)]
    pub allow_insecure_public_bind: bool,
    /// Lockdown stance for the `/api/*` surface. Independent of
    /// any control-center configuration; see `docs/api-lockdown.md`.
    #[serde(default)]
    pub api: ApiMode,
}

/// What the `/api/*` admin surface is allowed to do. Set via the
/// node's local environment (`NSP_API`) — never via the
/// reverse-API control center, which bypasses the API entirely
/// and writes through repos directly.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
#[clap(rename_all = "lowercase")]
pub enum ApiMode {
    /// (Default) Full read/write admin surface. The bundled SPA
    /// works as expected.
    #[default]
    Enabled,
    /// Read-only: only `GET` / `HEAD` / `OPTIONS` are accepted on
    /// `/api/*`. All other methods return `403 Forbidden`. The SPA
    /// still loads and shows current state but cannot mutate it.
    Readonly,
    /// Fully disabled: the HTTP listener is not bound at all. The
    /// admin port doesn't appear in `ss -lntp` / `nmap` output.
    /// Background tasks (control poller, backup, metrics
    /// refresher) keep running until SIGINT/SIGTERM.
    Disabled,
}

impl ApiMode {
    #[must_use]
    pub fn allows_writes(self) -> bool {
        matches!(self, Self::Enabled)
    }

    #[must_use]
    pub fn is_disabled(self) -> bool {
        matches!(self, Self::Disabled)
    }

    /// True when the binary should bind the HTTP listener (admin
    /// API + SPA static assets) at startup. False only for
    /// `Disabled`. Kept as a method so the gating decision lives
    /// next to the enum and can be tested without a full main.
    ///
    /// **Independent of any control-center configuration.** A node
    /// with `NSP_CONTROL=false` and `NSP_API=disabled` runs truly
    /// headless (background tasks only). A node with
    /// `NSP_CONTROL=true` and `NSP_API=enabled` runs both an
    /// inbound admin surface AND an outbound poller.
    #[must_use]
    pub fn binds_listener(self) -> bool {
        !matches!(self, Self::Disabled)
    }
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            master_key: None,
            admin_password: None,
            jwt_ttl_secs: default_jwt_ttl(),
            allow_insecure_no_master_key: false,
            allow_insecure_public_bind: false,
            api: ApiMode::default(),
        }
    }
}

fn default_jwt_ttl() -> u64 {
    15 * 60
}

fn de_opt_secret<'de, D>(d: D) -> Result<Option<SecretString>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(d)?.map(SecretString::from))
}

fn ser_opt_secret<S>(value: &Option<SecretString>, s: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    // The config loader serializes defaults (always `None`) as the bottom
    // layer for figment merging. Any other caller attempting to serialize a
    // populated secret is a bug: fail loudly rather than silently drop it.
    match value {
        None => s.serialize_none(),
        Some(_) => Err(serde::ser::Error::custom(
            "refusing to serialize populated SecretString",
        )),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub low: u16,
    pub high: u16,
}

impl PortRange {
    fn parse(value: &str) -> Result<Self, String> {
        if value.is_empty() {
            return Err("empty".to_owned());
        }

        let Some((low, high)) = value.split_once('-') else {
            return Err("missing dash".to_owned());
        };
        if high.contains('-') {
            return Err("expected one dash".to_owned());
        }

        let low = parse_port_range_component("low", low)?;
        let high = parse_port_range_component("high", high)?;
        if low > high {
            return Err("low > high".to_owned());
        }

        Ok(Self { low, high })
    }
}

impl Default for PortRange {
    fn default() -> Self {
        Self {
            low: 4433,
            high: 4633,
        }
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.low, self.high)
    }
}

impl<'de> Deserialize<'de> for PortRange {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(|err| {
            serde::de::Error::custom(format!("invalid port range '{}': {}", value, err))
        })
    }
}

impl Serialize for PortRange {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

fn parse_port_range_component(name: &str, component: &str) -> Result<u16, String> {
    if component.is_empty() || !component.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!("{name} is non-numeric"));
    }

    let port = component
        .parse::<u32>()
        .map_err(|_| format!("{name} outside 1..=65535"))?;
    if !(1..=u32::from(u16::MAX)).contains(&port) {
        return Err(format!("{name} outside 1..=65535"));
    }

    Ok(port as u16)
}

#[derive(Debug, Clone, Deserialize)]
struct ShadowsocksConfigDef {
    #[serde(default = "default_true")]
    limit_upload: bool,
    #[serde(default)]
    tc_active_only: bool,
    #[serde(default = "default_ss_tc_active_window_secs")]
    tc_active_window_secs: u64,
    #[serde(default)]
    dns_server: Option<SocketAddr>,
    enabled: bool,
    bind: IpAddr,
    port: u16,
    #[serde(default)]
    port_range: PortRange,
    #[serde(default)]
    ingress_devs: Vec<String>,
    #[serde(default = "default_ss_apply_debounce_ms")]
    apply_debounce_ms: u64,
    #[serde(default)]
    outline_compat: bool,
    #[serde(default)]
    metrics_listen: Option<SocketAddr>,
    #[serde(default)]
    metrics_allow_from: Vec<IpNetwork>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ShadowsocksConfig {
    pub limit_upload: bool,
    pub tc_active_only: bool,
    pub tc_active_window_secs: u64,
    pub dns_server: Option<SocketAddr>,
    pub enabled: bool,
    pub bind: IpAddr,
    pub port: u16,
    #[serde(default)]
    pub port_range: PortRange,
    #[serde(default)]
    pub ingress_devs: Vec<String>,
    /// Debounce window (ms) for coalescing apply bursts.
    #[serde(default = "default_ss_apply_debounce_ms")]
    pub apply_debounce_ms: u64,
    #[serde(default)]
    pub outline_compat: bool,
    #[serde(default)]
    pub metrics_listen: Option<SocketAddr>,
    #[serde(default)]
    pub metrics_allow_from: Vec<IpNetwork>,
}

impl<'de> Deserialize<'de> for ShadowsocksConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let cfg = ShadowsocksConfigDef::deserialize(deserializer)?;
        if !(1..=300).contains(&cfg.tc_active_window_secs) {
            return Err(serde::de::Error::custom(
                "shadowsocks tc_active_window_secs must be in 1..=300",
            ));
        }
        let cfg = Self {
            outline_compat: cfg.outline_compat,
            metrics_listen: cfg.metrics_listen,
            metrics_allow_from: cfg.metrics_allow_from,
            limit_upload: cfg.limit_upload,
            tc_active_only: cfg.tc_active_only,
            tc_active_window_secs: cfg.tc_active_window_secs,
            dns_server: cfg.dns_server,
            enabled: cfg.enabled,
            bind: cfg.bind,
            port: cfg.port,
            port_range: cfg.port_range,
            ingress_devs: normalize_ingress_devs(cfg.ingress_devs)
                .map_err(serde::de::Error::custom)?,
            apply_debounce_ms: cfg.apply_debounce_ms,
        };
        cfg.validate_port_in_range()
            .map_err(serde::de::Error::custom)?;
        Ok(cfg)
    }
}

impl Default for ShadowsocksConfig {
    fn default() -> Self {
        Self {
            outline_compat: false,
            metrics_listen: None,
            metrics_allow_from: Vec::new(),
            limit_upload: true,
            tc_active_only: false,
            tc_active_window_secs: default_ss_tc_active_window_secs(),
            dns_server: None,
            enabled: false,
            bind: IpAddr::from([0, 0, 0, 0]),
            port: 4433,
            port_range: PortRange::default(),
            ingress_devs: Vec::new(),
            apply_debounce_ms: default_ss_apply_debounce_ms(),
        }
    }
}

impl ShadowsocksConfig {
    pub fn validate_port_in_range(&self) -> Result<(), String> {
        if self.port < self.port_range.low || self.port > self.port_range.high {
            return Err(format!(
                "shadowsocks port {} is outside port_range {}",
                self.port, self.port_range
            ));
        }

        Ok(())
    }

    pub fn validate_port_range(&self) -> Result<(), String> {
        self.validate_port_in_range()
    }
}

fn default_true() -> bool {
    true
}

fn default_ss_tc_active_window_secs() -> u64 {
    120
}

fn default_ss_apply_debounce_ms() -> u64 {
    500
}

fn normalize_ingress_devs(devs: Vec<String>) -> Result<Vec<String>, String> {
    let mut seen = HashSet::new();
    let mut normalized = Vec::with_capacity(devs.len());
    for dev in devs {
        let dev = dev.trim().to_owned();
        if dev.is_empty() {
            return Err("shadowsocks ingress_devs entry is empty".to_owned());
        }
        if !seen.insert(dev.clone()) {
            tracing::warn!(
                target: "nsp::config",
                dev,
                "duplicate shadowsocks ingress_devs entry; skipping"
            );
            continue;
        }
        normalized.push(dev);
    }
    Ok(normalized)
}

/// SOCKS5 + HTTP CONNECT proxy. Disabled by default — exposing a proxy
/// on a public interface is a high-blast-radius decision and the
/// operator must opt in explicitly.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ProxyServerConfig {
    pub enabled: bool,
    pub bind: IpAddr,
    pub socks5_port: u16,
    pub http_port: u16,
    /// Debounce window (ms) for coalescing apply bursts.
    #[serde(default = "default_proxy_apply_debounce_ms")]
    pub apply_debounce_ms: u64,
    /// Also reject RFC1918 / IPv6 ULA CONNECT destinations. Default
    /// `false`: typical deployment lets users reach LAN / WG-internal
    /// hosts. Flip to `true` for "public internet only".
    #[serde(default)]
    pub block_private_destinations: bool,
    /// Global concurrent-connection ceiling shared across both
    /// listeners. `0` falls back to the driver default.
    #[serde(default = "default_proxy_max_inflight")]
    pub max_inflight: usize,
}

impl Default for ProxyServerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: IpAddr::from([0, 0, 0, 0]),
            socks5_port: 1080,
            http_port: 8080,
            apply_debounce_ms: default_proxy_apply_debounce_ms(),
            block_private_destinations: false,
            max_inflight: default_proxy_max_inflight(),
        }
    }
}

fn default_proxy_apply_debounce_ms() -> u64 {
    500
}

fn default_proxy_max_inflight() -> usize {
    4096
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct WireguardConfig {
    pub enabled: bool,
    pub port: u16,
    pub subnet: String,
    pub interface: String,
    /// Egress interface used by the baseline MASQUERADE rule. Leave unset to
    /// let the driver auto-detect the default-route interface at spawn time.
    #[serde(default)]
    pub wan_interface: Option<String>,
    /// Data-plane backend selector: `kernel` (in-kernel `wireguard`
    /// module driven via netlink, **default**), `userspace` (in-process
    /// gotatun + TUN), or `auto` (prefer kernel, fall back to
    /// userspace when its preconditions are missing).
    #[serde(default = "default_wg_backend")]
    pub backend: String,
    #[serde(default = "default_wg_max_peers_per_user")]
    pub max_peers_per_user: u32,
    /// Server private key, base64 of 32 bytes. When set it replaces the
    /// stored or generated key, for clients issued configs for a key
    /// chosen elsewhere.
    #[serde(
        default,
        deserialize_with = "de_opt_secret",
        serialize_with = "ser_opt_secret"
    )]
    pub private_key: Option<SecretString>,
    /// Clamp the MSS of TCP SYNs through the WireGuard interface to this
    /// value (536..=1460), for clients behind links with a smaller MTU.
    #[serde(default)]
    pub tcp_mss: Option<u16>,
    /// Send client DNS (UDP 53) addressed to anything but the node itself
    /// to this address, normally the DNS forwarder's primary bind.
    #[serde(default)]
    pub dns_redirect: Option<Ipv4Addr>,
}

impl Default for WireguardConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            port: 51820,
            subnet: "10.255.0.0/16".to_owned(),
            interface: "wg0".to_owned(),
            wan_interface: None,
            backend: default_wg_backend(),
            max_peers_per_user: default_wg_max_peers_per_user(),
            private_key: None,
            tcp_mss: None,
            dns_redirect: None,
        }
    }
}

fn default_wg_backend() -> String {
    "kernel".to_owned()
}

fn default_wg_max_peers_per_user() -> u32 {
    5
}

impl WireguardConfig {
    /// The configured server private key, decoded.
    pub fn server_private_key(&self) -> Result<Option<[u8; 32]>, String> {
        use base64::Engine as _;
        let Some(key) = &self.private_key else {
            return Ok(None);
        };
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(key.expose_secret().trim())
            .map_err(|err| format!("wireguard.private_key is not base64: {err}"))?;
        <[u8; 32]>::try_from(bytes.as_slice())
            .map(Some)
            .map_err(|_| {
                format!(
                    "wireguard.private_key must be 32 bytes, got {}",
                    bytes.len()
                )
            })
    }

    pub fn validate(&self) -> Result<(), String> {
        if !(1..=64).contains(&self.max_peers_per_user) {
            return Err("wireguard.max_peers_per_user must be between 1 and 64".to_owned());
        }
        self.server_private_key()?;
        if let Some(mss) = self.tcp_mss {
            if !(536..=1460).contains(&mss) {
                return Err(format!(
                    "wireguard.tcp_mss must be between 536 and 1460, got {mss}"
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct UpstreamConfig {
    pub enabled: bool,
    pub interface: String,
    pub backend: String,
    #[serde(deserialize_with = "de_opt_secret", serialize_with = "ser_opt_secret")]
    pub private_key: Option<SecretString>,
    pub address: String,
    pub listen_port: u16,
    pub mtu: u32,
    pub peer: UpstreamPeerConfig,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interface: "btun0".into(),
            backend: "auto".into(),
            private_key: None,
            address: "23.123.123.2/30".into(),
            listen_port: 20387,
            mtu: 1420,
            peer: UpstreamPeerConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct UpstreamPeerConfig {
    pub public_key: String,
    pub endpoint: SocketAddr,
    pub persistent_keepalive: u16,
}

impl Default for UpstreamPeerConfig {
    fn default() -> Self {
        Self {
            public_key: String::new(),
            endpoint: SocketAddr::from(([10, 177, 100, 148], 30387)),
            persistent_keepalive: 30,
        }
    }
}

impl UpstreamConfig {
    pub fn private_key_bytes(&self) -> Result<[u8; 32], String> {
        decode_upstream_key(
            self.private_key
                .as_ref()
                .map(|key| key.expose_secret())
                .unwrap_or(""),
            "upstream.private_key",
        )
    }

    pub fn peer_key_bytes(&self) -> Result<[u8; 32], String> {
        decode_upstream_key(&self.peer.public_key, "upstream.peer.public_key")
    }

    pub fn validate(&self) -> Result<(), String> {
        self.private_key_bytes()?;
        self.peer_key_bytes()?;
        let address: ipnetwork::Ipv4Network = self
            .address
            .parse()
            .map_err(|_| "upstream.address must be an IPv4 host/prefix")?;
        if address.prefix() < 31
            && (address.ip() == address.network() || address.ip() == address.broadcast())
        {
            return Err("upstream.address must be a host address, not network or broadcast".into());
        }
        if !(1280..=1500).contains(&self.mtu) {
            return Err("upstream.mtu must be between 1280 and 1500".into());
        }
        let name = &self.interface;
        if name.is_empty()
            || name.len() > 15
            || matches!(name.as_str(), "." | "..")
            || name
                .bytes()
                .any(|b| b.is_ascii_whitespace() || matches!(b, 0 | b'/' | b':'))
        {
            return Err("upstream.interface must be a valid interface name".into());
        }
        if !matches!(self.backend.as_str(), "auto" | "kernel" | "userspace") {
            return Err("upstream.backend must be auto, kernel or userspace".into());
        }
        Ok(())
    }
}

fn decode_upstream_key(value: &str, field: &str) -> Result<[u8; 32], String> {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .map_err(|_| format!("{field} must be base64 of 32 bytes"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{field} must be 32 bytes"))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
#[clap(rename_all = "lowercase")]
pub enum ObfuscationMode {
    #[default]
    Auto,
    Datagram,
    Stream,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ObfuscationConfig {
    pub enabled: bool,
    pub listen: SocketAddr,
    pub upstream: SocketAddr,
    #[serde(default)]
    pub mode: ObfuscationMode,
    pub max_conns: u32,
    pub idle_timeout_secs: u32,
    pub max_streams_per_conn: u32,
    pub hello_rate_per_ip_per_min: u32,
    pub hello_rate_global_per_min: u32,
}

impl Default for ObfuscationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: SocketAddr::from(([0, 0, 0, 0], 443)),
            upstream: SocketAddr::from(([127, 0, 0, 1], 51820)),
            mode: ObfuscationMode::Auto,
            max_conns: 1024,
            idle_timeout_secs: 60,
            max_streams_per_conn: 4,
            hello_rate_per_ip_per_min: 30,
            hello_rate_global_per_min: 600,
        }
    }
}

impl ObfuscationConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.enabled && self.max_conns == 0 {
            return Err("obfuscation.max_conns must be at least 1".to_owned());
        }
        if self.enabled && self.idle_timeout_secs == 0 {
            return Err("obfuscation.idle_timeout_secs must be at least 1".to_owned());
        }
        if self.enabled && self.max_streams_per_conn == 0 {
            return Err("obfuscation.max_streams_per_conn must be at least 1".to_owned());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SplitTunnelConfig {
    /// Master switch. Defaults off so existing installs are unaffected.
    #[serde(default)]
    pub enabled: bool,
    /// Interface used for China-routed traffic. Required when enabled.
    #[serde(default)]
    pub interface_cn: String,
    /// Interface used for default-routed traffic. Empty means derive from
    /// `wireguard.wan_interface` or the runtime default-route auto-detect.
    #[serde(default)]
    pub interface_default: String,
    /// CIDR source for China route material.
    #[serde(default)]
    pub source: SplitTunnelSource,
    /// Refresh interval for automatic source updates. Ignored for file sources.
    #[serde(default = "default_split_tunnel_refresh_interval_secs")]
    pub refresh_interval_secs: u64,
    /// When true, outbound proxy traffic receives split-tunnel marks.
    #[serde(default = "default_split_tunnel_mark_outbound_proxies")]
    pub mark_outbound_proxies: bool,
    /// fwmark used for China-routed packets.
    #[serde(default = "default_split_tunnel_mark_cn")]
    pub mark_cn: u32,
    /// fwmark used for default-routed packets.
    #[serde(default = "default_split_tunnel_mark_default")]
    pub mark_default: u32,
    /// fwmark used by UDP relays for destination-based routing.
    #[serde(default = "default_split_tunnel_mark_udp_relay")]
    pub mark_udp_relay: u32,
}

impl Default for SplitTunnelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interface_cn: String::new(),
            interface_default: String::new(),
            source: SplitTunnelSource::default(),
            refresh_interval_secs: default_split_tunnel_refresh_interval_secs(),
            mark_outbound_proxies: default_split_tunnel_mark_outbound_proxies(),
            mark_cn: default_split_tunnel_mark_cn(),
            mark_default: default_split_tunnel_mark_default(),
            mark_udp_relay: default_split_tunnel_mark_udp_relay(),
        }
    }
}

impl SplitTunnelConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.enabled && self.interface_cn.trim().is_empty() {
            return Err(
                "split_tunnel.interface_cn is required when split_tunnel.enabled is true"
                    .to_owned(),
            );
        }
        if self.mark_cn == 0 {
            return Err("split_tunnel.mark_cn must be non-zero".to_owned());
        }
        if self.mark_default == 0 {
            return Err("split_tunnel.mark_default must be non-zero".to_owned());
        }
        if self.mark_cn == self.mark_default {
            return Err(
                "split_tunnel.mark_cn and split_tunnel.mark_default must be distinct".to_owned(),
            );
        }
        if self.mark_udp_relay == 0 {
            return Err("split_tunnel.mark_udp_relay must be non-zero".to_owned());
        }
        if self.mark_udp_relay == self.mark_cn || self.mark_udp_relay == self.mark_default {
            return Err(
                "split_tunnel.mark_udp_relay must be distinct from mark_cn and mark_default"
                    .to_owned(),
            );
        }
        if self.refresh_interval_secs < 60 {
            return Err("split_tunnel.refresh_interval_secs must be at least 60".to_owned());
        }
        if self.refresh_interval_secs > SPLIT_TUNNEL_MAX_REFRESH_INTERVAL_SECS {
            return Err(format!(
                "split_tunnel.refresh_interval_secs must be at most {SPLIT_TUNNEL_MAX_REFRESH_INTERVAL_SECS}"
            ));
        }
        Ok(())
    }
}

const SPLIT_TUNNEL_MAX_REFRESH_INTERVAL_SECS: u64 = 86_400 * 365;

fn default_split_tunnel_refresh_interval_secs() -> u64 {
    86_400
}

fn default_split_tunnel_mark_outbound_proxies() -> bool {
    true
}

fn default_split_tunnel_mark_cn() -> u32 {
    0x100
}

fn default_split_tunnel_mark_udp_relay() -> u32 {
    0x102
}

fn default_split_tunnel_mark_default() -> u32 {
    0x101
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum SplitTunnelSource {
    #[default]
    Auto,
    File(PathBuf),
}

impl SplitTunnelSource {
    fn parse(value: &str) -> Result<Self, String> {
        let value = value.trim();
        if value.is_empty() {
            return Err("split_tunnel.source must not be empty".to_owned());
        }
        if value == "auto" {
            return Ok(Self::Auto);
        }
        if let Some(path) = value.strip_prefix("file://") {
            if path.is_empty() {
                return Err("split_tunnel.source file path must not be empty".to_owned());
            }
            return Ok(Self::File(PathBuf::from(path)));
        }
        if let Some(scheme) = uri_scheme(value) {
            return Err(format!(
                "unsupported split_tunnel.source scheme `{scheme}://`; expected `auto`, `file://...`, or a bare file path"
            ));
        }
        Ok(Self::File(PathBuf::from(value)))
    }
}

impl<'de> Deserialize<'de> for SplitTunnelSource {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

impl Serialize for SplitTunnelSource {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::Auto => serializer.serialize_str("auto"),
            Self::File(path) => {
                let path = path.to_str().ok_or_else(|| {
                    serde::ser::Error::custom("split_tunnel.source file path is not valid UTF-8")
                })?;
                serializer.serialize_str(path)
            }
        }
    }
}

fn uri_scheme(value: &str) -> Option<&str> {
    let (scheme, _) = value.split_once("://")?;
    let mut chars = scheme.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
        Some(scheme)
    } else {
        None
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LoggingConfig {
    pub level: String,
    pub json: bool,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_owned(),
            json: true,
        }
    }
}

/// TLS source selection. `acme` takes priority when `enabled=true`, otherwise
/// static `cert_path`/`key_path` apply; when both are absent the binary
/// falls back to a self-signed cert (dev only).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct TlsConfig {
    /// When false, serve plaintext HTTP. Intended for local development or
    /// deployments that terminate TLS before nsp.
    pub enabled: bool,
    /// Static PEM cert (fallback when ACME is disabled).
    #[serde(default)]
    pub cert_path: Option<PathBuf>,
    /// Static PEM private key (paired with `cert_path`).
    #[serde(default)]
    pub key_path: Option<PathBuf>,
    /// ACME client config.
    #[serde(default)]
    pub acme: AcmeConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AcmeConfig {
    /// When false, rustls-acme is not started.
    pub enabled: bool,
    /// `mailto:` contact passed to Let's Encrypt.
    #[serde(default)]
    pub email: Option<String>,
    /// Extra domains to request certs for. Defaults to `[http.domain]`.
    #[serde(default)]
    pub domains: Vec<String>,
    /// When true (default) request against Let's Encrypt production. When
    /// false, the staging directory is used — safe for tests.
    #[serde(default = "default_acme_production")]
    pub production: bool,
    /// Custom ACME directory URL. When unset, `production` selects Let's Encrypt.
    #[serde(default)]
    pub directory_url: Option<String>,
    /// Cache dir for certificate + account material. Writable by the process.
    #[serde(default = "default_acme_cache")]
    pub cache_dir: PathBuf,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            email: None,
            domains: Vec::new(),
            production: default_acme_production(),
            directory_url: None,
            cache_dir: default_acme_cache(),
        }
    }
}

fn default_acme_production() -> bool {
    true
}

fn default_acme_cache() -> PathBuf {
    PathBuf::from("/work/data/acme")
}

/// Prometheus `/metrics` endpoint settings.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MetricsConfig {
    /// When false, register a global recorder but do not expose the route.
    pub enabled: bool,
    /// Optional static bearer token. When `Some`, `/metrics` authenticates
    /// callers via `Authorization: Bearer <token>`; when `None` the route
    /// reuses the admin JWT middleware used by `/api/*`.
    #[serde(
        default,
        deserialize_with = "de_opt_secret",
        serialize_with = "ser_opt_secret"
    )]
    pub bearer_token: Option<SecretString>,
    /// How often background collectors refresh WG peer / DB pool gauges.
    #[serde(default = "default_metrics_refresh_ms")]
    pub refresh_ms: u64,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bearer_token: None,
            refresh_ms: default_metrics_refresh_ms(),
        }
    }
}

fn default_metrics_refresh_ms() -> u64 {
    15_000
}

/// SQLite online-backup scheduler.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BackupConfig {
    /// When false, the backup task is not spawned.
    pub enabled: bool,
    /// Interval between backups (seconds). Default: hourly.
    #[serde(default = "default_backup_interval_secs")]
    pub interval_secs: u64,
    /// Directory to write `nsp-YYYYMMDD-HH.sqlite` snapshots into.
    #[serde(default = "default_backup_dir")]
    pub dir: PathBuf,
    /// Retention window in days. Files older than this are pruned.
    #[serde(default = "default_backup_retention_days")]
    pub retention_days: u32,
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: default_backup_interval_secs(),
            dir: default_backup_dir(),
            retention_days: default_backup_retention_days(),
        }
    }
}

fn default_backup_interval_secs() -> u64 {
    3_600
}

fn default_backup_dir() -> PathBuf {
    PathBuf::from("/work/data/backups")
}

fn default_backup_retention_days() -> u32 {
    7
}

/// Periodic user-expiry reconciler. Each tick walks the indexed slice
/// of `users` whose `expires_at` has elapsed and at least one protocol
/// flag is still set, clears those flags in a single UPDATE, and
/// writes one `user.expired` audit row per affected user. The
/// per-protocol drivers' own reconcilers then pick up the flag change
/// on their next pass — there is no direct driver dispatch from the
/// expiry loop.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ExpiryConfig {
    /// When false, the expiry sweeper is not spawned. Defaults to
    /// `true`; an operator can disable it for a fully manual workflow.
    pub enabled: bool,
    /// Interval between sweeps (seconds). Default 60s.
    #[serde(default = "default_expiry_interval_secs")]
    pub interval_secs: u64,
}

impl Default for ExpiryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: default_expiry_interval_secs(),
        }
    }
}

fn default_expiry_interval_secs() -> u64 {
    60
}

/// Reverse-API ("control center") poller.
///
/// When `enabled = true`, the binary periodically pulls a snapshot of
/// settings + user list + iptables rules from a remote control plane
/// and reconciles them into the local SQLite database. The poller is
/// a pure pull model: the control center never reaches into nsp
/// directly, only nsp reaches out — which keeps the deployment
/// behind NAT firewall friendly.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ControlConfig {
    /// Master switch. Defaults off so existing installs are unaffected.
    pub enabled: bool,
    /// Base URL of the control center, e.g. `https://control.example.com`.
    /// The poller appends `/api/v1/nodes/{node_id}/...` to this base.
    #[serde(default)]
    pub url: Option<String>,
    /// Permit plain HTTP for local development and tests only.
    #[serde(default)]
    pub allow_insecure_http: bool,
    /// One-time token supplied only while enrolling this node.
    #[serde(
        default,
        deserialize_with = "de_opt_secret",
        serialize_with = "ser_opt_secret"
    )]
    pub bootstrap_token: Option<SecretString>,
    /// Poll interval in seconds.
    #[serde(default = "default_control_interval_secs")]
    pub interval_secs: u64,
    /// Per-request timeout in seconds.
    #[serde(default = "default_control_timeout_secs")]
    pub timeout_secs: u64,
    /// Interval between `POST /status` reports. Independent from
    /// `interval_secs` (which paces `/config`) so observability data
    /// can be pushed at a different cadence than configuration sync.
    /// Defaults to the same value as `interval_secs`.
    #[serde(default = "default_control_status_interval_secs")]
    pub status_interval_secs: u64,
}

impl Default for ControlConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: None,
            allow_insecure_http: false,
            bootstrap_token: None,
            interval_secs: default_control_interval_secs(),
            timeout_secs: default_control_timeout_secs(),
            status_interval_secs: default_control_status_interval_secs(),
        }
    }
}

fn default_control_interval_secs() -> u64 {
    60
}

fn default_control_timeout_secs() -> u64 {
    10
}

fn default_control_status_interval_secs() -> u64 {
    60
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NewvMode {
    #[default]
    Wg,
    Ol,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct NewvOlConfig {
    pub api_url: String,
    #[serde(deserialize_with = "de_opt_secret", serialize_with = "ser_opt_secret")]
    pub mgmt_secret: Option<SecretString>,
    pub rate_mbps: u32,
    pub vip_rate_mbps: u32,
    pub limited_rate_mbps: u32,
    pub bandwidth_interface: String,
    pub sync_interval_secs: u64,
}

impl Default for NewvOlConfig {
    fn default() -> Self {
        Self {
            api_url: String::new(),
            mgmt_secret: None,
            rate_mbps: 2,
            vip_rate_mbps: 8,
            limited_rate_mbps: 1,
            bandwidth_interface: String::new(),
            sync_interval_secs: 30,
        }
    }
}

impl NewvOlConfig {
    fn validate(&self) -> Result<(), String> {
        if !(self.api_url.starts_with("http://") || self.api_url.starts_with("https://"))
            || self.api_url.split("://").nth(1).is_none_or(str::is_empty)
        {
            return Err("newv.ol.api_url requires an HTTP(S) URL".into());
        }
        if self
            .mgmt_secret
            .as_ref()
            .is_none_or(|s| s.expose_secret().is_empty())
        {
            return Err("newv.ol.mgmt_secret is required".into());
        }
        if self.sync_interval_secs == 0 {
            return Err("newv.ol.sync_interval_secs must be positive".into());
        }
        if [self.rate_mbps, self.vip_rate_mbps, self.limited_rate_mbps]
            .iter()
            .any(|r| *r == 0 || *r > 1000)
        {
            return Err("newv.ol rates must be between 1 and 1000 Mbit/s".into());
        }
        Ok(())
    }
}

/// newv node contract: the reports a newv central backend expects from a
/// WireGuard node. Standalone nodes only; see `docs/newv.md`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct NewvConfig {
    pub mode: NewvMode,
    pub ol: NewvOlConfig,
    pub enabled: bool,
    /// Line id sent in both reports. Defaults to
    /// `<http.domain>:<wireguard.port>`.
    pub route_id: Option<String>,
    /// Online-count URL, `POST {"online", "route_id"}` every 60 s. Unset
    /// disables that report.
    pub report_url: Option<String>,
    /// Line-status URL, `PUT` every 10 s with the `APIKEY` header. Unset
    /// disables that report.
    pub line_api_url: Option<String>,
    /// `APIKEY` header value for the line-status report.
    #[serde(deserialize_with = "de_opt_secret", serialize_with = "ser_opt_secret")]
    pub line_api_key: Option<SecretString>,
    /// Name resolved through the local DNS forwarder for the DNS bit.
    pub dns_probe_name: String,
    /// URLs probed for the network bit; it is set when none of them answers.
    /// Empty never sets it.
    pub net_probes: Vec<String>,
    /// Listener for the backend's peer pushes.
    pub listen: SocketAddr,
    /// Shared key the backend sends verbatim in `Authorization`.
    #[serde(deserialize_with = "de_opt_secret", serialize_with = "ser_opt_secret")]
    pub verify_key: Option<SecretString>,
    /// Sources allowed to push peers; empty allows any.
    pub allow_from: Vec<IpNetwork>,
    /// Listener for the WireGuard exporter compatible metrics; unset
    /// disables it.
    pub metrics_listen: Option<SocketAddr>,
    /// Sources allowed to scrape those metrics; empty allows any.
    pub metrics_allow_from: Vec<IpNetwork>,
    /// Rate limit of every pushed peer in kbit/s; 0 leaves them unlimited.
    pub peer_rate_kbps: u32,
}

impl Default for NewvConfig {
    fn default() -> Self {
        Self {
            mode: NewvMode::Wg,
            ol: NewvOlConfig::default(),
            enabled: false,
            route_id: None,
            report_url: None,
            line_api_url: None,
            line_api_key: None,
            dns_probe_name: "google.com".to_owned(),
            net_probes: Vec::new(),
            listen: SocketAddr::from(([0, 0, 0, 0], 45996)),
            verify_key: None,
            allow_from: Vec::new(),
            metrics_listen: None,
            metrics_allow_from: Vec::new(),
            peer_rate_kbps: 30_000,
        }
    }
}

/// DNS forwarder data plane. Wired into [`ProxyConfig`] in a later
/// iteration (P6/P7) — defined here so the driver crate can consume
/// the same types without a forward dependency on the binary.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsConfig {
    pub enabled: bool,
    /// Listening port. Defaults to 53 when `None`.
    pub port: Option<u16>,
    pub primary_bind: Option<IpAddr>,
    pub secondary_bind: Option<IpAddr>,
    /// Per-query upstream timeout. Defaults to 2500 ms when `None`.
    pub query_timeout_ms: Option<u64>,
    pub primary_upstreams: Vec<DnsUpstream>,
    pub secondary_upstreams: Vec<DnsUpstream>,
    /// Names answered locally by both listeners, name -> IPv4 address. A
    /// queries get the address; other types an empty answer.
    pub hosts: BTreeMap<String, Ipv4Addr>,
}

/// One upstream resolver entry. The `url` is parsed at driver
/// startup; see `dns-driver::upstream::url::parse`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsUpstream {
    pub url: String,
    #[serde(default)]
    pub tls_insecure: bool,
    #[serde(default)]
    pub tls_server_name: Option<String>,
    /// `tls://` only: PEM bundle of the CAs that verify the server, used
    /// instead of the public roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca: Option<String>,
    /// `tls://` only: PEM client certificate (chain) presented to the
    /// server, with `tls_client_key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_cert: Option<String>,
    /// `tls://` only: PEM private key of `tls_client_cert`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_key: Option<String>,
    /// Backup upstream: asked only while the group's other upstreams
    /// fail, and left alone again once they answer.
    #[serde(default, skip_serializing_if = "is_false")]
    pub fallback: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[cfg(test)]
mod tests {
    use super::*;
    use figment::{
        providers::{Format, Serialized, Toml},
        Figment,
    };

    fn outline_config() -> ProxyConfig {
        let mut cfg = ProxyConfig::default();
        cfg.shadowsocks.enabled = true;
        cfg.shadowsocks.outline_compat = true;
        cfg.shadowsocks.metrics_listen = Some("0.0.0.0:40387".parse().unwrap());
        cfg.shadowsocks.metrics_allow_from = vec!["10.0.0.0/8".parse().unwrap()];
        cfg
    }

    #[test]
    fn outline_metrics_config_defaults_and_roundtrip() {
        let defaults = ProxyConfig::default();
        assert!(!defaults.shadowsocks.outline_compat);
        assert!(defaults.shadowsocks.metrics_listen.is_none());
        assert!(defaults.shadowsocks.metrics_allow_from.is_empty());
        let cfg = outline_config();
        let decoded: ProxyConfig =
            serde_json::from_str(&serde_json::to_string(&cfg).unwrap()).unwrap();
        assert!(decoded.shadowsocks.outline_compat);
        assert_eq!(
            decoded.shadowsocks.metrics_listen,
            cfg.shadowsocks.metrics_listen
        );
        assert_eq!(
            decoded.shadowsocks.metrics_allow_from,
            cfg.shadowsocks.metrics_allow_from
        );
    }

    #[test]
    fn outline_metrics_rejects_missing_listener_and_disabled_driver() {
        let mut cfg = outline_config();
        cfg.shadowsocks.metrics_listen = None;
        assert!(cfg.validate().unwrap_err().contains("metrics_listen"));
        cfg.shadowsocks.metrics_listen = Some("0.0.0.0:40387".parse().unwrap());
        cfg.shadowsocks.enabled = false;
        assert!(cfg.validate().unwrap_err().contains("shadowsocks.enabled"));
        cfg.shadowsocks.outline_compat = false;
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn outline_metrics_rejects_port_collisions() {
        let mut cfg = outline_config();
        cfg.upstream.enabled = true;
        cfg.upstream.listen_port = 51821;
        cfg.newv.enabled = true;
        cfg.newv.metrics_listen = Some("0.0.0.0:9586".parse().unwrap());
        for port in [
            0,
            cfg.shadowsocks.port,
            cfg.shadowsocks.port_range.high,
            cfg.http.listen.port(),
            cfg.wireguard.port,
            cfg.upstream.listen_port,
            cfg.newv.listen.port(),
            9586,
        ] {
            cfg.shadowsocks.metrics_listen = Some(([0, 0, 0, 0], port).into());
            assert!(
                cfg.validate_outline_metrics().is_err(),
                "accepted port {port}"
            );
        }
        cfg.shadowsocks.metrics_listen = Some("0.0.0.0:40387".parse().unwrap());
        assert!(cfg.validate_outline_metrics().is_ok());
    }

    #[test]
    fn outline_metrics_rejects_malformed_address_and_cidr() {
        let text = serde_json::to_string(&outline_config()).unwrap();
        assert!(
            serde_json::from_str::<ProxyConfig>(&text.replace("0.0.0.0:40387", "bad")).is_err()
        );
        assert!(
            serde_json::from_str::<ProxyConfig>(&text.replace("10.0.0.0/8", "10.0.0.0/99"))
                .is_err()
        );
    }

    #[test]
    fn ol_validation_and_defaults() {
        let old = decode_config("").unwrap();
        assert_eq!(old.newv.mode, NewvMode::Wg);
        assert!(old.shadowsocks.limit_upload);
        assert!(old.shadowsocks.dns_server.is_none());
        let base = r#"
[shadowsocks]
enabled = true
[newv]
enabled = true
mode = "ol"
route_id = "192.0.2.1:10001"
line_api_key = "test-key"
[newv.ol]
api_url = "https://example.test"
mgmt_secret = "test-secret"
"#;
        let cfg = decode_config(base).unwrap();
        assert!(!cfg.wireguard.enabled);
        assert_eq!(cfg.newv.ol.rate_mbps, 2);
        assert_eq!(cfg.newv.ol.vip_rate_mbps, 8);
        assert_eq!(cfg.newv.ol.limited_rate_mbps, 1);
        assert_eq!(cfg.newv.ol.sync_interval_secs, 30);
        for (old, new) in [
            ("enabled = true", "enabled = false"),
            ("mode = \"ol\"", "mode = \"invalid\""),
            ("192.0.2.1:10001", ""),
            ("test-key", ""),
            ("test-secret", ""),
            ("https://example.test", ""),
        ] {
            assert!(decode_config(&base.replacen(old, new, 1)).is_err(), "{old}");
        }
        assert!(decode_config(&format!("{base}sync_interval_secs = 0\n")).is_err());
        assert!(decode_config(&format!("{base}[control]\nenabled = true\n")).is_err());
    }

    fn decode_config(toml: &str) -> Result<ProxyConfig, Box<figment::Error>> {
        Figment::from(Serialized::defaults(ProxyConfig::default()))
            .merge(Toml::string(toml))
            .extract()
            .map_err(Box::new)
    }

    fn parse_port_range(value: &str) -> Result<PortRange, serde_json::Error> {
        serde_json::from_str(&format!("{value:?}"))
    }

    fn upstream_config() -> ProxyConfig {
        use base64::Engine as _;
        let mut cfg = ProxyConfig::default();
        cfg.upstream.enabled = true;
        cfg.upstream.private_key = Some(SecretString::from(
            base64::engine::general_purpose::STANDARD.encode([1u8; 32]),
        ));
        cfg.upstream.peer.public_key = base64::engine::general_purpose::STANDARD.encode([2u8; 32]);
        cfg
    }

    #[test]
    fn upstream_rejects_bad_keys_and_non_host_addresses() {
        let cfg = upstream_config();
        cfg.validate().unwrap();
        for key in ["", "AAAA", "not base64"] {
            let mut bad = cfg.clone();
            bad.upstream.private_key = Some(SecretString::from(key));
            assert!(bad.validate().is_err());
            let mut bad = cfg.clone();
            bad.upstream.peer.public_key = key.into();
            assert!(bad.validate().is_err());
        }
        for address in ["23.123.123.0/30", "23.123.123.3/30", "bad"] {
            let mut bad = cfg.clone();
            bad.upstream.address = address.into();
            assert!(bad.validate().is_err());
        }
    }

    #[test]
    fn upstream_rejects_clashes_and_invalid_parameters() {
        let cfg = upstream_config();
        for iface in [
            cfg.wireguard.interface.as_str(),
            "",
            "too-long-interface",
            "bad/name",
            "bad name",
            ".",
        ] {
            let mut bad = cfg.clone();
            bad.upstream.interface = iface.into();
            assert!(bad.validate().is_err());
        }
        let mut bad = cfg.clone();
        bad.split_tunnel.interface_cn = bad.upstream.interface.clone();
        assert!(bad.validate().is_err());
        let mut bad = cfg.clone();
        bad.upstream.listen_port = bad.wireguard.port;
        assert!(bad.validate().is_err());
        for mtu in [1279, 1501] {
            let mut bad = cfg.clone();
            bad.upstream.mtu = mtu;
            assert!(bad.validate().is_err());
        }
        let mut random = cfg;
        random.upstream.listen_port = 0;
        random.validate().unwrap();
    }

    #[test]
    fn upstream_disabled_cannot_be_split_default() {
        let mut cfg = ProxyConfig::default();
        cfg.split_tunnel.interface_default = "btun0".into();
        assert!(cfg.validate().unwrap_err().contains("upstream"));
    }

    #[test]
    fn split_udp_relay_mark_defaults_and_rejects_collisions() {
        let value = serde_json::to_value(SplitTunnelConfig::default()).unwrap();
        assert_eq!(value["mark_udp_relay"], 258);
        for mark in [0, 256, 257] {
            let mut value = value.clone();
            value["mark_udp_relay"] = mark.into();
            let cfg: SplitTunnelConfig = serde_json::from_value(value).unwrap();
            assert!(cfg.validate().is_err());
        }
    }

    #[test]
    fn dns_parses_client_tls_files_and_hosts() {
        let cfg = decode_config(
            r#"
            [dns]
            enabled = true
            [[dns.primary_upstreams]]
            url = "tls://43.239.85.8"
            tls_server_name = "www.example.net"
            tls_ca = "/etc/nsp/dns/ca.pem"
            tls_client_cert = "/etc/nsp/dns/client.pem"
            tls_client_key = "/etc/nsp/dns/client-key.pem"
            [dns.hosts]
            "k.cloud.com" = "22.0.0.1"
            "#,
        )
        .expect("dns config decodes");
        let up = &cfg.dns.primary_upstreams[0];
        assert_eq!(up.tls_ca.as_deref(), Some("/etc/nsp/dns/ca.pem"));
        assert_eq!(
            up.tls_client_cert.as_deref(),
            Some("/etc/nsp/dns/client.pem")
        );
        assert_eq!(
            up.tls_client_key.as_deref(),
            Some("/etc/nsp/dns/client-key.pem")
        );
        assert_eq!(
            cfg.dns.hosts.get("k.cloud.com"),
            Some(&"22.0.0.1".parse::<Ipv4Addr>().unwrap())
        );

        // Unset TLS files stay out of the JSON stored for upstreams.
        let plain = DnsUpstream {
            url: "1.1.1.1".into(),
            ..DnsUpstream::default()
        };
        assert_eq!(
            serde_json::to_value(&plain).unwrap(),
            serde_json::json!({ "url": "1.1.1.1", "tls_insecure": false, "tls_server_name": null })
        );

        // A backup upstream says so in TOML and in the stored JSON.
        let cfg = decode_config(
            "[dns]\n[[dns.secondary_upstreams]]\nurl = \"tls://1.1.1.1\"\ntls_server_name = \"cloudflare-dns.com\"\nfallback = true\n",
        )
        .expect("fallback upstream decodes");
        let backup = &cfg.dns.secondary_upstreams[0];
        assert!(backup.fallback);
        assert_eq!(serde_json::to_value(backup).unwrap()["fallback"], true);
        let stored: DnsUpstream =
            serde_json::from_value(serde_json::json!({ "url": "1.1.1.1" })).unwrap();
        assert!(!stored.fallback);
    }

    #[test]
    fn wireguard_forwarding_settings_parse_and_validate() {
        let cfg = decode_config("[wireguard]\ntcp_mss = 1300\ndns_redirect = \"22.0.0.1\"\n")
            .expect("forwarding settings decode");
        assert_eq!(cfg.wireguard.tcp_mss, Some(1300));
        assert_eq!(cfg.wireguard.dns_redirect, Some(Ipv4Addr::new(22, 0, 0, 1)));
        assert_eq!(decode_config("").unwrap().wireguard.tcp_mss, None);

        for bad in [0, 535, 1461] {
            let err = decode_config(&format!("[wireguard]\ntcp_mss = {bad}\n"))
                .expect_err("out of range")
                .to_string();
            assert!(err.contains("wireguard.tcp_mss"), "{bad}: {err}");
        }
    }

    #[test]
    fn wireguard_private_key_must_be_32_bytes_of_base64() {
        use base64::Engine as _;
        let key = "VPujWFTjDpr9NzCAPvzXuGaEe79vRlsoFBgvQMx15zw=";
        let cfg = decode_config(&format!("[wireguard]\nprivate_key = \"{key}\"\n"))
            .expect("valid key decodes");
        assert_eq!(
            cfg.wireguard.server_private_key().unwrap(),
            Some(
                base64::engine::general_purpose::STANDARD
                    .decode(key)
                    .unwrap()
                    .try_into()
                    .unwrap()
            )
        );
        assert_eq!(
            decode_config("")
                .unwrap()
                .wireguard
                .server_private_key()
                .unwrap(),
            None
        );

        for bad in ["not base64!", "AAAA"] {
            let err = decode_config(&format!("[wireguard]\nprivate_key = \"{bad}\"\n"))
                .expect_err(bad)
                .to_string();
            assert!(err.contains("wireguard.private_key"), "{bad}: {err}");
        }
    }

    #[test]
    fn newv_is_off_by_default_and_parses() {
        let default_cfg = decode_config("").expect("default config decodes");
        assert!(!default_cfg.newv.enabled);
        assert_eq!(default_cfg.newv.dns_probe_name, "google.com");
        assert_eq!(default_cfg.newv.peer_rate_kbps, 30_000);

        let cfg = decode_config(
            r#"
            [http]
            domain = "156.146.56.201"
            [wireguard]
            enabled = true
            port = 19724
            [newv]
            enabled = true
            report_url = "http://backend.example/api/app/sync/allow_ip"
            line_api_url = "https://backend.example/v2/line_info"
            line_api_key = "k"
            net_probes = ["1.1.1.1"]
            verify_key = "shared"
            allow_from = ["43.239.85.16/32"]
            metrics_listen = "0.0.0.0:9586"
            metrics_allow_from = ["10.0.0.0/8"]
            "#,
        )
        .expect("newv config decodes");
        assert!(cfg.newv.enabled);
        assert_eq!(cfg.newv.listen, "0.0.0.0:45996".parse().unwrap());
        assert_eq!(
            cfg.newv.allow_from,
            vec!["43.239.85.16/32".parse().unwrap()]
        );
        assert_eq!(
            cfg.newv.metrics_listen,
            Some("0.0.0.0:9586".parse().unwrap())
        );
        assert_eq!(
            cfg.newv.metrics_allow_from,
            vec!["10.0.0.0/8".parse().unwrap()]
        );
        assert_eq!(cfg.newv_route_id().as_deref(), Some("156.146.56.201:19724"));
        assert_eq!(cfg.newv.net_probes, vec!["1.1.1.1".to_owned()]);
    }

    #[test]
    fn newv_route_id_overrides_the_domain() {
        let cfg = decode_config(
            r#"
            [http]
            domain = "node.example"
            [newv]
            route_id = "18.170.210.151:10020"
            "#,
        )
        .expect("config decodes");
        assert_eq!(cfg.newv_route_id().as_deref(), Some("18.170.210.151:10020"));
    }

    #[test]
    fn newv_rejects_invalid_combinations() {
        let cases = [
            (
                "[control]\nenabled = true\n[wireguard]\nenabled = true\n[newv]\nenabled = true\n",
                "control.enabled",
            ),
            ("[newv]\nenabled = true\n", "wireguard.enabled"),
            (
                "[wireguard]\nenabled = true\n[newv]\nenabled = true\n",
                "verify_key",
            ),
            (
                "[wireguard]\nenabled = true\n[newv]\nenabled = true\nverify_key = \"\"\n",
                "verify_key",
            ),
            (
                "[wireguard]\nenabled = true\n[newv]\nenabled = true\nverify_key = \"v\"\nroute_id = \"r\"\nline_api_url = \"https://x\"\n",
                "line_api_key",
            ),
            (
                "[wireguard]\nenabled = true\n[newv]\nenabled = true\nverify_key = \"v\"\nreport_url = \"https://x\"\n",
                "route_id",
            ),
        ];
        for (toml, needle) in cases {
            let err = decode_config(toml).expect_err(toml).to_string();
            assert!(err.contains(needle), "{toml}: {err}");
        }
    }

    #[test]
    fn newv_peer_rate_is_bounded() {
        let base = "[wireguard]\nenabled = true\n[newv]\nenabled = true\nverify_key = \"v\"\n";
        let cfg = decode_config(&format!("{base}peer_rate_kbps = 0\n")).expect("0 is unlimited");
        assert_eq!(cfg.newv.peer_rate_kbps, 0);
        let err = decode_config(&format!("{base}peer_rate_kbps = 1000001\n"))
            .expect_err("above the WireGuard rate limit")
            .to_string();
        assert!(err.contains("peer_rate_kbps"), "{err}");
    }

    #[test]
    fn newv_rejects_unknown_keys() {
        assert!(decode_config("[newv]\nverify = 1\n").is_err());
    }

    #[test]
    fn acme_directory_url_defaults_to_none_and_parses() {
        let default_cfg = decode_config("").expect("default config decodes");
        assert_eq!(default_cfg.tls.acme.directory_url, None);

        let cfg = decode_config(
            r#"
            [tls.acme]
            directory_url = "https://pebble:14000/dir"
            "#,
        )
        .expect("config should decode acme directory_url");
        assert_eq!(
            cfg.tls.acme.directory_url.as_deref(),
            Some("https://pebble:14000/dir")
        );
    }

    #[test]
    fn shadowsocks_tc_active_defaults_and_window_validation() {
        let defaults = ShadowsocksConfig::default();
        assert!(!defaults.tc_active_only);
        assert_eq!(defaults.tc_active_window_secs, 120);
        let old = decode_config(
            r#"[shadowsocks]
            enabled = false
            bind = "0.0.0.0"
            port = 4433"#,
        )
        .unwrap();
        assert!(!old.shadowsocks.tc_active_only);
        assert_eq!(old.shadowsocks.tc_active_window_secs, 120);
        for enabled in [false, true] {
            for window in [0, 1, 120, 300, 301] {
                let result = decode_config(&format!(
                    "[shadowsocks]\nenabled = false\nbind = \"0.0.0.0\"\nport = 4433\ntc_active_only = {enabled}\ntc_active_window_secs = {window}"
                ));
                if (1..=300).contains(&window) {
                    let cfg = result.unwrap();
                    assert_eq!(cfg.shadowsocks.tc_active_only, enabled);
                    assert_eq!(cfg.shadowsocks.tc_active_window_secs, window);
                } else {
                    assert!(result
                        .unwrap_err()
                        .to_string()
                        .contains("tc_active_window_secs"));
                }
            }
        }
    }

    #[test]
    fn shadowsocks_port_range_defaults_when_missing() {
        let cfg = decode_config(
            r#"
            [shadowsocks]
            enabled = true
            bind = "0.0.0.0"
            port = 4433
            apply_debounce_ms = 500
            "#,
        )
        .expect("config should decode with default port range");

        assert_eq!(
            cfg.shadowsocks.port_range,
            PortRange {
                low: 4433,
                high: 4633
            }
        );
    }

    #[test]
    fn shadowsocks_config_ingress_devs_parses_empty_list() {
        let cfg = decode_config(
            r#"
            [shadowsocks]
            enabled = true
            bind = "0.0.0.0"
            port = 4433
            ingress_devs = []
            "#,
        )
        .expect("config should decode with empty ingress_devs");

        assert!(cfg.shadowsocks.ingress_devs.is_empty());
    }

    #[test]
    fn shadowsocks_config_ingress_devs_rejects_empty_strings() {
        let err = decode_config(
            r#"
            [shadowsocks]
            enabled = true
            bind = "0.0.0.0"
            port = 4433
            ingress_devs = ["eth0", ""]
            "#,
        )
        .expect_err("empty ingress device should be rejected");

        assert!(
            err.to_string()
                .contains("shadowsocks ingress_devs entry is empty"),
            "{err}"
        );
    }

    #[test]
    fn shadowsocks_config_ingress_devs_skips_duplicates() {
        let cfg = decode_config(
            r#"
            [shadowsocks]
            enabled = true
            bind = "0.0.0.0"
            port = 4433
            ingress_devs = ["eth0", "eth0", "wan0"]
            "#,
        )
        .expect("duplicates should warn and skip");

        assert_eq!(cfg.shadowsocks.ingress_devs, ["eth0", "wan0"]);
    }

    #[test]
    fn port_range_parses_and_displays_round_trip() {
        let range = parse_port_range("5000-5099").expect("range should parse");

        assert_eq!(
            range,
            PortRange {
                low: 5000,
                high: 5099
            }
        );
        assert_eq!(range.to_string(), "5000-5099");
        assert_eq!(
            parse_port_range(&range.to_string()).expect("displayed range should parse"),
            range
        );
    }

    #[test]
    fn port_range_rejects_invalid_values() {
        for (value, expected) in [
            ("", "empty"),
            ("5000", "missing dash"),
            ("abc-def", "low is non-numeric"),
            ("0-100", "low outside 1..=65535"),
            ("100-70000", "high outside 1..=65535"),
            ("6000-5000", "low > high"),
        ] {
            let err = parse_port_range(value).expect_err("range should be rejected");
            assert!(
                err.to_string().contains(expected),
                "expected {expected:?} in {err}"
            );
        }
    }

    #[test]
    fn shadowsocks_port_range_validation_rejects_enabled_port_outside_range() {
        let err = decode_config(
            r#"
            [shadowsocks]
            enabled = true
            bind = "0.0.0.0"
            port = 5000
            port_range = "4433-4633"
            apply_debounce_ms = 500
            "#,
        )
        .expect_err("enabled shadowsocks port must be inside port_range");

        assert!(
            err.to_string()
                .contains("shadowsocks port 5000 is outside port_range 4433-4633"),
            "{err}"
        );
    }

    #[test]
    fn shadowsocks_port_range_validation_rejects_disabled_port_outside_range() {
        let err = decode_config(
            r#"
            [shadowsocks]
            enabled = false
            bind = "0.0.0.0"
            port = 4433
            port_range = "5000-5099"
            apply_debounce_ms = 500
            "#,
        )
        .expect_err("shadowsocks port must be inside port_range");

        assert!(
            err.to_string()
                .contains("shadowsocks port 4433 is outside port_range 5000-5099"),
            "{err}"
        );
    }

    #[test]
    fn shadowsocks_port_range_validation_accepts_enabled_port_inside_range() {
        let cfg = decode_config(
            r#"
            [shadowsocks]
            enabled = true
            bind = "0.0.0.0"
            port = 4500
            port_range = "4433-4633"
            apply_debounce_ms = 500
            "#,
        )
        .expect("enabled shadowsocks port inside port_range should decode");

        assert_eq!(cfg.shadowsocks.port, 4500);
        assert_eq!(
            cfg.shadowsocks.port_range,
            PortRange {
                low: 4433,
                high: 4633
            }
        );
    }

    fn parse_proxy_config(input: &str) -> Result<ProxyConfig, Box<figment::Error>> {
        use figment::{
            providers::{Format, Serialized, Toml},
            Figment,
        };

        Figment::from(Serialized::defaults(&ProxyConfig::default()))
            .merge(Toml::string(input))
            .extract()
            .map_err(Box::new)
    }

    #[test]
    fn api_mode_default_is_enabled() {
        assert_eq!(ApiMode::default(), ApiMode::Enabled);
    }

    #[test]
    fn api_mode_binds_listener_only_when_not_disabled() {
        assert!(ApiMode::Enabled.binds_listener());
        assert!(ApiMode::Readonly.binds_listener());
        assert!(!ApiMode::Disabled.binds_listener());
    }

    #[test]
    fn api_mode_writes_only_when_enabled() {
        assert!(ApiMode::Enabled.allows_writes());
        assert!(!ApiMode::Readonly.allows_writes());
        assert!(!ApiMode::Disabled.allows_writes());
    }

    /// The two switches — `security.api` (inbound admin surface)
    /// and `control.enabled` (outbound reverse-API poller) — must
    /// be fully independent. Operators should be able to pick any
    /// of the six combinations without one implying the other.
    /// This test pins the independence at the config-default
    /// level so a future "convenience" link between them gets
    /// caught.
    #[test]
    fn api_and_control_are_independent_switches() {
        // Default: control off, api enabled.
        let cfg = ProxyConfig::default();
        assert!(!cfg.control.enabled);
        assert_eq!(cfg.security.api, ApiMode::Enabled);

        // Disabling the api must not enable control, or vice versa.
        let mut cfg = ProxyConfig::default();
        cfg.security.api = ApiMode::Disabled;
        assert!(!cfg.control.enabled, "api change leaked into control");

        let mut cfg = ProxyConfig::default();
        cfg.control.enabled = true;
        assert_eq!(
            cfg.security.api,
            ApiMode::Enabled,
            "control change leaked into api"
        );

        // All six combinations are valid configurations.
        for &(api, ctl) in &[
            (ApiMode::Enabled, false),
            (ApiMode::Enabled, true),
            (ApiMode::Readonly, false),
            (ApiMode::Readonly, true),
            (ApiMode::Disabled, false),
            (ApiMode::Disabled, true),
        ] {
            let mut cfg = ProxyConfig::default();
            cfg.security.api = api;
            cfg.control.enabled = ctl;
            assert_eq!(cfg.security.api, api);
            assert_eq!(cfg.control.enabled, ctl);
        }
    }

    #[test]
    fn split_tunnel_empty_block_deserializes_defaults() {
        let cfg = parse_proxy_config("[split_tunnel]\n").expect("config parses");
        assert!(!cfg.split_tunnel.enabled);
        assert_eq!(cfg.split_tunnel.interface_cn, "");
        assert_eq!(cfg.split_tunnel.interface_default, "");
        assert_eq!(cfg.split_tunnel.source, SplitTunnelSource::Auto);
        assert_eq!(cfg.split_tunnel.refresh_interval_secs, 86_400);
        assert!(cfg.split_tunnel.mark_outbound_proxies);
        assert_eq!(cfg.split_tunnel.mark_cn, 0x100);
        assert_eq!(cfg.split_tunnel.mark_default, 0x101);
    }

    #[test]
    fn split_tunnel_hex_marks_parse() {
        let cfg = parse_proxy_config(
            r"
            [split_tunnel]
            mark_cn = 0x100
            mark_default = 0x101
            ",
        )
        .expect("config parses");

        assert_eq!(cfg.split_tunnel.mark_cn, 256);
        assert_eq!(cfg.split_tunnel.mark_default, 257);
    }

    #[test]
    fn split_tunnel_source_parses_strings() {
        let cfg = parse_proxy_config(
            r#"
            [split_tunnel]
            source = "auto"
            "#,
        )
        .expect("auto source parses");
        assert_eq!(cfg.split_tunnel.source, SplitTunnelSource::Auto);

        let cfg = parse_proxy_config(
            r#"
            [split_tunnel]
            source = "file:///work/data/cn.list"
            "#,
        )
        .expect("file URI source parses");
        assert_eq!(
            cfg.split_tunnel.source,
            SplitTunnelSource::File(PathBuf::from("/work/data/cn.list"))
        );

        let cfg = parse_proxy_config(
            r#"
            [split_tunnel]
            source = "/work/data/cn.list"
            "#,
        )
        .expect("bare path source parses");
        assert_eq!(
            cfg.split_tunnel.source,
            SplitTunnelSource::File(PathBuf::from("/work/data/cn.list"))
        );
    }

    #[test]
    fn split_tunnel_source_rejects_empty_and_unknown_scheme() {
        assert!(parse_proxy_config(
            r#"
            [split_tunnel]
            source = ""
            "#
        )
        .is_err());
        assert!(parse_proxy_config(
            r#"
            [split_tunnel]
            source = "http://example.com/cn.list"
            "#
        )
        .is_err());
    }

    #[test]
    fn split_tunnel_validation_rejects_invalid_values() {
        let err = SplitTunnelConfig {
            enabled: true,
            ..Default::default()
        }
        .validate()
        .expect_err("enabled split tunnel requires interface_cn");
        assert!(err.contains("interface_cn"));

        let err = SplitTunnelConfig {
            mark_cn: 0x100,
            mark_default: 0x100,
            ..Default::default()
        }
        .validate()
        .expect_err("marks must be distinct");
        assert!(err.contains("distinct"));

        let err = SplitTunnelConfig {
            mark_cn: 0,
            ..Default::default()
        }
        .validate()
        .expect_err("mark_cn must be non-zero");
        assert!(err.contains("mark_cn"));

        let err = SplitTunnelConfig {
            refresh_interval_secs: 0,
            ..Default::default()
        }
        .validate()
        .expect_err("auto source refresh interval must be at least 60");
        assert!(err.contains("refresh_interval_secs"));

        let err = SplitTunnelConfig {
            source: SplitTunnelSource::File(PathBuf::from("/tmp/cn.txt")),
            refresh_interval_secs: 5,
            ..Default::default()
        }
        .validate()
        .expect_err("file source refresh interval must match db minimum");
        assert!(err.contains("refresh_interval_secs"));

        let err = SplitTunnelConfig {
            refresh_interval_secs: i64::MAX as u64 + 1,
            ..Default::default()
        }
        .validate()
        .expect_err("refresh interval must stay within the configured upper bound");
        assert!(err.contains("refresh_interval_secs"));
    }

    #[test]
    fn proxy_config_deserialization_validates_split_tunnel() {
        assert!(parse_proxy_config(
            r"
            [split_tunnel]
            refresh_interval_secs = 0
            "
        )
        .is_err());
    }
}
