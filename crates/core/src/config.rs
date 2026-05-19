//! Runtime configuration for nsp.
//!
//! Layering (loaded in `nsp::main`, highest precedence last):
//! `Defaults -> /etc/nsp/nsp.toml -> NSP_* env / CLI args`.

use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};

use secrecy::SecretString;
use serde::{Deserialize, Serialize};

/// Fully resolved configuration after figment merging.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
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
    enabled: bool,
    bind: IpAddr,
    port: u16,
    #[serde(default)]
    port_range: PortRange,
    #[serde(default = "default_ss_apply_debounce_ms")]
    apply_debounce_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ShadowsocksConfig {
    pub enabled: bool,
    pub bind: IpAddr,
    pub port: u16,
    #[serde(default)]
    pub port_range: PortRange,
    /// Debounce window (ms) for coalescing apply bursts.
    #[serde(default = "default_ss_apply_debounce_ms")]
    pub apply_debounce_ms: u64,
}

impl<'de> Deserialize<'de> for ShadowsocksConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let cfg = ShadowsocksConfigDef::deserialize(deserializer)?;
        let cfg = Self {
            enabled: cfg.enabled,
            bind: cfg.bind,
            port: cfg.port,
            port_range: cfg.port_range,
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
            enabled: false,
            bind: IpAddr::from([0, 0, 0, 0]),
            port: 4433,
            port_range: PortRange::default(),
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

fn default_ss_apply_debounce_ms() -> u64 {
    500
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
        }
    }
}

fn default_wg_backend() -> String {
    "kernel".to_owned()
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
    /// Bearer token sent in `Authorization: Bearer <token>` to authenticate
    /// the node against the control center.
    #[serde(
        default,
        deserialize_with = "de_opt_secret",
        serialize_with = "ser_opt_secret"
    )]
    pub token: Option<SecretString>,
    /// Logical identifier of this node within the control plane. Required
    /// when `enabled = true`.
    #[serde(default)]
    pub node_id: Option<String>,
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
    /// What to do with local resources (users, control-source iptables
    /// rules) that are absent from a Full server snapshot.
    /// Server-driven `mode: "replace"` always overrides this on a
    /// per-response basis.
    #[serde(default)]
    pub conflict_policy: ConflictPolicy,
}

/// How to resolve conflicts between local resources and a Full
/// snapshot from the control center. Applies uniformly to users
/// AND control-source iptables rules — a single operator decision
/// for all reconciled resources.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
#[clap(rename_all = "lowercase")]
pub enum ConflictPolicy {
    /// Additive merge: keep local resources that are absent from the
    /// snapshot. Safe default — the operator can pre-create resources
    /// locally and the control center won't delete them. The server
    /// can still force a hard alignment via `mode: "replace"` per
    /// response.
    #[default]
    Keep,
    /// Authoritative: delete local resources that are absent from
    /// the snapshot. Equivalent to the server sending `mode: "replace"`
    /// on every Full snapshot.
    Prune,
}

impl ConflictPolicy {
    /// True when the policy says "delete local extras."
    #[must_use]
    pub fn prunes(self) -> bool {
        matches!(self, Self::Prune)
    }
}

impl Default for ControlConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: None,
            token: None,
            node_id: None,
            interval_secs: default_control_interval_secs(),
            timeout_secs: default_control_timeout_secs(),
            status_interval_secs: default_control_status_interval_secs(),
            conflict_policy: ConflictPolicy::default(),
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
}

/// One upstream resolver entry. The `url` is parsed at driver
/// startup; see `dns-driver::upstream::url::parse`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsUpstream {
    pub url: String,
    #[serde(default)]
    pub tls_insecure: bool,
    #[serde(default)]
    pub tls_server_name: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use figment::{
        providers::{Format, Serialized, Toml},
        Figment,
    };

    fn decode_config(toml: &str) -> Result<ProxyConfig, Box<figment::Error>> {
        Figment::from(Serialized::defaults(ProxyConfig::default()))
            .merge(Toml::string(toml))
            .extract()
            .map_err(Box::new)
    }

    fn parse_port_range(value: &str) -> Result<PortRange, serde_json::Error> {
        serde_json::from_str(&format!("{value:?}"))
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
}
