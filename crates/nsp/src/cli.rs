//! CLI + config loader.

use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};

use anyhow::Context;
use clap::{Args, Parser, Subcommand};
use figment::{
    providers::{Format, Serialized, Toml},
    Figment,
};
use nsp_core::config::{ApiMode, ObfuscationMode, ProxyConfig};
use secrecy::SecretString;

#[derive(Debug, Parser)]
#[command(name = "nsp", version, about = "Self-hosted proxy control plane")]
pub struct Cli {
    #[command(flatten)]
    pub serve: ServeArgs,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand, Clone)]
pub enum Command {
    /// Start the HTTP/TLS server (default).
    Serve(Box<ServeArgs>),
    /// Generate a random 32-byte master key (base64) and print it to stdout.
    GenerateKey,
}

#[derive(Debug, Args, Clone)]
pub struct ServeArgs {
    /// Override the configuration file path.
    #[arg(long, env = "NSP_CONFIG", default_value = "/etc/nsp/nsp.toml")]
    pub config: PathBuf,

    /// Override the listener. Accepts a port or socket address.
    #[arg(long, env = "NSP_LISTEN")]
    pub listen: Option<String>,

    /// Override `http.domain`.
    #[arg(long, env = "NSP_DOMAIN")]
    pub domain: Option<String>,

    /// Override `tls.enabled`.
    #[arg(long, env = "NSP_TLS")]
    pub tls_enabled: Option<bool>,

    /// Override `tls.cert_path`.
    #[arg(long, env = "NSP_TLS_CERT")]
    pub tls_cert_path: Option<PathBuf>,

    /// Override `tls.key_path`.
    #[arg(long, env = "NSP_TLS_KEY")]
    pub tls_key_path: Option<PathBuf>,

    /// Override `tls.acme.enabled`.
    #[arg(long, env = "NSP_ACME")]
    pub tls_acme_enabled: Option<bool>,

    /// Override `tls.acme.email`.
    #[arg(long, env = "NSP_ACME_EMAIL")]
    pub tls_acme_email: Option<String>,

    /// Override `tls.acme.domains`.
    #[arg(long, env = "NSP_ACME_DOMAINS", value_delimiter = ',')]
    pub tls_acme_domains: Vec<String>,

    /// Override `tls.acme.production`.
    #[arg(long, env = "NSP_ACME_PRODUCTION")]
    pub tls_acme_production: Option<bool>,

    /// Override `tls.acme.cache_dir`.
    #[arg(long, env = "NSP_ACME_CACHE")]
    pub tls_acme_cache_dir: Option<PathBuf>,

    /// Override `storage.db_path`.
    #[arg(long, env = "NSP_DB")]
    pub storage_db_path: Option<PathBuf>,

    /// Override `storage.work_dir`.
    #[arg(long, env = "NSP_WORK_DIR")]
    pub storage_work_dir: Option<PathBuf>,

    /// Override `security.master_key`.
    #[arg(long, env = "NSP_MASTER_KEY")]
    pub security_master_key: Option<String>,

    /// Override `security.admin_password`.
    #[arg(long, env = "NSP_ADMIN_PASSWORD")]
    pub security_admin_password: Option<String>,

    /// Override `security.jwt_ttl_secs`.
    #[arg(long, env = "NSP_JWT_TTL")]
    pub security_jwt_ttl_secs: Option<u64>,

    /// Allow startup without a master key. Local development only.
    #[arg(long, env = "NSP_ALLOW_INSECURE_NO_MASTER_KEY")]
    pub allow_insecure_no_master_key: Option<bool>,

    /// Permit a non-loopback admin bind while running without a master key.
    /// Requires `--allow-insecure-no-master-key`. Local development only —
    /// exposes an instance with no data-at-rest encryption.
    #[arg(long, env = "NSP_ALLOW_INSECURE_PUBLIC_BIND")]
    pub allow_insecure_public_bind: Option<bool>,

    /// Override `security.api`. `enabled` (default) is the full
    /// read/write admin surface; `readonly` blocks all writes;
    /// `disabled` skips the listener bind entirely. This is a
    /// purely local operator decision, independent of the
    /// reverse-API control center.
    #[arg(long, env = "NSP_API", value_enum)]
    pub security_api: Option<ApiMode>,

    /// Override `wireguard.enabled`.
    #[arg(long, env = "NSP_WG")]
    pub wireguard_enabled: Option<bool>,

    /// Override `wireguard.port`.
    #[arg(long, env = "NSP_WG_PORT")]
    pub wireguard_port: Option<u16>,

    /// Override `wireguard.subnet`.
    #[arg(long, env = "NSP_WG_SUBNET")]
    pub wireguard_subnet: Option<String>,

    /// Override `wireguard.interface`.
    #[arg(long, env = "NSP_WG_INTERFACE")]
    pub wireguard_interface: Option<String>,

    /// Override `wireguard.backend`. Accepted values: `userspace`,
    /// `kernel`, `auto`. Defaults to `userspace`.
    #[arg(long, env = "NSP_WG_BACKEND")]
    pub wireguard_backend: Option<String>,

    /// Override `wireguard.private_key` (base64 of 32 bytes).
    #[arg(long, env = "NSP_WG_PRIVATE_KEY")]
    pub wireguard_private_key: Option<String>,

    /// Override the upstream tunnel private key (base64 of 32 bytes).
    #[arg(long, env = "NSP_UPSTREAM_PRIVATE_KEY", hide_env_values = true)]
    pub upstream_private_key: Option<String>,

    /// Override `wireguard.tcp_mss`.
    #[arg(long, env = "NSP_WG_TCP_MSS")]
    pub wireguard_tcp_mss: Option<u16>,

    /// Override `wireguard.dns_redirect`.
    #[arg(long, env = "NSP_WG_DNS_REDIRECT")]
    pub wireguard_dns_redirect: Option<std::net::Ipv4Addr>,

    /// Override `obfuscation.enabled`.
    #[arg(long, env = "NSP_OBFUSCATION")]
    pub obfuscation_enabled: Option<bool>,

    /// Override `obfuscation.listen`.
    #[arg(long, env = "NSP_OBFUSCATION_LISTEN")]
    pub obfuscation_listen: Option<SocketAddr>,

    /// Override `obfuscation.upstream`.
    #[arg(long, env = "NSP_OBFUSCATION_UPSTREAM")]
    pub obfuscation_upstream: Option<SocketAddr>,

    /// Override `obfuscation.mode`.
    #[arg(long, env = "NSP_OBFUSCATION_MODE", value_enum)]
    pub obfuscation_mode: Option<ObfuscationMode>,

    /// Override `obfuscation.max_conns`.
    #[arg(long, env = "NSP_OBFUSCATION_MAX_CONNS")]
    pub obfuscation_max_conns: Option<u32>,

    /// Override `obfuscation.idle_timeout_secs`.
    #[arg(long, env = "NSP_OBFUSCATION_IDLE_TIMEOUT_SECS")]
    pub obfuscation_idle_timeout_secs: Option<u32>,

    /// Override `obfuscation.max_streams_per_conn`.
    #[arg(long, env = "NSP_OBFUSCATION_MAX_STREAMS_PER_CONN")]
    pub obfuscation_max_streams_per_conn: Option<u32>,

    /// Override `obfuscation.hello_rate_per_ip_per_min`.
    #[arg(long, env = "NSP_OBFUSCATION_HELLO_RATE_PER_IP_PER_MIN")]
    pub obfuscation_hello_rate_per_ip_per_min: Option<u32>,

    /// Override `obfuscation.hello_rate_global_per_min`.
    #[arg(long, env = "NSP_OBFUSCATION_HELLO_RATE_GLOBAL_PER_MIN")]
    pub obfuscation_hello_rate_global_per_min: Option<u32>,

    /// Override `shadowsocks.enabled`.
    #[arg(long, env = "NSP_SS")]
    pub shadowsocks_enabled: Option<bool>,

    /// Override `shadowsocks.bind`.
    #[arg(long, env = "NSP_SS_BIND")]
    pub shadowsocks_bind: Option<IpAddr>,

    /// Override `shadowsocks.port`.
    #[arg(long, env = "NSP_SS_PORT")]
    pub shadowsocks_port: Option<u16>,

    /// Override `shadowsocks.apply_debounce_ms`.
    #[arg(long, env = "NSP_SS_DEBOUNCE_MS")]
    pub shadowsocks_apply_debounce_ms: Option<u64>,

    /// Override `proxy.enabled`.
    #[arg(long, env = "NSP_PROXY")]
    pub proxy_enabled: Option<bool>,

    /// Override `proxy.bind`.
    #[arg(long, env = "NSP_PROXY_BIND")]
    pub proxy_bind: Option<IpAddr>,

    /// Override `proxy.socks5_port`.
    #[arg(long, env = "NSP_PROXY_SOCKS5_PORT")]
    pub proxy_socks5_port: Option<u16>,

    /// Override `proxy.http_port`.
    #[arg(long, env = "NSP_PROXY_HTTP_PORT")]
    pub proxy_http_port: Option<u16>,

    /// Override `proxy.apply_debounce_ms`.
    #[arg(long, env = "NSP_PROXY_DEBOUNCE_MS")]
    pub proxy_apply_debounce_ms: Option<u64>,

    /// Override `proxy.block_private_destinations`.
    #[arg(long, env = "NSP_PROXY_BLOCK_PRIVATE")]
    pub proxy_block_private_destinations: Option<bool>,

    /// Override `proxy.max_inflight`.
    #[arg(long, env = "NSP_PROXY_MAX_INFLIGHT")]
    pub proxy_max_inflight: Option<usize>,

    /// Override `logging.level`.
    #[arg(long, env = "NSP_LOG")]
    pub logging_level: Option<String>,

    /// Override `logging.json`.
    #[arg(long, env = "NSP_JSON_LOGS")]
    pub logging_json: Option<bool>,

    /// Override `metrics.enabled`.
    #[arg(long, env = "NSP_METRICS")]
    pub metrics_enabled: Option<bool>,

    /// Override `metrics.bearer_token`.
    #[arg(long, env = "NSP_METRICS_TOKEN")]
    pub metrics_bearer_token: Option<String>,

    /// Override `metrics.refresh_ms`.
    #[arg(long, env = "NSP_METRICS_REFRESH_MS")]
    pub metrics_refresh_ms: Option<u64>,

    /// Override `backup.enabled`.
    #[arg(long, env = "NSP_BACKUP")]
    pub backup_enabled: Option<bool>,

    /// Override `backup.interval_secs`.
    #[arg(long, env = "NSP_BACKUP_INTERVAL_SECS")]
    pub backup_interval_secs: Option<u64>,

    /// Override `backup.dir`.
    #[arg(long, env = "NSP_BACKUP_DIR")]
    pub backup_dir: Option<PathBuf>,

    /// Override `backup.retention_days`.
    #[arg(long, env = "NSP_BACKUP_RETENTION_DAYS")]
    pub backup_retention_days: Option<u32>,

    /// Override `expiry.enabled`.
    #[arg(long, env = "NSP_EXPIRY")]
    pub expiry_enabled: Option<bool>,

    /// Override `expiry.interval_secs`.
    #[arg(long, env = "NSP_EXPIRY_INTERVAL_SECS")]
    pub expiry_interval_secs: Option<u64>,

    /// Override `control.enabled`. When true, nsp polls the configured
    /// control center for settings + user snapshots.
    #[arg(long, env = "NSP_CONTROL")]
    pub control_enabled: Option<bool>,

    /// Override `control.url`. Base URL of the control center, e.g.
    /// `https://control.example.com`.
    #[arg(long, env = "NSP_CONTROL_URL")]
    pub control_url: Option<String>,

    /// Permit plain HTTP to the control center for local development and tests.
    #[arg(long, env = "NSP_CONTROL_ALLOW_INSECURE_HTTP")]
    pub control_allow_insecure_http: Option<bool>,

    /// One-time token used only for enrollment.
    #[arg(long, env = "NSP_CONTROL_BOOTSTRAP_TOKEN")]
    pub control_bootstrap_token: Option<String>,

    /// Override `control.interval_secs`.
    #[arg(long, env = "NSP_CONTROL_INTERVAL_SECS")]
    pub control_interval_secs: Option<u64>,

    /// Override `control.timeout_secs`.
    #[arg(long, env = "NSP_CONTROL_TIMEOUT_SECS")]
    pub control_timeout_secs: Option<u64>,

    /// Override `control.status_interval_secs`. Cadence of the
    /// `POST /status` observability reports. Defaults to the same
    /// value as `interval_secs`.
    #[arg(long, env = "NSP_CONTROL_STATUS_INTERVAL_SECS")]
    pub control_status_interval_secs: Option<u64>,

    /// Override `newv.enabled`.
    #[arg(long, env = "NSP_NEWV")]
    pub newv_enabled: Option<bool>,

    /// Override `newv.line_api_key`, the `APIKEY` of the newv line-status
    /// report.
    #[arg(long, env = "NSP_NEWV_LINE_API_KEY")]
    pub newv_line_api_key: Option<String>,

    /// Override the Outline password derivation secret.
    #[arg(long, env = "NSP_NEWV_OL_MGMT_SECRET")]
    pub newv_ol_mgmt_secret: Option<String>,

    /// Override `newv.verify_key`, the shared key of the newv peer pushes.
    #[arg(long, env = "NSP_NEWV_VERIFY_KEY")]
    pub newv_verify_key: Option<String>,
}

/// Merge defaults -> TOML (if present) -> env-backed CLI args -> CLI overrides.
pub fn load_config(args: &ServeArgs) -> anyhow::Result<ProxyConfig> {
    let defaults = ProxyConfig::default();
    let mut fig = Figment::from(Serialized::defaults(&defaults));

    if args.config.exists() {
        fig = fig.merge(Toml::file(&args.config));
    }

    // Extraction validates cross-section rules (Outline metrics and newv OL
    // need Shadowsocks), so merge the Shadowsocks switch before it.
    if let Some(enabled) = args.shadowsocks_enabled {
        fig = fig.merge(Serialized::defaults(serde_json::json!({
            "shadowsocks": { "enabled": enabled }
        })));
    }
    // The enabled upstream is validated during extraction, so merge its secret first.
    if let Some(key) = &args.upstream_private_key {
        fig = fig.merge(Serialized::defaults(serde_json::json!({
            "upstream": { "private_key": key }
        })));
    }
    if let Some(key) = &args.newv_ol_mgmt_secret {
        fig = fig.merge(Serialized::defaults(serde_json::json!({
            "newv": { "ol": { "mgmt_secret": key } }
        })));
    }
    if let Some(key) = &args.newv_line_api_key {
        fig = fig.merge(Serialized::defaults(serde_json::json!({
            "newv": { "line_api_key": key }
        })));
    }
    let mut cfg: ProxyConfig = fig.extract().context("extract config")?;

    if let Some(ref listen) = args.listen {
        apply_listen(&mut cfg, listen)?;
    }
    if let Some(ref domain) = args.domain {
        cfg.http.domain = Some(domain.clone());
    }
    if let Some(enabled) = args.tls_enabled {
        cfg.tls.enabled = enabled;
    }
    if let Some(ref p) = args.tls_cert_path {
        cfg.tls.cert_path = Some(p.clone());
    }
    if let Some(ref p) = args.tls_key_path {
        cfg.tls.key_path = Some(p.clone());
    }
    if let Some(enabled) = args.tls_acme_enabled {
        cfg.tls.acme.enabled = enabled;
    }
    if let Some(ref email) = args.tls_acme_email {
        cfg.tls.acme.email = Some(email.clone());
    }
    if !args.tls_acme_domains.is_empty() {
        cfg.tls.acme.domains.clone_from(&args.tls_acme_domains);
    }
    if let Some(production) = args.tls_acme_production {
        cfg.tls.acme.production = production;
    }
    if let Some(ref p) = args.tls_acme_cache_dir {
        cfg.tls.acme.cache_dir.clone_from(p);
    }
    if let Some(ref p) = args.storage_db_path {
        cfg.storage.db_path.clone_from(p);
    }
    if let Some(ref p) = args.storage_work_dir {
        cfg.storage.work_dir.clone_from(p);
    }
    if let Some(ref k) = args.security_master_key {
        cfg.security.master_key = Some(SecretString::from(k.clone()));
    }
    if let Some(ref password) = args.security_admin_password {
        cfg.security.admin_password = Some(SecretString::from(password.clone()));
    }
    if let Some(ttl) = args.security_jwt_ttl_secs {
        cfg.security.jwt_ttl_secs = ttl;
    }
    if let Some(allow) = args.allow_insecure_no_master_key {
        cfg.security.allow_insecure_no_master_key = allow;
    }
    if let Some(allow) = args.allow_insecure_public_bind {
        cfg.security.allow_insecure_public_bind = allow;
    }
    if let Some(mode) = args.security_api {
        cfg.security.api = mode;
    }
    if let Some(enabled) = args.wireguard_enabled {
        cfg.wireguard.enabled = enabled;
    }
    if let Some(port) = args.wireguard_port {
        cfg.wireguard.port = port;
    }
    if let Some(ref subnet) = args.wireguard_subnet {
        cfg.wireguard.subnet.clone_from(subnet);
    }
    if let Some(ref interface) = args.wireguard_interface {
        cfg.wireguard.interface.clone_from(interface);
    }
    if let Some(ref backend) = args.wireguard_backend {
        cfg.wireguard.backend.clone_from(backend);
    }
    if let Some(enabled) = args.obfuscation_enabled {
        cfg.obfuscation.enabled = enabled;
    }
    if let Some(listen) = args.obfuscation_listen {
        cfg.obfuscation.listen = listen;
    }
    if let Some(upstream) = args.obfuscation_upstream {
        cfg.obfuscation.upstream = upstream;
    }
    if let Some(mode) = args.obfuscation_mode {
        cfg.obfuscation.mode = mode;
    }
    if let Some(max_conns) = args.obfuscation_max_conns {
        cfg.obfuscation.max_conns = max_conns;
    }
    if let Some(secs) = args.obfuscation_idle_timeout_secs {
        cfg.obfuscation.idle_timeout_secs = secs;
    }
    if let Some(max_streams) = args.obfuscation_max_streams_per_conn {
        cfg.obfuscation.max_streams_per_conn = max_streams;
    }
    if let Some(rate) = args.obfuscation_hello_rate_per_ip_per_min {
        cfg.obfuscation.hello_rate_per_ip_per_min = rate;
    }
    if let Some(rate) = args.obfuscation_hello_rate_global_per_min {
        cfg.obfuscation.hello_rate_global_per_min = rate;
    }
    if let Some(enabled) = args.shadowsocks_enabled {
        cfg.shadowsocks.enabled = enabled;
    }
    if let Some(bind) = args.shadowsocks_bind {
        cfg.shadowsocks.bind = bind;
    }
    if let Some(port) = args.shadowsocks_port {
        cfg.shadowsocks.port = port;
    }
    if let Some(ms) = args.shadowsocks_apply_debounce_ms {
        cfg.shadowsocks.apply_debounce_ms = ms;
    }
    if let Some(enabled) = args.proxy_enabled {
        cfg.proxy.enabled = enabled;
    }
    if let Some(bind) = args.proxy_bind {
        cfg.proxy.bind = bind;
    }
    if let Some(port) = args.proxy_socks5_port {
        cfg.proxy.socks5_port = port;
    }
    if let Some(port) = args.proxy_http_port {
        cfg.proxy.http_port = port;
    }
    if let Some(ms) = args.proxy_apply_debounce_ms {
        cfg.proxy.apply_debounce_ms = ms;
    }
    if let Some(block) = args.proxy_block_private_destinations {
        cfg.proxy.block_private_destinations = block;
    }
    if let Some(cap) = args.proxy_max_inflight {
        cfg.proxy.max_inflight = cap;
    }
    if let Some(ref level) = args.logging_level {
        cfg.logging.level.clone_from(level);
    }
    if let Some(json) = args.logging_json {
        cfg.logging.json = json;
    }
    if let Some(enabled) = args.metrics_enabled {
        cfg.metrics.enabled = enabled;
    }
    if let Some(ref token) = args.metrics_bearer_token {
        cfg.metrics.bearer_token = Some(SecretString::from(token.clone()));
    }
    if let Some(ms) = args.metrics_refresh_ms {
        cfg.metrics.refresh_ms = ms;
    }
    if let Some(enabled) = args.backup_enabled {
        cfg.backup.enabled = enabled;
    }
    if let Some(secs) = args.backup_interval_secs {
        cfg.backup.interval_secs = secs;
    }
    if let Some(ref dir) = args.backup_dir {
        cfg.backup.dir.clone_from(dir);
    }
    if let Some(days) = args.backup_retention_days {
        cfg.backup.retention_days = days;
    }
    if let Some(enabled) = args.expiry_enabled {
        cfg.expiry.enabled = enabled;
    }
    if let Some(secs) = args.expiry_interval_secs {
        cfg.expiry.interval_secs = secs;
    }
    if let Some(enabled) = args.control_enabled {
        cfg.control.enabled = enabled;
    }
    if let Some(ref url) = args.control_url {
        cfg.control.url = Some(url.clone());
    }
    if let Some(allow) = args.control_allow_insecure_http {
        cfg.control.allow_insecure_http = allow;
    }
    if let Some(ref token) = args.control_bootstrap_token {
        cfg.control.bootstrap_token = Some(SecretString::from(token.clone()));
    }
    if let Some(secs) = args.control_interval_secs {
        cfg.control.interval_secs = secs;
    }
    if let Some(secs) = args.control_timeout_secs {
        cfg.control.timeout_secs = secs;
    }
    if let Some(secs) = args.control_status_interval_secs {
        cfg.control.status_interval_secs = secs;
    }
    if let Some(enabled) = args.newv_enabled {
        cfg.newv.enabled = enabled;
    }
    if let Some(ref key) = args.newv_verify_key {
        cfg.newv.verify_key = Some(SecretString::from(key.clone()));
    }
    if let Some(ref key) = args.wireguard_private_key {
        cfg.wireguard.private_key = Some(SecretString::from(key.clone()));
    }
    if let Some(mss) = args.wireguard_tcp_mss {
        cfg.wireguard.tcp_mss = Some(mss);
    }
    if let Some(ip) = args.wireguard_dns_redirect {
        cfg.wireguard.dns_redirect = Some(ip);
    }
    cfg.wireguard.validate().map_err(anyhow::Error::msg)?;
    cfg.validate_upstream().map_err(anyhow::Error::msg)?;
    cfg.validate_newv().map_err(anyhow::Error::msg)?;
    cfg.validate_outline_metrics().map_err(anyhow::Error::msg)?;
    cfg.shadowsocks
        .validate_port_in_range()
        .map_err(anyhow::Error::msg)?;
    cfg.obfuscation.validate().map_err(anyhow::Error::msg)?;
    Ok(cfg)
}

fn apply_listen(cfg: &mut ProxyConfig, listen: &str) -> anyhow::Result<()> {
    let listen = listen.trim();
    if let Ok(port) = listen.parse::<u16>() {
        cfg.http.listen.set_port(port);
        return Ok(());
    }

    let addr = listen
        .parse::<SocketAddr>()
        .with_context(|| format!("parse --listen value `{listen}` as port or socket address"))?;
    cfg.http.listen = addr;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_key_override_precedes_validation_and_port_is_rechecked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nsp.toml");
        let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        std::fs::write(
            &path,
            format!("[upstream]\nenabled = true\n[upstream.peer]\npublic_key = '{key}'\n"),
        )
        .unwrap();
        let cli = Cli::try_parse_from([
            "nsp",
            "--config",
            path.to_str().unwrap(),
            "--upstream-private-key",
            key,
        ])
        .unwrap();
        let cfg = load_config(&cli.serve).unwrap();
        assert_eq!(cfg.upstream.private_key_bytes().unwrap(), [1; 32]);
        let mut args = cli.serve;
        args.wireguard_port = Some(cfg.upstream.listen_port);
        assert!(load_config(&args)
            .unwrap_err()
            .to_string()
            .contains("clashes"));
    }

    #[test]
    fn removed_control_cli_options_are_rejected() {
        for option in [
            "--control-token",
            "--control-node-id",
            "--control-conflict-policy",
        ] {
            assert!(Cli::try_parse_from(["nsp", option, "old"]).is_err());
        }
    }

    #[test]
    fn removed_control_toml_keys_do_not_supply_credentials() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("nsp.toml");
        std::fs::write(
            &path,
            "[control]\ntoken = 'old'\nnode_id = 'old'\nconflict_policy = 'keep'\n",
        )
        .expect("write config");
        let cli = Cli::try_parse_from(["nsp", "--config", path.to_str().unwrap()]).unwrap();
        let config = load_config(&cli.serve).unwrap();
        assert!(config.control.bootstrap_token.is_none());
    }

    #[test]
    fn outline_metrics_collision_is_rechecked_after_cli_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nsp.toml");
        std::fs::write(
            &path,
            r#"
[shadowsocks]
enabled = true
outline_compat = true
metrics_listen = "0.0.0.0:40387"
"#,
        )
        .unwrap();
        let cli = Cli::try_parse_from([
            "nsp",
            "--config",
            path.to_str().unwrap(),
            "--listen",
            "40387",
        ])
        .unwrap();
        let error = load_config(&cli.serve).unwrap_err();
        assert!(error.to_string().contains("metrics_listen"), "{error}");
    }

    #[test]
    fn load_config_rejects_cli_shadowsocks_port_outside_range() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("nsp.toml");
        std::fs::write(
            &path,
            r#"
            [shadowsocks]
            enabled = true
            bind = "0.0.0.0"
            port = 5000
            port_range = "5000-5099"
            apply_debounce_ms = 500
            "#,
        )
        .expect("write config");
        let cli = Cli::try_parse_from([
            "nsp",
            "--config",
            path.to_str().expect("utf-8 path"),
            "--shadowsocks-port",
            "4433",
        ])
        .expect("parse cli");

        let err = load_config(&cli.serve).expect_err("port outside range must fail");

        assert!(
            err.to_string()
                .contains("shadowsocks port 4433 is outside port_range 5000-5099"),
            "{err}"
        );
    }

    #[test]
    fn ol_secrets_are_merged_before_enabled_config_validation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ol.toml");
        std::fs::write(
            &path,
            r#"
[shadowsocks]
enabled = true
[newv]
enabled = true
mode = "ol"
route_id = "192.0.2.1:10001"
[newv.ol]
api_url = "https://example.com"
"#,
        )
        .unwrap();
        let cli = Cli::try_parse_from([
            "nsp",
            "--config",
            path.to_str().unwrap(),
            "--newv-ol-mgmt-secret",
            "test-secret",
            "--newv-line-api-key",
            "test-key",
        ])
        .unwrap();
        let cfg = load_config(&cli.serve).unwrap();
        assert!(cfg.newv.ol.mgmt_secret.is_some());
        assert!(cfg.newv.line_api_key.is_some());
    }

    #[test]
    fn shadowsocks_enable_override_is_merged_before_outline_validation() {
        // Deployments enable Shadowsocks through NSP_SS and keep the Outline
        // metrics settings in the TOML file.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("outline.toml");
        std::fs::write(
            &path,
            r#"
[shadowsocks]
outline_compat = true
metrics_listen = "0.0.0.0:40387"
"#,
        )
        .unwrap();
        let cli = Cli::try_parse_from([
            "nsp",
            "--config",
            path.to_str().unwrap(),
            "--shadowsocks-enabled",
            "true",
        ])
        .unwrap();
        let cfg = load_config(&cli.serve).unwrap();
        assert!(cfg.shadowsocks.enabled);
        assert!(cfg.shadowsocks.outline_compat);
    }

    #[test]
    fn newv_overrides_apply_and_are_validated_after_merge() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("nsp.toml");
        std::fs::write(
            &path,
            "[wireguard]\nenabled = true\n[newv]\nroute_id = \"r\"\nline_api_url = \"https://x\"\n",
        )
        .expect("write config");
        let config = path.to_str().expect("utf-8 path");

        let cli = Cli::try_parse_from([
            "nsp",
            "--config",
            config,
            "--newv-enabled",
            "true",
            "--newv-verify-key",
            "v",
        ])
        .unwrap();
        let err = load_config(&cli.serve).expect_err("line api without a key");
        assert!(err.to_string().contains("line_api_key"), "{err}");

        let cli = Cli::try_parse_from([
            "nsp",
            "--config",
            config,
            "--newv-enabled",
            "true",
            "--newv-line-api-key",
            "k",
            "--newv-verify-key",
            "v",
        ])
        .unwrap();
        let loaded = load_config(&cli.serve).expect("valid newv config");
        assert!(loaded.newv.enabled);
        assert!(loaded.newv.line_api_key.is_some());
        assert!(loaded.newv.verify_key.is_some());
    }
}
