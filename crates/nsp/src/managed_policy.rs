//! Effective managed settings and control-owned firewall projection.
#![allow(dead_code)]

use crate::server::ObfuscationGatewayPolicyHandle;
use dns_driver::DnsDriver;
use nsp_core::{
    config::{DnsUpstream, ObfuscationMode, ProxyConfig, SplitTunnelConfig},
    managed::{FirewallRule, ManagedSettings},
};
use nsp_db::{IptablesRepo, Pool, SettingsRepo, UsersRepo, WgRepo};
use nsp_netctl::{IptablesManager, ListFilter, RegisterOptions, RuleSpec, Source};
use nsp_proxy_driver::ProxyDriver;
use nsp_split_driver::SplitDriver;
use nsp_ss_driver::SsDriver;
use nsp_wg_driver::WgDriver;
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    sync::Arc,
};
use tokio::sync::Mutex;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureCode {
    InvalidSettings,
    InvalidFirewall,
    StorageFailure,
    RuntimeApplyFailure,
    RuntimeRevertFailure,
    RuntimeUnavailable,
}
impl FailureCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidSettings => "invalid_settings",
            Self::InvalidFirewall => "invalid_firewall",
            Self::StorageFailure => "storage_failure",
            Self::RuntimeApplyFailure => "runtime_apply_failure",
            Self::RuntimeRevertFailure => "runtime_revert_failure",
            Self::RuntimeUnavailable => "runtime_unavailable",
        }
    }
}
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Section {
    Settings,
    Firewall,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultKind {
    Completed,
    Rejected,
    RuntimeFailure,
}
#[derive(Debug, Serialize)]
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
    fn rejected(section: Section, value: &Value) -> Self {
        // Valid sections have the contract digest. Malformed sections use their exact JSON bytes.
        use sha2::{Digest, Sha256};
        let digest = match section {
            Section::Settings => nsp_core::managed::hash_settings(value),
            Section::Firewall => nsp_core::managed::hash_firewall(value),
        }
        .unwrap_or_else(|_| {
            hex::encode(Sha256::digest(
                serde_json::to_vec(value).expect("JSON value"),
            ))
        });
        Self {
            section,
            result: ResultKind::Rejected,
            code: Some(match section {
                Section::Settings => FailureCode::InvalidSettings,
                Section::Firewall => FailureCode::InvalidFirewall,
            }),
            content_digest: Some(digest),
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

fn validate_subnet(value: &str) -> Result<(), FailureCode> {
    let subnet = value.parse().map_err(|_| FailureCode::InvalidSettings)?;
    nsp_wg_driver::Ipam::new(subnet).map_err(|_| FailureCode::InvalidSettings)?;
    Ok(())
}

/// Merge only contract fields onto the host configuration; TLS and ACME are untouched.
pub fn merge(host: &ProxyConfig, policy: &ManagedSettings) -> Result<ProxyConfig, FailureCode> {
    let mut next = host.clone();
    next.http.domain = policy.domain().clone();
    if let Some(domain) = &next.http.domain {
        if domain.is_empty()
            || domain
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'/' || b == b'\\')
        {
            return Err(FailureCode::InvalidSettings);
        }
    }
    next.wireguard.subnet = policy.wg_subnet().clone().unwrap_or_default();
    if !next.wireguard.subnet.is_empty() {
        validate_subnet(&next.wireguard.subnet)?;
    }
    let dns = policy.dns();
    next.dns.enabled = *dns.enabled();
    next.dns.query_timeout_ms = *dns.query_timeout_ms();
    if next
        .dns
        .query_timeout_ms
        .is_some_and(|value| value > i64::MAX as u64)
    {
        return Err(FailureCode::InvalidSettings);
    }
    let upstreams = |values: &[nsp_core::managed::Upstream]| {
        values
            .iter()
            .map(|value| DnsUpstream {
                url: value.url().clone(),
                tls_insecure: *value.tls_insecure(),
                tls_server_name: None,
                ..DnsUpstream::default()
            })
            .collect()
    };
    next.dns.primary_upstreams = upstreams(dns.primary_upstreams());
    next.dns.secondary_upstreams = upstreams(dns.secondary_upstreams());
    // Validate dormant upstream policies too, before enabling any runtime component.
    let mut validation_dns = next.dns.clone();
    if !validation_dns.primary_upstreams.is_empty()
        || !validation_dns.secondary_upstreams.is_empty()
    {
        validation_dns.enabled = true;
    }
    dns_driver::validate(&validation_dns).map_err(|_| FailureCode::InvalidSettings)?;
    let split = policy.split_tunnel();
    let defaults = SplitTunnelConfig::default();
    next.split_tunnel.enabled = split.enabled().unwrap_or(defaults.enabled);
    next.split_tunnel.source = match split.source() {
        Some(source) => serde_json::from_value(Value::String(source.clone()))
            .map_err(|_| FailureCode::InvalidSettings)?,
        None => defaults.source,
    };
    next.split_tunnel.refresh_interval_secs = split
        .refresh_interval_secs()
        .unwrap_or(defaults.refresh_interval_secs);
    next.split_tunnel.mark_outbound_proxies = split
        .mark_outbound_proxies()
        .unwrap_or(defaults.mark_outbound_proxies);
    next.split_tunnel.mark_cn = split.mark_cn().unwrap_or(defaults.mark_cn);
    next.split_tunnel.mark_default = split.mark_default().unwrap_or(defaults.mark_default);
    next.split_tunnel
        .validate()
        .map_err(|_| FailureCode::InvalidSettings)?;
    let quic = policy.quic();
    next.obfuscation.enabled = *quic.enabled();
    next.obfuscation.mode = match quic.mode().as_str() {
        "auto" => ObfuscationMode::Auto,
        "datagram" => ObfuscationMode::Datagram,
        "stream" => ObfuscationMode::Stream,
        _ => return Err(FailureCode::InvalidSettings),
    };
    next.obfuscation.max_conns = *quic.max_conns();
    next.obfuscation.idle_timeout_secs = *quic.idle_timeout_secs();
    next.obfuscation.max_streams_per_conn = *quic.max_streams_per_conn();
    next.obfuscation.hello_rate_per_ip_per_min = *quic.hello_rate_per_ip_per_min();
    next.obfuscation.hello_rate_global_per_min = *quic.hello_rate_global_per_min();
    crate::server::validate_obfuscation_config(&next.obfuscation, &next.wireguard)
        .map_err(|_| FailureCode::InvalidSettings)?;
    Ok(next)
}

/// Hydrate before constructing drivers. Enrollment prevents managed TOML reseeding.
pub async fn hydrate(pool: &Pool, config: &mut ProxyConfig) -> anyhow::Result<bool> {
    let repo = SettingsRepo::new(pool);
    if let Some(policy) = repo.effective_managed_policy().await? {
        let next = merge(config, &policy).map_err(|code| anyhow::anyhow!(code.as_str()))?;
        repo.save_effective_managed_policy(&policy, &next.dns, &next.split_tunnel)
            .await?;
        *config = next;
        return Ok(true);
    }
    let managed = nsp_db::ManagedEnrollmentRepo::new(pool)
        .get()
        .await?
        .state
        .is_managed();
    let (domain_set, subnet_set) = repo.managed_field_state().await?;
    if managed || domain_set {
        config.http.domain = None;
    }
    if managed || subnet_set {
        config.wireguard.subnet.clear();
    }
    if managed {
        let row = repo.get().await?;
        config.http.domain = row.domain;
        config.wireguard.subnet = row.wg_subnet.unwrap_or_default();
        let dns = nsp_db::dns::load_dns_settings(pool).await?;
        config.dns.enabled = dns.enabled;
        config.dns.primary_upstreams = dns.primary_upstreams;
        config.dns.secondary_upstreams = dns.secondary_upstreams;
        config.dns.query_timeout_ms = dns.query_timeout_ms;
        nsp_db::dns::save_dns_settings_with_state(pool, &config.dns, true).await?;
        let split = nsp_split_driver::driver::load_settings_from_db(pool).await?;
        let interface_cn = config.split_tunnel.interface_cn.clone();
        let interface_default = config.split_tunnel.interface_default.clone();
        config.split_tunnel = split;
        config.split_tunnel.interface_cn = interface_cn;
        config.split_tunnel.interface_default = interface_default;
        nsp_split_driver::driver::save_settings_to_db(pool, &config.split_tunnel).await?;
        let listen = config.obfuscation.listen;
        let upstream = config.obfuscation.upstream;
        config.obfuscation = Default::default();
        config.obfuscation.listen = listen;
        config.obfuscation.upstream = upstream;
        return Ok(true);
    }
    crate::hydrate_config_from_settings(pool, config).await?;
    Ok(domain_set || subnet_set)
}

pub struct ManagedPolicy {
    pool: Pool,
    current: Mutex<ProxyConfig>,
    dns: Option<Arc<DnsDriver>>,
    split: Option<Arc<SplitDriver>>,
    wg: Option<WgDriver>,
    ss: Option<SsDriver>,
    proxy: Option<ProxyDriver>,
    quic: Arc<std::sync::RwLock<Option<ObfuscationGatewayPolicyHandle>>>,
    firewall: Option<Arc<dyn IptablesManager>>,
    reserved: Vec<Ipv4Addr>,
}

pub struct ManagedRuntime {
    pub projector: Arc<ManagedPolicy>,
}

/// Retain the production drivers and the policy projector for the enrolled node.
#[allow(clippy::too_many_arguments)]
pub fn start(
    enrolled: bool,
    pool: Pool,
    config: ProxyConfig,
    dns: Option<Arc<DnsDriver>>,
    split: Option<Arc<SplitDriver>>,
    wg: Option<WgDriver>,
    ss: Option<SsDriver>,
    proxy: Option<ProxyDriver>,
    firewall: Option<Arc<dyn IptablesManager>>,
    service: &Value,
) -> Result<Option<ManagedRuntime>, FailureCode> {
    if !enrolled {
        return Ok(None);
    }
    let reserved = service
        .get("wg_reserved_addresses")
        .map(|value| serde_json::from_value(value.clone()))
        .transpose()
        .map_err(|_| FailureCode::InvalidSettings)?
        .unwrap_or_default();
    Ok(Some(ManagedRuntime {
        projector: Arc::new(ManagedPolicy::new(
            pool, config, dns, split, wg, ss, proxy, None, firewall, reserved,
        )),
    }))
}

type QuicSlot = std::sync::RwLock<Option<ObfuscationGatewayPolicyHandle>>;
fn quic_slot(pool: &Pool) -> Arc<QuicSlot> {
    type Registry = std::collections::HashMap<std::path::PathBuf, std::sync::Weak<QuicSlot>>;
    static REGISTRY: std::sync::OnceLock<std::sync::Mutex<Registry>> = std::sync::OnceLock::new();
    let mut registry = REGISTRY
        .get_or_init(Default::default)
        .lock()
        .expect("QUIC runtime registry");
    registry.retain(|_, slot| slot.strong_count() > 0);
    let identity = pool.connect_options().get_filename().to_owned();
    if let Some(slot) = registry.get(&identity).and_then(std::sync::Weak::upgrade) {
        return slot;
    }
    let slot = Arc::new(std::sync::RwLock::new(None));
    registry.insert(identity, Arc::downgrade(&slot));
    slot
}
pub struct QuicRegistration(Arc<QuicSlot>);
impl Drop for QuicRegistration {
    fn drop(&mut self) {
        *self.0.write().expect("QUIC policy slot") = None;
    }
}
/// Publish the gateway started by the server to the node's managed projector.
pub fn register_quic(pool: &Pool, handle: ObfuscationGatewayPolicyHandle) -> QuicRegistration {
    let slot = quic_slot(pool);
    *slot.write().expect("QUIC policy slot") = Some(handle);
    QuicRegistration(slot)
}
impl ManagedPolicy {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        pool: Pool,
        config: ProxyConfig,
        dns: Option<Arc<DnsDriver>>,
        split: Option<Arc<SplitDriver>>,
        wg: Option<WgDriver>,
        ss: Option<SsDriver>,
        proxy: Option<ProxyDriver>,
        quic: Option<ObfuscationGatewayPolicyHandle>,
        firewall: Option<Arc<dyn IptablesManager>>,
        reserved: Vec<Ipv4Addr>,
    ) -> Self {
        let slot = quic_slot(&pool);
        if let Some(handle) = quic {
            *slot.write().expect("QUIC policy slot") = Some(handle);
        }
        Self {
            pool,
            current: Mutex::new(config),
            dns,
            split,
            wg,
            ss,
            proxy,
            quic: slot,
            firewall,
            reserved,
        }
    }
    fn quic_handle(&self) -> Option<ObfuscationGatewayPolicyHandle> {
        self.quic.read().expect("QUIC policy slot").clone()
    }
    async fn validate_allocations(&self, next: &ProxyConfig) -> Result<(), FailureCode> {
        let mut allocator = if next.wireguard.subnet.is_empty() {
            None
        } else {
            let subnet = next
                .wireguard
                .subnet
                .parse()
                .map_err(|_| FailureCode::InvalidSettings)?;
            Some(nsp_wg_driver::Ipam::new(subnet).map_err(|_| FailureCode::InvalidSettings)?)
        };
        if next.dns.enabled && !next.dns.secondary_upstreams.is_empty() {
            if let Some(allocator) = &mut allocator {
                let secondary = match next.dns.secondary_bind {
                    Some(std::net::IpAddr::V4(address)) if allocator.subnet().contains(address) => {
                        Some(address)
                    }
                    None => Some(
                        allocator
                            .subnet()
                            .nth(2)
                            .ok_or(FailureCode::InvalidSettings)?,
                    ),
                    _ => None,
                };
                if let Some(address) = secondary {
                    allocator
                        .reserve_dns_secondary(address)
                        .map_err(|_| FailureCode::InvalidSettings)?;
                }
            }
        }
        for row in WgRepo::new(&self.pool)
            .list()
            .await
            .map_err(|_| FailureCode::StorageFailure)?
        {
            let address: Ipv4Addr = row
                .allowed_ip
                .parse()
                .map_err(|_| FailureCode::InvalidSettings)?;
            if self.reserved.contains(&address) {
                return Err(FailureCode::InvalidSettings);
            }
            let allocator = allocator.as_mut().ok_or(FailureCode::InvalidSettings)?;
            let subnet = allocator.subnet();
            // Seeding an existing lease is idempotent, so mark_used alone does
            // not reject addresses already occupied by service reservations.
            if Some(address) == subnet.nth(0)
                || Some(address) == subnet.nth(1)
                || address == subnet.broadcast()
                || Some(address) == allocator.dns_secondary()
            {
                return Err(FailureCode::InvalidSettings);
            }
            allocator
                .mark_used(address)
                .map_err(|_| FailureCode::InvalidSettings)?;
        }
        Ok(())
    }
    async fn apply_runtime(&self, config: &ProxyConfig) -> Result<(), FailureCode> {
        if let Some(wg) = &self.wg {
            let target = if config.wireguard.subnet.is_empty() {
                None
            } else {
                Some(
                    config
                        .wireguard
                        .subnet
                        .parse()
                        .map_err(|_| FailureCode::InvalidSettings)?,
                )
            };
            if wg.subnet().await != target {
                wg.set_subnet(target)
                    .await
                    .map_err(|_| FailureCode::RuntimeApplyFailure)?;
            }
            wg.set_endpoint_host(config.http.domain.clone()).await;
        }
        if let Some(dns) = &self.dns {
            dns.apply(&config.dns)
                .await
                .map_err(|_| FailureCode::RuntimeApplyFailure)?;
        }
        if let Some(split) = &self.split {
            split
                .apply_managed_settings(config.split_tunnel.clone())
                .await
                .map_err(|_| FailureCode::RuntimeApplyFailure)?;
        }
        if let Some(ss) = &self.ss {
            ss.set_listen(
                None,
                None,
                Some(
                    config
                        .http
                        .domain
                        .clone()
                        .unwrap_or_else(|| config.shadowsocks.bind.to_string()),
                ),
            )
            .await
            .map_err(|_| FailureCode::RuntimeApplyFailure)?;
        }
        if let Some(proxy) = &self.proxy {
            proxy
                .set_listen(
                    None,
                    None,
                    None,
                    Some(
                        config
                            .http
                            .domain
                            .clone()
                            .unwrap_or_else(|| config.proxy.bind.to_string()),
                    ),
                )
                .await
                .map_err(|_| FailureCode::RuntimeApplyFailure)?;
        }
        if let Some(quic) = self.quic_handle() {
            quic.apply(config.obfuscation.clone())
                .await
                .map_err(|_| FailureCode::RuntimeApplyFailure)?;
        }
        Ok(())
    }

    /// Attempt every compensation even when one driver cannot be restored.
    async fn restore_runtime(
        &self,
        prior: &ProxyConfig,
        prior_dns_secondary: Option<Ipv4Addr>,
    ) -> Result<(), FailureCode> {
        let mut failed = false;
        if let Some(wg) = &self.wg {
            let target = if prior.wireguard.subnet.is_empty() {
                None
            } else {
                Some(
                    prior
                        .wireguard
                        .subnet
                        .parse()
                        .map_err(|_| FailureCode::RuntimeRevertFailure)?,
                )
            };
            if wg.subnet().await != target {
                failed |= wg.restore_dns_secondary(None).await.is_err();
                failed |= wg.set_subnet(target).await.is_err();
            }
            failed |= wg.restore_dns_secondary(prior_dns_secondary).await.is_err();
            wg.set_endpoint_host(prior.http.domain.clone()).await;
        }
        if let Some(quic) = self.quic_handle() {
            failed |= quic.apply(prior.obfuscation.clone()).await.is_err();
        }
        if let Some(proxy) = &self.proxy {
            failed |= proxy
                .set_listen(
                    None,
                    None,
                    None,
                    Some(
                        prior
                            .http
                            .domain
                            .clone()
                            .unwrap_or_else(|| prior.proxy.bind.to_string()),
                    ),
                )
                .await
                .is_err();
        }
        if let Some(ss) = &self.ss {
            failed |= ss
                .set_listen(
                    None,
                    None,
                    Some(
                        prior
                            .http
                            .domain
                            .clone()
                            .unwrap_or_else(|| prior.shadowsocks.bind.to_string()),
                    ),
                )
                .await
                .is_err();
        }
        if let Some(split) = &self.split {
            failed |= split
                .apply_managed_settings(prior.split_tunnel.clone())
                .await
                .is_err();
        }
        if let Some(dns) = &self.dns {
            failed |= dns.apply(&prior.dns).await.is_err();
        }
        if failed {
            Err(FailureCode::RuntimeRevertFailure)
        } else {
            Ok(())
        }
    }
    pub async fn apply_settings(&self, value: &Value) -> SectionOutcome {
        let _node = UsersRepo::new(&self.pool)
            .mutation_mutex(None)
            .lock_owned()
            .await;
        let mut current = self.current.lock().await;
        let policy: ManagedSettings = match serde_json::from_value(value.clone()) {
            Ok(value) => value,
            Err(_) => return SectionOutcome::rejected(Section::Settings, value),
        };
        let next = match merge(&current, &policy) {
            Ok(value) => value,
            Err(_) => return SectionOutcome::rejected(Section::Settings, value),
        };
        match self.validate_allocations(&next).await {
            Ok(()) => {}
            Err(FailureCode::InvalidSettings) => {
                return SectionOutcome::rejected(Section::Settings, value)
            }
            Err(code) => return SectionOutcome::failed(Section::Settings, code),
        }
        if (next.dns.enabled && self.dns.is_none())
            || (next.split_tunnel.enabled && self.split.is_none())
            || (next.obfuscation.enabled && self.quic_handle().is_none())
        {
            return SectionOutcome::failed(Section::Settings, FailureCode::RuntimeUnavailable);
        }
        let prior_dns_secondary = match &self.wg {
            Some(wg) => wg.current_dns_secondary().await,
            None => None,
        };
        let mut prior = current.clone();
        if let Some(wg) = &self.wg {
            prior.wireguard.subnet = wg
                .subnet()
                .await
                .map(|subnet| subnet.to_string())
                .unwrap_or_default();
        }
        if let Some(dns) = &self.dns {
            prior.dns = dns.effective_config().await;
        }
        if let Some(split) = &self.split {
            prior.split_tunnel = split.status_snapshot().config;
        }
        if let Some(quic) = self.quic_handle() {
            prior.obfuscation = quic.effective_config();
        }
        if let Err(code) = self.apply_runtime(&next).await {
            let code = if self
                .restore_runtime(&prior, prior_dns_secondary)
                .await
                .is_err()
            {
                FailureCode::RuntimeRevertFailure
            } else {
                code
            };
            return SectionOutcome::failed(Section::Settings, code);
        }
        if SettingsRepo::new(&self.pool)
            .save_effective_managed_policy(&policy, &next.dns, &next.split_tunnel)
            .await
            .is_err()
        {
            let code = if self
                .restore_runtime(&prior, prior_dns_secondary)
                .await
                .is_err()
            {
                FailureCode::RuntimeRevertFailure
            } else {
                FailureCode::StorageFailure
            };
            return SectionOutcome::failed(Section::Settings, code);
        }
        *current = next;
        SectionOutcome::completed(Section::Settings)
    }

    pub async fn apply_firewall(&self, value: &Value) -> SectionOutcome {
        let _node = UsersRepo::new(&self.pool)
            .mutation_mutex(None)
            .lock_owned()
            .await;
        let desired: Vec<FirewallRule> = match serde_json::from_value(value.clone()) {
            Ok(rules) => rules,
            Err(_) => return SectionOutcome::rejected(Section::Firewall, value),
        };
        if nsp_core::managed::hash_firewall(value).is_err() {
            return SectionOutcome::rejected(Section::Firewall, value);
        }
        let Some(manager) = &self.firewall else {
            return SectionOutcome::failed(Section::Firewall, FailureCode::RuntimeUnavailable);
        };
        let mut specs = BTreeMap::new();
        for rule in desired {
            let Ok(priority) = i32::try_from(*rule.priority()) else {
                return SectionOutcome::rejected(Section::Firewall, value);
            };
            specs.insert(
                rule.id().clone(),
                RuleSpec {
                    table: rule.table().clone(),
                    chain: rule.chain().clone(),
                    spec: rule.spec().clone(),
                    comment: rule.comment().clone(),
                    priority,
                },
            );
        }
        let repo = IptablesRepo::new(&self.pool);
        let mappings = match repo.managed_rule_ids().await {
            Ok(rows) => rows.into_iter().collect::<BTreeMap<_, _>>(),
            Err(_) => {
                return SectionOutcome::failed(Section::Firewall, FailureCode::StorageFailure)
            }
        };
        let existing = match manager
            .list(ListFilter {
                source: Some(Source::Control),
            })
            .await
        {
            Ok(rows) => rows,
            Err(_) => {
                return SectionOutcome::failed(Section::Firewall, FailureCode::RuntimeApplyFailure)
            }
        };
        let unchanged = |row: &nsp_netctl::StoredRule, spec: &RuleSpec| {
            row.priority == spec.priority
                && row.table == spec.table
                && row.chain == spec.chain
                && row.spec == spec.spec
                && row.comment == spec.comment
        };
        // Validate every changed rule before changing any kernel rule.
        for (id, spec) in &specs {
            if mappings
                .get(id)
                .and_then(|row_id| existing.iter().find(|row| &row.id == row_id))
                .is_some_and(|row| unchanged(row, spec))
            {
                continue;
            }
            if let Err(error) = manager.verify(spec, RegisterOptions { force: true }).await {
                return match error {
                    nsp_netctl::NetctlError::Invalid(_)
                    | nsp_netctl::NetctlError::Rejected(_)
                    | nsp_netctl::NetctlError::SshGuard(_) => {
                        SectionOutcome::rejected(Section::Firewall, value)
                    }
                    _ => {
                        SectionOutcome::failed(Section::Firewall, FailureCode::RuntimeApplyFailure)
                    }
                };
            }
        }
        let mut touched = BTreeSet::new();
        for row in &existing {
            let keep = mappings
                .iter()
                .find(|(_, row_id)| *row_id == &row.id)
                .and_then(|(id, _)| specs.get(id))
                .is_some_and(|spec| unchanged(row, spec));
            if !keep {
                touched.insert(row.id.clone());
                if manager.remove_control_rule(&row.id).await.is_err() {
                    return self
                        .firewall_failure(
                            manager.as_ref(),
                            &existing,
                            &mappings,
                            &touched,
                            FailureCode::RuntimeApplyFailure,
                        )
                        .await;
                }
            }
        }
        let mut ordered = specs.into_iter().collect::<Vec<_>>();
        ordered.sort_by(|(id_a, a), (id_b, b)| (a.priority, id_a).cmp(&(b.priority, id_b)));
        let mut successors: BTreeMap<(String, String), String> = BTreeMap::new();
        for (id, spec) in ordered.into_iter().rev() {
            let chain = (spec.table.clone(), spec.chain.clone());
            if mappings
                .get(&id)
                .and_then(|row_id| existing.iter().find(|row| &row.id == row_id))
                .is_some_and(|row| unchanged(row, &spec))
            {
                successors.insert(chain, mappings[&id].clone());
                continue;
            }
            let row = match manager
                .register_control_before(spec, successors.get(&chain).map(String::as_str))
                .await
            {
                Ok(row) => row,
                Err(_) => {
                    return self
                        .firewall_failure(
                            manager.as_ref(),
                            &existing,
                            &mappings,
                            &touched,
                            FailureCode::RuntimeApplyFailure,
                        )
                        .await;
                }
            };
            if repo.set_managed_rule_id(&row.id, &id).await.is_err() {
                return self
                    .firewall_failure(
                        manager.as_ref(),
                        &existing,
                        &mappings,
                        &touched,
                        FailureCode::StorageFailure,
                    )
                    .await;
            }
            successors.insert(chain, row.id);
        }
        SectionOutcome::completed(Section::Firewall)
    }

    async fn firewall_failure(
        &self,
        manager: &dyn IptablesManager,
        prior: &[nsp_netctl::StoredRule],
        mappings: &BTreeMap<String, String>,
        touched: &BTreeSet<String>,
        original: FailureCode,
    ) -> SectionOutcome {
        let current = match manager
            .list(ListFilter {
                source: Some(Source::Control),
            })
            .await
        {
            Ok(rows) => rows,
            Err(_) => {
                return SectionOutcome::failed(Section::Firewall, FailureCode::RuntimeRevertFailure)
            }
        };
        let mut failed = false;
        let mut removed = BTreeSet::new();
        for row in &current {
            if touched.contains(&row.id) || !prior.iter().any(|old| old.id == row.id) {
                if manager.remove_control_rule(&row.id).await.is_err() {
                    failed = true;
                } else {
                    removed.insert(row.id.clone());
                }
            }
        }
        let identity = |row: &nsp_netctl::StoredRule| {
            mappings
                .iter()
                .find(|(_, value)| *value == &row.id)
                .map(|(id, _)| id.clone())
                .unwrap_or_else(|| row.id.clone())
        };
        let mut ordered = prior.iter().collect::<Vec<_>>();
        ordered.sort_by_key(|row| (row.priority, identity(row)));
        let mut successors: BTreeMap<(String, String), String> = BTreeMap::new();
        for row in ordered.into_iter().rev() {
            let chain = (row.table.clone(), row.chain.clone());
            if current.iter().any(|live| live.id == row.id) && !removed.contains(&row.id) {
                successors.insert(chain, row.id.clone());
                continue;
            }
            let spec = RuleSpec {
                table: row.table.clone(),
                chain: row.chain.clone(),
                spec: row.spec.clone(),
                priority: row.priority,
                comment: row.comment.clone(),
            };
            match manager
                .register_control_before(spec, successors.get(&chain).map(String::as_str))
                .await
            {
                Ok(restored) => {
                    if let Some((id, _)) =
                        mappings.iter().find(|(_, prior_id)| *prior_id == &row.id)
                    {
                        failed |= IptablesRepo::new(&self.pool)
                            .set_managed_rule_id(&restored.id, id)
                            .await
                            .is_err();
                    }
                    successors.insert(chain, restored.id);
                }
                Err(_) => failed = true,
            }
        }
        SectionOutcome::failed(
            Section::Firewall,
            if failed {
                FailureCode::RuntimeRevertFailure
            } else {
                original
            },
        )
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use nsp_core::config::ProxyConfig;
    use nsp_db::{SettingsPatch, SettingsRepo};

    #[tokio::test]
    async fn managed_settings_apply_restart_preserves_explicit_null() {
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("policy.db")).await.unwrap();
        let repo = SettingsRepo::new(&pool);
        repo.patch_managed(SettingsPatch {
            domain: Some(None),
            wg_subnet: Some(None),
            ..Default::default()
        })
        .await
        .unwrap();
        let mut config = ProxyConfig::default();
        config.http.domain = Some("local.example".into());
        config.wireguard.subnet = "10.66.66.0/24".into();

        super::hydrate(&pool, &mut config).await.unwrap();

        assert!(config.http.domain.is_none(), "cleared domain was reseeded");
        assert!(
            config.wireguard.subnet.is_empty(),
            "cleared subnet was reseeded"
        );
        let stored = repo.get().await.unwrap();
        assert!(stored.domain.is_none());
        assert!(stored.wg_subnet.is_none());
        pool.close().await;
    }
    use super::*;
    use nsp_netctl::{DefaultManager, IptablesBackend, LiveRule, NetctlError};
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub(crate) fn settings() -> Value {
        serde_json::json!({
            "domain": null, "wg_subnet": null,
            "dns": {"enabled": false, "primary_upstreams": [], "secondary_upstreams": [], "query_timeout_ms": null},
            "split_tunnel": {"enabled": null, "source": null, "refresh_interval_secs": null, "mark_outbound_proxies": null, "mark_cn": null, "mark_default": null},
            "quic": {"enabled": false, "mode": "auto", "max_conns": 1024, "idle_timeout_secs": 60, "max_streams_per_conn": 32, "hello_rate_per_ip_per_min": 30, "hello_rate_global_per_min": 300}
        })
    }
    fn projector(
        pool: Pool,
        config: ProxyConfig,
        dns: Option<Arc<DnsDriver>>,
        split: Option<Arc<SplitDriver>>,
        firewall: Option<Arc<dyn IptablesManager>>,
    ) -> ManagedPolicy {
        ManagedPolicy::new(
            pool,
            config,
            dns,
            split,
            None,
            None,
            None,
            None,
            firewall,
            Vec::new(),
        )
    }

    #[tokio::test]
    async fn managed_settings_apply_live_dns_split_and_persistence_compensation() {
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("policy.db")).await.unwrap();
        let mut config = ProxyConfig::default();
        config.dns.port = Some(15353);
        config.dns.primary_bind = Some("127.0.0.1".parse().unwrap());
        config.split_tunnel.interface_cn = "local-cn".into();
        config.split_tunnel.interface_default = "local-default".into();
        let dns = DnsDriver::spawn(&config.dns, None).await.unwrap();
        let backend = Arc::new(CountingBackend::default());
        let manager: Arc<dyn IptablesManager> =
            Arc::new(DefaultManager::new(backend, pool.clone()));
        let split = Arc::new(SplitDriver::new(
            config.split_tunnel.clone(),
            manager,
            pool.clone(),
            None,
            dir.path().join("split/cn-ipv4.cidr"),
        ));
        let runtime = projector(
            pool.clone(),
            config.clone(),
            Some(dns.clone()),
            Some(split.clone()),
            None,
        );
        let mut desired = settings();
        desired["dns"]["query_timeout_ms"] = 1234.into();
        desired["split_tunnel"]["mark_cn"] = 512.into();
        assert_eq!(
            runtime.apply_settings(&desired).await.result,
            ResultKind::Completed
        );
        assert_eq!(dns.effective_config().await.query_timeout_ms, Some(1234));
        assert_eq!(split.status_snapshot().config.mark_cn, 512);
        assert_eq!(split.status_snapshot().config.interface_cn, "local-cn");
        assert_eq!(dns.effective_config().await.port, Some(15353));
        let effective = SettingsRepo::new(&pool)
            .effective_managed_policy()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(*effective.dns().query_timeout_ms(), Some(1234));
        sqlx::query("CREATE TRIGGER reject_effective_policy BEFORE UPDATE ON managed_effective_policy BEGIN SELECT RAISE(ABORT, 'synthetic storage failure'); END").execute(&pool).await.unwrap();
        desired["dns"]["query_timeout_ms"] = 2345.into();
        desired["split_tunnel"]["mark_cn"] = 768.into();
        let result = runtime.apply_settings(&desired).await;
        assert_eq!(result.code, Some(FailureCode::StorageFailure));
        assert_eq!(dns.effective_config().await.query_timeout_ms, Some(1234));
        assert_eq!(split.status_snapshot().config.mark_cn, 512);
        assert_eq!(
            *SettingsRepo::new(&pool)
                .effective_managed_policy()
                .await
                .unwrap()
                .unwrap()
                .dns()
                .query_timeout_ms(),
            Some(1234)
        );
        sqlx::query("DROP TRIGGER reject_effective_policy")
            .execute(&pool)
            .await
            .unwrap();
        drop(runtime);
        drop(split);
        dns.abort().await;
        pool.close().await;
        let reopened = nsp_db::open(&dir.path().join("policy.db")).await.unwrap();
        let mut restarted = config;
        restarted.http.domain = Some("toml.example".into());
        restarted.wireguard.subnet = "10.0.0.0/24".into();
        restarted.dns.port = Some(15454);
        hydrate(&reopened, &mut restarted).await.unwrap();
        assert!(restarted.http.domain.is_none());
        assert!(restarted.wireguard.subnet.is_empty());
        assert_eq!(restarted.dns.query_timeout_ms, Some(1234));
        assert_eq!(restarted.dns.port, Some(15454));
        assert_eq!(restarted.split_tunnel.mark_cn, 512);
        let first_dns = DnsDriver::spawn(&restarted.dns, None).await.unwrap();
        assert_eq!(
            first_dns.effective_config().await.query_timeout_ms,
            Some(1234)
        );
        assert_eq!(first_dns.effective_config().await.port, Some(15454));
        let first_split = Arc::new(SplitDriver::new(
            restarted.split_tunnel.clone(),
            Arc::new(DefaultManager::new(
                Arc::new(CountingBackend::default()),
                reopened.clone(),
            )),
            reopened.clone(),
            None,
            dir.path().join("split/cn-ipv4.cidr"),
        ));
        first_split.hydrate_from_db().await.unwrap();
        assert_eq!(first_split.status_snapshot().config.mark_cn, 512);
        assert_eq!(
            first_split.status_snapshot().config.interface_cn,
            "local-cn"
        );
        first_dns.abort().await;
        drop(first_split);
        reopened.close().await;
    }

    #[tokio::test]
    async fn managed_settings_apply_rejects_invalid_and_host_bound_fields() {
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("policy.db")).await.unwrap();
        let runtime = projector(pool.clone(), ProxyConfig::default(), None, None, None);
        assert_eq!(
            runtime.apply_settings(&settings()).await.result,
            ResultKind::Completed
        );
        let stored = serde_json::to_value(
            SettingsRepo::new(&pool)
                .effective_managed_policy()
                .await
                .unwrap(),
        )
        .unwrap();
        let cases = [
            ("dns", "port", 53.into()),
            ("dns", "primary_bind", "127.0.0.2".into()),
            ("split_tunnel", "interface_cn", "injected".into()),
            ("quic", "listen", "127.0.0.1:1".into()),
            (
                "dns",
                "primary_upstreams",
                serde_json::json!([{"url":"unsupported://resolver", "tls_insecure":false}]),
            ),
            ("split_tunnel", "mark_cn", 0.into()),
            ("quic", "mode", "invalid".into()),
        ];
        for (section, field, bad) in cases {
            let mut value = settings();
            value[section][field] = bad;
            assert_eq!(
                runtime.apply_settings(&value).await.result,
                ResultKind::Rejected
            );
            assert_eq!(
                serde_json::to_value(
                    SettingsRepo::new(&pool)
                        .effective_managed_policy()
                        .await
                        .unwrap()
                )
                .unwrap(),
                stored
            );
            assert!(runtime.current.lock().await.http.domain.is_none());
        }
        let mut value = settings();
        value["wg_subnet"] = "2001:db8::/64".into();
        assert_eq!(
            runtime.apply_settings(&value).await.result,
            ResultKind::Rejected
        );
        pool.close().await;
    }

    #[derive(Default)]
    struct CountingBackend {
        calls: AtomicUsize,
        failure: std::sync::Mutex<Option<String>>,
        rules: std::sync::Mutex<Vec<LiveRule>>,
    }
    #[async_trait::async_trait]
    impl IptablesBackend for CountingBackend {
        async fn check(&self, _: &str, _: &str, _: &[String]) -> nsp_netctl::Result<bool> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(false)
        }
        async fn append(
            &self,
            table: &str,
            chain: &str,
            spec: &[String],
        ) -> nsp_netctl::Result<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(text) = self.failure.lock().unwrap().take() {
                return Err(NetctlError::Backend(text));
            }
            self.rules.lock().unwrap().push(LiveRule {
                table: table.into(),
                chain: chain.into(),
                spec: spec.join(" "),
                comment_tag: spec.last().cloned(),
            });
            Ok(())
        }
        async fn insert(
            &self,
            table: &str,
            chain: &str,
            position: usize,
            spec: &[String],
        ) -> nsp_netctl::Result<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(text) = self.failure.lock().unwrap().take() {
                return Err(NetctlError::Backend(text));
            }
            let mut rules = self.rules.lock().unwrap();
            let indices = rules
                .iter()
                .enumerate()
                .filter(|(_, row)| row.table == table && row.chain == chain)
                .map(|(index, _)| index)
                .collect::<Vec<_>>();
            if position == 0 || position > indices.len() + 1 {
                return Err(nsp_netctl::NetctlError::Invalid(
                    "invalid rule position".into(),
                ));
            }
            let index = indices.get(position - 1).copied().unwrap_or(rules.len());
            rules.insert(
                index,
                LiveRule {
                    table: table.into(),
                    chain: chain.into(),
                    spec: spec.join(" "),
                    comment_tag: spec.last().cloned(),
                },
            );
            Ok(())
        }
        async fn delete(
            &self,
            table: &str,
            chain: &str,
            spec: &[String],
        ) -> nsp_netctl::Result<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.rules.lock().unwrap().retain(|row| {
                row.table != table || row.chain != chain || row.spec != spec.join(" ")
            });
            Ok(())
        }
        async fn list_all(&self) -> nsp_netctl::Result<Vec<LiveRule>> {
            Ok(self.rules.lock().unwrap().clone())
        }
    }
    fn firewall() -> Value {
        serde_json::json!([
            {"id":"rule-a", "priority":1, "table":"filter", "chain":"INPUT", "spec":"-p tcp --dport 8080 -j ACCEPT", "comment":null},
            {"id":"rule-b", "priority":2, "table":"filter", "chain":"INPUT", "spec":"-p tcp --dport 8081 -j ACCEPT", "comment":null}
        ])
    }
    #[tokio::test]
    async fn managed_firewall_stable_identity_no_churn_and_driver_baselines() {
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("rules.db")).await.unwrap();
        let backend = Arc::new(CountingBackend::default());
        let manager: Arc<dyn IptablesManager> =
            Arc::new(DefaultManager::new(backend.clone(), pool.clone()));
        let baseline = manager
            .register(
                Source::WgDriver,
                vec![RuleSpec::new("nat", "POSTROUTING", "-j MASQUERADE")],
                RegisterOptions::default(),
            )
            .await
            .unwrap();
        let runtime = projector(
            pool.clone(),
            ProxyConfig::default(),
            None,
            None,
            Some(manager.clone()),
        );
        let desired = firewall();
        assert_eq!(
            runtime.apply_firewall(&desired).await.result,
            ResultKind::Completed
        );
        let identities = IptablesRepo::new(&pool).managed_rule_ids().await.unwrap();
        let calls = backend.calls.load(Ordering::SeqCst);
        assert_eq!(
            runtime.apply_firewall(&desired).await.result,
            ResultKind::Completed
        );
        assert_eq!(backend.calls.load(Ordering::SeqCst), calls);
        assert_eq!(
            IptablesRepo::new(&pool).managed_rule_ids().await.unwrap(),
            identities
        );
        let subset = serde_json::json!([desired[0]]);
        assert_eq!(
            runtime.apply_firewall(&subset).await.result,
            ResultKind::Completed
        );
        assert_eq!(backend.calls.load(Ordering::SeqCst), calls + 1);
        let retained = IptablesRepo::new(&pool).managed_rule_ids().await.unwrap();
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].0, "rule-a");
        assert_eq!(
            retained[0].1,
            identities.iter().find(|(id, _)| id == "rule-a").unwrap().1
        );
        assert!(IptablesRepo::new(&pool)
            .get(&baseline[0].id)
            .await
            .unwrap()
            .is_some());
        pool.close().await;
    }
    #[tokio::test]
    async fn managed_firewall_serialized_failure_code_ignores_untrusted_diagnostics() {
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("rules.db")).await.unwrap();
        let backend = Arc::new(CountingBackend::default());
        let manager = Arc::new(DefaultManager::new(backend.clone(), pool.clone()));
        let runtime = projector(
            pool.clone(),
            ProxyConfig::default(),
            None,
            None,
            Some(manager),
        );
        for diagnostic in [
            "credential_alpha",
            "invalid_settings",
            "storage_failure secret=beta",
            "runtime_apply_failure",
        ] {
            *backend.failure.lock().unwrap() = Some(diagnostic.to_owned());
            let mut request = firewall();
            request[0]["comment"] = format!("synthetic credential {diagnostic}").into();
            let outcome = runtime.apply_firewall(&request).await;
            let wire = serde_json::to_value(outcome).unwrap();
            assert_eq!(wire["result"], "runtime_failure");
            assert_eq!(wire["code"], "runtime_apply_failure");
        }
        pool.close().await;
    }

    #[tokio::test]
    async fn managed_address_validation_rejects_stranded_reserved_and_ipv6_peers() {
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("addresses.db"))
            .await
            .unwrap();
        let master = nsp_core::crypto::MasterKey::generate();
        let user: nsp_core::managed::RichUser = serde_json::from_value(serde_json::json!({
            "id":"owner", "name":"Owner", "note":null, "expires_at":null,
            "wg_peers":[{"id":"peer", "label":"Peer", "public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "psk":null, "allowed_ip":"10.0.0.9", "rate_kbps":0}]
        })).unwrap();
        UsersRepo::new(&pool)
            .project_managed_user(
                &master.data_key(),
                "owner",
                Some(&user),
                ("10.0.0.0/24", &[]),
                chrono::Utc::now().timestamp(),
                false,
            )
            .await
            .unwrap();
        let runtime = projector(pool.clone(), ProxyConfig::default(), None, None, None);
        let mut policy = settings();
        policy["wg_subnet"] = "10.0.0.0/24".into();
        assert_eq!(
            runtime.apply_settings(&policy).await.result,
            ResultKind::Completed
        );
        for subnet in ["10.0.0.0/29", "10.0.0.8/29", "2001:db8::/64"] {
            policy["wg_subnet"] = subnet.into();
            assert_eq!(
                runtime.apply_settings(&policy).await.result,
                ResultKind::Rejected,
                "subnet {subnet} admitted an invalid existing allocation"
            );
            assert_eq!(
                SettingsRepo::new(&pool)
                    .get()
                    .await
                    .unwrap()
                    .wg_subnet
                    .as_deref(),
                Some("10.0.0.0/24")
            );
        }
        let reserved_runtime = ManagedPolicy::new(
            pool.clone(),
            runtime.current.lock().await.clone(),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            vec!["10.0.0.9".parse().unwrap()],
        );
        policy["wg_subnet"] = "10.0.0.0/24".into();
        assert_eq!(
            reserved_runtime.apply_settings(&policy).await.result,
            ResultKind::Rejected
        );
        pool.close().await;
    }

    #[tokio::test]
    async fn managed_dns_forwarding_fixture_retains_listener_ownership() {
        let retained = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = retained.local_addr().unwrap();
        let excluded = std::net::UdpSocket::bind(address).unwrap_err();
        assert_eq!(excluded.kind(), std::io::ErrorKind::AddrInUse);
        let mut config = ProxyConfig::default();
        config.dns.enabled = true;
        config.dns.port = Some(0);
        config.dns.primary_bind = Some(address.ip());
        config.dns.primary_upstreams = vec![DnsUpstream {
            url: "udp://127.0.0.1:53".into(),
            tls_insecure: false,
            tls_server_name: None,
            ..DnsUpstream::default()
        }];
        let dns = DnsDriver::spawn(&config.dns, None)
            .await
            .expect("the DNS fixture must retain ownership until listener startup");
        let endpoints = dns.listener_addresses().await;
        assert_eq!(endpoints.len(), 1);
        assert_ne!(endpoints[0].udp.port(), 0);
        assert_ne!(endpoints[0].tcp.port(), 0);
        assert_ne!(endpoints[0].udp, address);
        let excluded = std::net::UdpSocket::bind(endpoints[0].udp).unwrap_err();
        assert_eq!(excluded.kind(), std::io::ErrorKind::AddrInUse);
        let excluded = std::net::TcpListener::bind(endpoints[0].tcp).unwrap_err();
        assert_eq!(excluded.kind(), std::io::ErrorKind::AddrInUse);
        dns.abort().await;
        drop(retained);
    }

    #[tokio::test]
    async fn managed_settings_apply_changes_live_dns_forwarding() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpStream, UdpSocket};
        async fn upstream(address: [u8; 4]) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let endpoint = socket.local_addr().unwrap();
            let worker = tokio::spawn(async move {
                let mut bytes = [0; 512];
                loop {
                    let (size, peer) = socket.recv_from(&mut bytes).await.unwrap();
                    let mut response = bytes[..size].to_vec();
                    response[2] = 0x81;
                    response[3] = 0x80;
                    response[7] = 1;
                    response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                    response.extend_from_slice(&address);
                    socket.send_to(&response, peer).await.unwrap();
                }
            });
            (endpoint, worker)
        }
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("dns.db")).await.unwrap();
        let (first, first_worker) = upstream([192, 0, 2, 1]).await;
        let (second, second_worker) = upstream([192, 0, 2, 2]).await;
        let mut config = ProxyConfig::default();
        config.dns.port = Some(0);
        config.dns.primary_bind = Some("127.0.0.1".parse().unwrap());
        config.dns.enabled = true;
        config.dns.primary_upstreams = vec![DnsUpstream {
            url: format!("udp://{first}"),
            tls_insecure: false,
            tls_server_name: None,
            ..DnsUpstream::default()
        }];
        let dns = DnsDriver::spawn(&config.dns, None).await.unwrap();
        let endpoints = dns.listener_addresses().await;
        assert_eq!(endpoints.len(), 1);
        let runtime = projector(pool.clone(), config, Some(dns.clone()), None, None);
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let query = [
            0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 4, b't', b'e', b's', b't', 0, 0, 1,
            0, 1,
        ];
        let mut desired = settings();
        desired["dns"]["enabled"] = true.into();
        for (endpoint, expected) in [(first, [192, 0, 2, 1]), (second, [192, 0, 2, 2])] {
            desired["dns"]["primary_upstreams"] =
                serde_json::json!([{"url":format!("udp://{endpoint}"),"tls_insecure":false}]);
            assert_eq!(
                runtime.apply_settings(&desired).await.result,
                ResultKind::Completed
            );
            assert_eq!(dns.listener_addresses().await, endpoints);
            client.send_to(&query, endpoints[0].udp).await.unwrap();
            let mut reply = [0; 512];
            let (size, _) = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                client.recv_from(&mut reply),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&reply[size - 4..size], &expected);
            let mut stream = TcpStream::connect(endpoints[0].tcp).await.unwrap();
            stream
                .write_all(&(query.len() as u16).to_be_bytes())
                .await
                .unwrap();
            stream.write_all(&query).await.unwrap();
            let response = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                let size = stream.read_u16().await.unwrap();
                let mut reply = vec![0; usize::from(size)];
                stream.read_exact(&mut reply).await.unwrap();
                reply
            })
            .await
            .unwrap();
            assert_eq!(&response[response.len() - 4..], &expected);
        }
        dns.abort().await;
        first_worker.abort();
        second_worker.abort();
        pool.close().await;
    }
    #[tokio::test]
    async fn managed_firewall_storage_failure_restores_removed_rules_and_mapping() {
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("rules.db")).await.unwrap();
        let backend = Arc::new(CountingBackend::default());
        let manager: Arc<dyn IptablesManager> =
            Arc::new(DefaultManager::new(backend.clone(), pool.clone()));
        let baseline = manager
            .register(
                Source::SplitDriver,
                vec![RuleSpec::new("mangle", "OUTPUT", "-j ACCEPT")],
                RegisterOptions::default(),
            )
            .await
            .unwrap();
        let runtime = projector(
            pool.clone(),
            ProxyConfig::default(),
            None,
            None,
            Some(manager.clone()),
        );
        assert_eq!(
            runtime.apply_firewall(&firewall()).await.result,
            ResultKind::Completed
        );
        sqlx::query("CREATE TRIGGER reject_rule_mapping BEFORE UPDATE OF managed_rule_id ON iptables_rules WHEN NEW.managed_rule_id = 'rule-c' BEGIN SELECT RAISE(ABORT, 'synthetic mapping failure'); END").execute(&pool).await.unwrap();
        let mut desired = firewall();
        desired.as_array_mut().unwrap().truncate(1);
        desired[0]["id"] = "rule-c".into();
        let outcome = runtime.apply_firewall(&desired).await;
        assert_eq!(outcome.code, Some(FailureCode::StorageFailure));
        let restored = IptablesRepo::new(&pool).managed_rule_ids().await.unwrap();
        let ids: BTreeSet<_> = restored.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(ids, BTreeSet::from(["rule-a", "rule-b"]));
        let live = backend.list_all().await.unwrap();
        assert_eq!(live.len(), 3);
        assert!(live
            .iter()
            .any(|row| row.comment_tag.as_ref() == Some(&baseline[0].comment_tag())));
        for (_, id) in restored {
            assert!(live.iter().any(
                |row| row.comment_tag.as_deref() == Some(format!("nsp:control:{id}").as_str())
            ));
        }
        pool.close().await;
    }

    mod firewall_priority {
        use super::*;
        use nsp_netctl::{DefaultManager, IptablesBackend, LiveRule};

        #[derive(Default)]
        struct OrderedKernel {
            rules: std::sync::Mutex<Vec<LiveRule>>,
        }
        #[async_trait::async_trait]
        impl IptablesBackend for OrderedKernel {
            async fn check(&self, _: &str, _: &str, _: &[String]) -> nsp_netctl::Result<bool> {
                Ok(false)
            }
            async fn append(
                &self,
                table: &str,
                chain: &str,
                spec: &[String],
            ) -> nsp_netctl::Result<()> {
                self.rules.lock().unwrap().push(LiveRule {
                    table: table.into(),
                    chain: chain.into(),
                    spec: spec.join(" "),
                    comment_tag: spec.last().cloned(),
                });
                Ok(())
            }
            async fn insert(
                &self,
                table: &str,
                chain: &str,
                position: usize,
                spec: &[String],
            ) -> nsp_netctl::Result<()> {
                let mut rules = self.rules.lock().unwrap();
                let indices = rules
                    .iter()
                    .enumerate()
                    .filter(|(_, row)| row.table == table && row.chain == chain)
                    .map(|(index, _)| index)
                    .collect::<Vec<_>>();
                if position == 0 || position > indices.len() + 1 {
                    return Err(nsp_netctl::NetctlError::Invalid(
                        "invalid rule position".into(),
                    ));
                }
                let index = indices.get(position - 1).copied().unwrap_or(rules.len());
                rules.insert(
                    index,
                    LiveRule {
                        table: table.into(),
                        chain: chain.into(),
                        spec: spec.join(" "),
                        comment_tag: spec.last().cloned(),
                    },
                );
                Ok(())
            }
            async fn delete(
                &self,
                table: &str,
                chain: &str,
                spec: &[String],
            ) -> nsp_netctl::Result<()> {
                self.rules.lock().unwrap().retain(|row| {
                    row.table != table || row.chain != chain || row.spec != spec.join(" ")
                });
                Ok(())
            }
            async fn list_all(&self) -> nsp_netctl::Result<Vec<LiveRule>> {
                Ok(self.rules.lock().unwrap().clone())
            }
        }

        #[tokio::test]
        async fn managed_firewall_priority_precedes_lexical_identity_in_the_kernel() {
            let dir = tempfile::tempdir().unwrap();
            let pool = nsp_db::open(&dir.path().join("policy.db")).await.unwrap();
            let backend = Arc::new(OrderedKernel::default());
            let manager = Arc::new(DefaultManager::new(backend.clone(), pool.clone()));
            let runtime = ManagedPolicy::new(
                pool.clone(),
                ProxyConfig::default(),
                None,
                None,
                None,
                None,
                None,
                None,
                Some(manager.clone()),
                vec![],
            );
            let policy = serde_json::json!([
                {"id":"z-allow", "priority":1, "table":"filter", "chain":"INPUT", "spec":"-p tcp --dport 8080 -j ACCEPT", "comment":null},
                {"id":"a-deny", "priority":100, "table":"filter", "chain":"INPUT", "spec":"-p tcp --dport 8080 -j DROP", "comment":null}
            ]);
            assert_eq!(
                runtime.apply_firewall(&policy).await.result,
                ResultKind::Completed
            );
            let stored = manager
                .list(ListFilter {
                    source: Some(Source::Control),
                })
                .await
                .unwrap();
            assert!(stored[0].spec.ends_with("ACCEPT"));
            let installed = backend.list_all().await.unwrap();
            assert_eq!(installed.len(), 2);
            assert!(
                installed[0].spec.contains("-j ACCEPT"),
                "priority 1 ACCEPT must precede priority 100 DROP, got {installed:?}"
            );
            pool.close().await;
        }
    }

    mod firewall_unmapped {
        use super::*;
        use nsp_netctl::{DefaultManager, IptablesBackend, LiveRule};

        #[derive(Default)]
        struct ExistingKernel {
            rules: std::sync::Mutex<Vec<LiveRule>>,
        }
        #[async_trait::async_trait]
        impl IptablesBackend for ExistingKernel {
            async fn check(&self, _: &str, _: &str, _: &[String]) -> nsp_netctl::Result<bool> {
                Ok(false)
            }
            async fn append(
                &self,
                table: &str,
                chain: &str,
                spec: &[String],
            ) -> nsp_netctl::Result<()> {
                self.rules.lock().unwrap().push(LiveRule {
                    table: table.into(),
                    chain: chain.into(),
                    spec: spec.join(" "),
                    comment_tag: spec.last().cloned(),
                });
                Ok(())
            }
            async fn insert(
                &self,
                table: &str,
                chain: &str,
                position: usize,
                spec: &[String],
            ) -> nsp_netctl::Result<()> {
                let mut rules = self.rules.lock().unwrap();
                let indices = rules
                    .iter()
                    .enumerate()
                    .filter(|(_, row)| row.table == table && row.chain == chain)
                    .map(|(index, _)| index)
                    .collect::<Vec<_>>();
                if position == 0 || position > indices.len() + 1 {
                    return Err(nsp_netctl::NetctlError::Invalid(
                        "invalid rule position".into(),
                    ));
                }
                let index = indices.get(position - 1).copied().unwrap_or(rules.len());
                rules.insert(
                    index,
                    LiveRule {
                        table: table.into(),
                        chain: chain.into(),
                        spec: spec.join(" "),
                        comment_tag: spec.last().cloned(),
                    },
                );
                Ok(())
            }
            async fn delete(
                &self,
                table: &str,
                chain: &str,
                spec: &[String],
            ) -> nsp_netctl::Result<()> {
                self.rules.lock().unwrap().retain(|row| {
                    row.table != table || row.chain != chain || row.spec != spec.join(" ")
                });
                Ok(())
            }
            async fn list_all(&self) -> nsp_netctl::Result<Vec<LiveRule>> {
                Ok(self.rules.lock().unwrap().clone())
            }
        }

        #[tokio::test]
        async fn managed_firewall_empty_set_removes_preexisting_control_rows_without_mapping() {
            let dir = tempfile::tempdir().unwrap();
            let pool = nsp_db::open(&dir.path().join("policy.db")).await.unwrap();
            let backend = Arc::new(ExistingKernel::default());
            let manager = Arc::new(DefaultManager::new(backend.clone(), pool.clone()));
            let old = manager
                .register(
                    Source::Control,
                    vec![RuleSpec::new(
                        "filter",
                        "INPUT",
                        "-p tcp --dport 8080 -j ACCEPT",
                    )],
                    RegisterOptions::default(),
                )
                .await
                .unwrap();
            let baseline = manager
                .register(
                    Source::WgDriver,
                    vec![RuleSpec::new("nat", "POSTROUTING", "-j MASQUERADE")],
                    RegisterOptions::default(),
                )
                .await
                .unwrap();
            assert_eq!(backend.list_all().await.unwrap().len(), 2);
            assert!(IptablesRepo::new(&pool)
                .managed_rule_ids()
                .await
                .unwrap()
                .is_empty());
            let runtime = ManagedPolicy::new(
                pool.clone(),
                ProxyConfig::default(),
                None,
                None,
                None,
                None,
                None,
                None,
                Some(manager.clone()),
                vec![],
            );
            assert_eq!(
                runtime.apply_firewall(&serde_json::json!([])).await.result,
                ResultKind::Completed
            );
            assert!(IptablesRepo::new(&pool)
                .get(&baseline[0].id)
                .await
                .unwrap()
                .is_some());
            assert!(
                IptablesRepo::new(&pool)
                    .get(&old[0].id)
                    .await
                    .unwrap()
                    .is_none(),
                "a complete empty policy must remove the old control-owned rule"
            );
            assert_eq!(backend.list_all().await.unwrap().len(), 1);
            pool.close().await;
        }
    }

    mod dns_reservation {
        use super::*;
        use nsp_core::{crypto::MasterKey, driver::Driver};
        use nsp_wg_driver::WgConfig;

        #[tokio::test]
        async fn managed_settings_apply_storage_failure_restores_secondary_address_ownership() {
            let dir = tempfile::tempdir().unwrap();
            let pool = nsp_db::open(&dir.path().join("policy.db")).await.unwrap();
            let mut config = ProxyConfig::default();
            config.wireguard.enabled = true;
            config.wireguard.subnet = "127.80.0.0/24".into();
            config.dns.enabled = false;
            config.dns.secondary_bind = Some("127.80.0.2".parse().unwrap());
            config.dns.port = Some(
                std::net::UdpSocket::bind("127.80.0.2:0")
                    .unwrap()
                    .local_addr()
                    .unwrap()
                    .port(),
            );
            let wg = WgDriver::new(
                WgConfig::from_core(&config.wireguard, None).unwrap(),
                pool.clone(),
                Arc::new(MasterKey::generate()),
                None,
            );
            wg.spawn().await.unwrap();
            let dns = DnsDriver::spawn(&config.dns, Some(&wg)).await.unwrap();
            let runtime = ManagedPolicy::new(
                pool.clone(),
                config,
                Some(dns.clone()),
                None,
                Some(wg.clone()),
                None,
                None,
                None,
                None,
                vec![],
            );
            let mut prior = super::settings();
            prior["wg_subnet"] = "127.80.0.0/24".into();
            assert_eq!(
                runtime.apply_settings(&prior).await.result,
                ResultKind::Completed
            );
            assert_eq!(wg.current_dns_secondary().await, None);
            sqlx::query("CREATE TRIGGER deny_policy_update BEFORE UPDATE ON managed_effective_policy BEGIN SELECT RAISE(ABORT, 'storage unavailable'); END").execute(&pool).await.unwrap();
            let mut desired = prior.clone();
            desired["dns"]["enabled"] = true.into();
            desired["dns"]["secondary_upstreams"] =
                serde_json::json!([{"url":"udp://127.0.0.1:9", "tls_insecure":false}]);
            let outcome = runtime.apply_settings(&desired).await;
            assert_eq!(outcome.code, Some(FailureCode::StorageFailure));
            assert!(!dns.effective_config().await.enabled);
            assert_eq!(
                serde_json::to_value(
                    SettingsRepo::new(&pool)
                        .effective_managed_policy()
                        .await
                        .unwrap()
                        .unwrap()
                )
                .unwrap(),
                prior
            );
            let reservation = wg.current_dns_secondary().await;
            dns.abort().await;
            pool.close().await;
            assert_eq!(
                reservation, None,
                "a reverted DNS policy must not retain its new WireGuard address reservation"
            );
        }
    }

    mod nullable_subnet {
        use super::*;
        use nsp_core::{crypto::MasterKey, driver::Driver};
        use nsp_wg_driver::WgConfig;

        #[tokio::test]
        async fn managed_settings_apply_cleared_subnet_allows_the_first_restart_descriptor() {
            let dir = tempfile::tempdir().unwrap();
            let pool = nsp_db::open(&dir.path().join("policy.db")).await.unwrap();
            let mut config = ProxyConfig::default();
            config.http.domain = Some("node.example.invalid".into());
            config.wireguard.enabled = true;
            config.control.enabled = true;
            config.wireguard.subnet = "10.66.66.0/24".into();
            let mut policy = super::settings();
            policy["domain"] = "node.example.invalid".into();
            let master = Arc::new(MasterKey::generate());
            let initial_wg = WgDriver::new(
                WgConfig::from_core(&config.wireguard, config.http.domain.clone()).unwrap(),
                pool.clone(),
                master.clone(),
                None,
            );
            initial_wg.spawn().await.unwrap();
            let runtime = ManagedPolicy::new(
                pool.clone(),
                config.clone(),
                None,
                None,
                Some(initial_wg.clone()),
                None,
                None,
                None,
                None,
                vec![],
            );
            assert_eq!(
                runtime.apply_settings(&policy).await.result,
                ResultKind::Completed
            );
            assert_eq!(initial_wg.subnet().await, None);
            drop(runtime);
            drop(initial_wg);
            pool.close().await;
            let restarted_pool = nsp_db::open(&dir.path().join("policy.db")).await.unwrap();
            hydrate(&restarted_pool, &mut config).await.unwrap();
            assert!(config.wireguard.subnet.is_empty());
            let wg = WgDriver::new(
                WgConfig::from_core(&config.wireguard, config.http.domain.clone()).unwrap(),
                restarted_pool.clone(),
                master,
                None,
            );
            wg.spawn().await.unwrap();
            let descriptor = crate::descriptor::build(&config, None, Some(&wg), None).await;
            restarted_pool.close().await;
            assert!(descriptor.is_ok(), "a completed nullable subnet policy must permit the startup descriptor before the first pull: {descriptor:?}");
        }
    }

    #[test]
    fn managed_policy_startup_has_a_production_caller() {
        let main = include_str!("main.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        let policy = include_str!("managed_policy.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        assert!(
            main.contains("mod managed_policy;"),
            "managed policy module must exist in the executable"
        );
        assert!(
            main.contains("control::spawn("),
            "the executable must start the control receiver"
        );
        assert!(
            policy.contains("pub fn new("),
            "the policy constructor must be present"
        );
        assert!(main.contains("managed_policy::start("), "no production module starts ManagedPolicy; live settings and firewall entry points are unreachable");
        assert!(
            policy.contains("ManagedPolicy::new("),
            "the production start function must construct the projector"
        );
        assert_eq!(main.matches("managed_policy::start(").count(), 1);
        assert!(main.contains("let _managed_policy_runtime = if identity.is_some()"));
    }
    #[tokio::test]
    async fn managed_policy_startup_retains_hydrated_drivers_and_skips_unenrolled_identity() {
        crate::tls::install_default_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("startup.db")).await.unwrap();
        let config = ProxyConfig::default();
        let prior: ManagedSettings = serde_json::from_value(settings()).unwrap();
        SettingsRepo::new(&pool)
            .save_effective_managed_policy(&prior, &config.dns, &config.split_tunnel)
            .await
            .unwrap();
        let mut hydrated = config;
        hydrate(&pool, &mut hydrated).await.unwrap();
        let dns = DnsDriver::spawn(&hydrated.dns, None).await.unwrap();
        let manager = Arc::new(DefaultManager::new(
            Arc::new(CountingBackend::default()),
            pool.clone(),
        ));
        let split = Arc::new(SplitDriver::new(
            hydrated.split_tunnel.clone(),
            manager.clone(),
            pool.clone(),
            None,
            dir.path().join("split/cn-ipv4.cidr"),
        ));
        assert!(start(
            false,
            pool.clone(),
            hydrated.clone(),
            Some(dns.clone()),
            Some(split.clone()),
            None,
            None,
            None,
            Some(manager.clone()),
            &serde_json::json!({"wg_reserved_addresses":"invalid"})
        )
        .unwrap()
        .is_none());
        assert_eq!(
            dns.effective_config().await.query_timeout_ms,
            hydrated.dns.query_timeout_ms
        );
        let runtime = start(
            true,
            pool.clone(),
            hydrated,
            Some(dns.clone()),
            Some(split.clone()),
            None,
            None,
            None,
            Some(manager),
            &serde_json::json!({}),
        )
        .unwrap()
        .unwrap();
        let mut policy = settings();
        policy["dns"]["query_timeout_ms"] = 4321.into();
        policy["split_tunnel"]["mark_cn"] = 512.into();
        assert_eq!(
            runtime.projector.apply_settings(&policy).await.result,
            ResultKind::Completed
        );
        assert_eq!(dns.effective_config().await.query_timeout_ms, Some(4321));
        assert_eq!(split.status_snapshot().config.mark_cn, 512);
        dns.abort().await;
        pool.close().await;
    }

    #[tokio::test]
    async fn managed_firewall_priority_changes_preserve_unchanged_rules() {
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("ordering.db")).await.unwrap();
        let backend = Arc::new(CountingBackend::default());
        let manager = Arc::new(DefaultManager::new(backend.clone(), pool.clone()));
        let runtime = projector(
            pool.clone(),
            ProxyConfig::default(),
            None,
            None,
            Some(manager.clone()),
        );
        let mut policy = firewall();
        assert_eq!(
            runtime.apply_firewall(&policy).await.result,
            ResultKind::Completed
        );
        let ids = IptablesRepo::new(&pool).managed_rule_ids().await.unwrap();
        let retained_id = ids.iter().find(|(id, _)| id == "rule-b").unwrap().1.clone();
        let retained_tag = IptablesRepo::new(&pool)
            .get(&retained_id)
            .await
            .unwrap()
            .unwrap()
            .id;
        policy[0]["priority"] = 3.into();
        let before = backend.calls.load(Ordering::SeqCst);
        assert_eq!(
            runtime.apply_firewall(&policy).await.result,
            ResultKind::Completed
        );
        assert_eq!(backend.calls.load(Ordering::SeqCst), before + 3); // verify, remove and append the changed rule
        let installed = backend.list_all().await.unwrap();
        assert!(installed[0].spec.contains("--dport 8081"));
        assert!(installed[1].spec.contains("--dport 8080"));
        assert!(installed[0]
            .comment_tag
            .as_ref()
            .unwrap()
            .contains(&retained_tag));
        policy[0]["priority"] = 1.into();
        let before = backend.calls.load(Ordering::SeqCst);
        assert_eq!(
            runtime.apply_firewall(&policy).await.result,
            ResultKind::Completed
        );
        assert_eq!(backend.calls.load(Ordering::SeqCst), before + 3);
        let installed = backend.list_all().await.unwrap();
        assert!(installed[0].spec.contains("--dport 8080"));
        assert!(installed[1].spec.contains("--dport 8081"));
        assert_eq!(
            IptablesRepo::new(&pool)
                .managed_rule_ids()
                .await
                .unwrap()
                .iter()
                .find(|(id, _)| id == "rule-b")
                .unwrap()
                .1,
            retained_id
        );
        pool.close().await;
    }

    #[tokio::test]
    async fn managed_policy_startup_null_subnet_advertises_wireguard_then_live_reservations() {
        use nsp_core::{crypto::MasterKey, driver::Driver};
        use nsp_wg_driver::WgConfig;
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("nullable.db")).await.unwrap();
        let mut config = ProxyConfig::default();
        config.http.domain = Some("node.example.invalid".into());
        config.wireguard.enabled = true;
        config.wireguard.subnet.clear();
        let wg = WgDriver::new(
            WgConfig::from_core(&config.wireguard, config.http.domain.clone()).unwrap(),
            pool.clone(),
            Arc::new(MasterKey::generate()),
            None,
        );
        wg.spawn().await.unwrap();
        let descriptor = crate::descriptor::build(&config, None, Some(&wg), None)
            .await
            .unwrap();
        assert_eq!(descriptor["capabilities"], serde_json::json!(["wg"]));
        assert_eq!(descriptor["wg_port"], config.wireguard.port);
        assert!(descriptor["wg_public_key"].as_str().is_some());
        assert_eq!(descriptor["wg_reserved_addresses"], serde_json::json!([]));
        let runtime = start(
            true,
            pool.clone(),
            config.clone(),
            None,
            None,
            Some(wg.clone()),
            None,
            None,
            None,
            &descriptor,
        )
        .unwrap()
        .unwrap();
        let mut policy = settings();
        policy["domain"] = "node.example.invalid".into();
        policy["wg_subnet"] = "10.66.66.0/24".into();
        assert_eq!(
            runtime.projector.apply_settings(&policy).await.result,
            ResultKind::Completed
        );
        let descriptor = crate::descriptor::build(&config, None, Some(&wg), None)
            .await
            .unwrap();
        assert_eq!(
            descriptor["wg_reserved_addresses"],
            serde_json::json!(["10.66.66.1"])
        );
        pool.close().await;
    }
}
