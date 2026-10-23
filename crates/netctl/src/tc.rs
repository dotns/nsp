//! Shared traffic-control manager.
//!
//! The manager owns the persistent `tc_rules` desired state and reconciles it
//! against kernel filters/classes through a small backend trait. Production
//! uses `tc`; tests cover in-memory state and isolated command boundaries.

use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    path::Path,
    process::Stdio,
    sync::Arc,
};

use async_trait::async_trait;
use nsp_db::{
    repo::{TcRuleInsert, TcRuleRow, TcRulesRepo},
    Pool,
};
use serde::{Deserialize, Serialize};
use tokio::{process::Command, sync::Mutex};

use crate::{
    error::{NetctlError, Result},
    model::ReconcileReport,
};

const TC_PARENT_ROOT: &str = "1:";
const TC_INGRESS_PARENT: &str = "ffff:";
const TC_FILTER_KIND_U32: &str = "u32";
const TC_FILTER_PROTOCOL_IP: &str = "ip";
const TC_FILTER_UDP_PRIO_OFFSET: u16 = 1;
const TC_INGRESS_REDIRECT_PRIO: u16 = 1;
/// Quantum of every rate-limit class. The classes hang off the root and
/// never borrow, so it has no effect; set explicitly, it keeps HTB from
/// deriving rate / r2q, which above about 16 Mbit exceeds the kernel's
/// limit and logs "quantum of class ... is big" on every class creation.
const TC_CLASS_QUANTUM: &str = "1514";
/// Hash buckets of the fq_codel leaf under each class: one user's flows.
const TC_LEAF_FLOWS: &str = "64";

const SS_RANGES: OwnerRanges = OwnerRanges {
    class_min: 0x1000,
    class_max: 0x1fff,
    filter_prio: 0x10,
    handle_min: 0x1000,
    handle_max: 0x1fff,
};
const WG_RANGES: OwnerRanges = OwnerRanges {
    class_min: 0x2000,
    class_max: 0x2fff,
    filter_prio: 0x20,
    handle_min: 0x2000,
    handle_max: 0x2fff,
};

const _: () = assert!(SS_RANGES.class_max < WG_RANGES.class_min);
const _: () = assert!(SS_RANGES.handle_max < WG_RANGES.handle_min);
const _: () = assert!(SS_RANGES.capacity().is_power_of_two());
const _: () = assert!(WG_RANGES.capacity().is_power_of_two());

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TcOwner {
    SsDriver,
    WgDriver,
}

impl TcOwner {
    pub fn as_tag(self) -> &'static str {
        match self {
            Self::SsDriver => "ss-driver",
            Self::WgDriver => "wg-driver",
        }
    }

    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "ss-driver" => Some(Self::SsDriver),
            "wg-driver" => Some(Self::WgDriver),
            _ => None,
        }
    }

    pub fn ranges(self) -> OwnerRanges {
        match self {
            Self::SsDriver => SS_RANGES,
            Self::WgDriver => WG_RANGES,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Egress,
    Ingress,
}

impl Direction {
    pub fn as_tag(self) -> &'static str {
        match self {
            Self::Egress => "egress",
            Self::Ingress => "ingress",
        }
    }

    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "egress" => Some(Self::Egress),
            "ingress" => Some(Self::Ingress),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerRanges {
    pub class_min: u32,
    pub class_max: u32,
    pub filter_prio: u16,
    pub handle_min: u32,
    pub handle_max: u32,
}

impl OwnerRanges {
    pub const fn capacity(&self) -> u32 {
        self.class_max - self.class_min + 1
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum FilterSpec {
    SrcIp(Ipv4Addr),
    DstIp(Ipv4Addr),
    TcpSrcPort(u16),
    TcpDstPort(u16),
    UdpSrcPort(u16),
    UdpDstPort(u16),
}

impl FilterSpec {
    pub fn filter_protocol(&self) -> &'static str {
        TC_FILTER_PROTOCOL_IP
    }

    fn tc_match_tokens(&self, filter_protocol: &str) -> Result<Vec<String>> {
        if filter_protocol != self.filter_protocol() {
            return Err(NetctlError::Invalid(format!(
                "filter spec requires protocol {}, got {filter_protocol}",
                self.filter_protocol()
            )));
        }

        let tokens = match self {
            Self::SrcIp(ip) => vec![
                "match".to_owned(),
                "ip".to_owned(),
                "src".to_owned(),
                format!("{ip}/32"),
            ],
            Self::DstIp(ip) => vec![
                "match".to_owned(),
                "ip".to_owned(),
                "dst".to_owned(),
                format!("{ip}/32"),
            ],
            Self::TcpSrcPort(port) => tcp_port_match_tokens("sport", *port),
            Self::TcpDstPort(port) => tcp_port_match_tokens("dport", *port),
            Self::UdpSrcPort(port) => udp_port_match_tokens("sport", *port),
            Self::UdpDstPort(port) => udp_port_match_tokens("dport", *port),
        };
        Ok(tokens)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredClass {
    pub class_dev: String,
    pub redirect_from: Option<String>,
    pub direction: Direction,
    pub class_id: u32,
    pub rate_kbps: u64,
    pub filter: FilterSpec,
}

#[async_trait]
pub trait TcManager: Send + Sync {
    fn owner_ranges(owner: TcOwner) -> OwnerRanges
    where
        Self: Sized;

    async fn apply(&self, owner: TcOwner, desired: Vec<DesiredClass>) -> Result<()>;

    async fn ensure_dev_root(&self, dev: &str) -> Result<bool>;

    async fn reconcile(&self) -> Result<ReconcileReport>;

    async fn remove_owner(&self, owner: TcOwner) -> Result<()>;
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TcRuleIdentity {
    owner: TcOwner,
    class_dev: String,
    parent: String,
    filter_kind: String,
    filter_protocol: String,
    filter_prio: u16,
    filter_handle: u32,
}

impl TcRuleIdentity {
    fn class_id(&self) -> Result<u32> {
        class_id_for_handle(self.owner, self.filter_handle)
    }
}

/// Kernel selector handles are allocated independently of persisted class identities.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LiveTcRule {
    identity: TcRuleIdentity,
    handle: u32,
    /// Whether the class carries its fq_codel leaf; a rule without it is
    /// incomplete and gets reinstalled.
    leaf: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredTcRule {
    identity: TcRuleIdentity,
    redirect_from: Option<String>,
    class_id: u32,
    rate_kbps: u64,
    filter: FilterSpec,
}

impl StoredTcRule {
    fn classid_token(&self) -> String {
        format!("1:{:x}", self.class_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TcDeviceSetup {
    class_dev: String,
    redirect_from: Option<String>,
}

impl From<&StoredTcRule> for TcDeviceSetup {
    fn from(rule: &StoredTcRule) -> Self {
        Self {
            class_dev: rule.identity.class_dev.clone(),
            redirect_from: rule.redirect_from.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct IngressRedirect {
    real_dev: String,
    ifb_dev: String,
}

fn ingress_redirect_for_rule(rule: &StoredTcRule) -> Option<IngressRedirect> {
    rule.redirect_from.as_ref().map(|real_dev| IngressRedirect {
        real_dev: real_dev.clone(),
        ifb_dev: rule.identity.class_dev.clone(),
    })
}

#[async_trait]
trait TcKernel: Send + Sync {
    async fn ensure_device(&self, setup: &TcDeviceSetup) -> Result<()>;
    async fn ensure(&self, rule: &StoredTcRule, handle: Option<u32>) -> Result<()>;
    async fn ensure_dev_root(&self, dev: &str) -> Result<bool>;
    async fn delete(&self, live: &LiveTcRule) -> Result<()>;
    async fn delete_class(&self, identity: &TcRuleIdentity) -> Result<()>;
    async fn list(&self) -> Result<Vec<LiveTcRule>>;
    async fn list_ingress_redirects(&self) -> Result<Vec<IngressRedirect>>;
    async fn delete_ingress_redirect(&self, redirect: &IngressRedirect) -> Result<()>;
}

/// Production traffic-control manager backed by the `tc` command.
pub struct ShellTcManager {
    kernel: Arc<dyn TcKernel>,
    pool: Pool,
    apply_lock: Mutex<()>,
}

impl ShellTcManager {
    pub fn new(pool: Pool) -> Self {
        Self::with_kernel(pool, Arc::new(ShellTcKernel::new()))
    }

    fn with_kernel(pool: Pool, kernel: Arc<dyn TcKernel>) -> Self {
        Self {
            kernel,
            pool,
            apply_lock: Mutex::new(()),
        }
    }

    fn repo(&self) -> TcRulesRepo<'_> {
        TcRulesRepo::new(&self.pool)
    }

    async fn delete_rules(&self, stale: &[LiveTcRule], remaining: &[StoredTcRule]) -> Result<()> {
        for live in stale {
            self.kernel.delete(live).await?;
        }
        let mut deleted_classes = HashSet::new();
        for live in stale {
            let identity = &live.identity;
            let class_id = identity.class_id()?;
            let retained = remaining.iter().any(|rule| {
                rule.identity.class_dev == identity.class_dev
                    && rule.identity.parent == identity.parent
                    && rule.class_id == class_id
            });
            let class_key = (
                identity.class_dev.clone(),
                identity.parent.clone(),
                class_id,
            );
            if !retained && deleted_classes.insert(class_key) {
                self.kernel.delete_class(identity).await?;
            }
        }
        Ok(())
    }

    async fn persisted_rules(&self, owner: Option<TcOwner>) -> Result<Vec<StoredTcRule>> {
        let owner_tag = owner.map(TcOwner::as_tag);
        self.repo()
            .list(owner_tag)
            .await?
            .into_iter()
            .map(row_to_stored)
            .collect()
    }

    async fn ensure_rules(&self, rules: &[StoredTcRule]) -> Result<()> {
        if rules.is_empty() {
            return Ok(());
        }
        let mut seen = HashSet::new();
        for rule in rules {
            let setup = TcDeviceSetup::from(rule);
            if seen.insert(setup.clone()) {
                self.kernel.ensure_device(&setup).await?;
            }
        }
        let handles = self
            .kernel
            .list()
            .await?
            .into_iter()
            .map(|live| (live.identity, live.handle))
            .collect::<HashMap<_, _>>();
        for rule in rules {
            self.kernel
                .ensure(rule, handles.get(&rule.identity).copied())
                .await?;
        }
        Ok(())
    }

    async fn cleanup_ingress_redirects<I>(
        &self,
        candidates: I,
        remaining_rules: &[StoredTcRule],
    ) -> Result<()>
    where
        I: IntoIterator<Item = IngressRedirect>,
    {
        let candidates = candidates.into_iter().collect::<HashSet<_>>();
        if candidates.is_empty() {
            return Ok(());
        }

        let live = self
            .kernel
            .list_ingress_redirects()
            .await?
            .into_iter()
            .collect::<HashSet<_>>();

        for redirect in candidates {
            if !live.contains(&redirect)
                || ingress_redirect_still_needed(&redirect, remaining_rules)
            {
                continue;
            }
            self.kernel.delete_ingress_redirect(&redirect).await?;
        }
        Ok(())
    }
}

/// Live rules with both their filter and their class's fq_codel leaf.
fn complete_identities(live: &[LiveTcRule]) -> HashSet<TcRuleIdentity> {
    live.iter()
        .filter(|live| live.leaf)
        .map(|live| live.identity.clone())
        .collect()
}

fn ingress_redirects_from_rules(rules: &[StoredTcRule]) -> HashSet<IngressRedirect> {
    rules.iter().filter_map(ingress_redirect_for_rule).collect()
}

fn ingress_redirect_still_needed(
    redirect: &IngressRedirect,
    remaining_rules: &[StoredTcRule],
) -> bool {
    remaining_rules.iter().any(|rule| {
        rule.identity.class_dev == redirect.ifb_dev
            || rule.redirect_from.as_deref() == Some(redirect.real_dev.as_str())
    })
}

#[async_trait]
impl TcManager for ShellTcManager {
    fn owner_ranges(owner: TcOwner) -> OwnerRanges
    where
        Self: Sized,
    {
        owner.ranges()
    }

    #[tracing::instrument(skip(self, desired), fields(owner = owner.as_tag(), n = desired.len()))]
    async fn apply(&self, owner: TcOwner, desired: Vec<DesiredClass>) -> Result<()> {
        let desired_rules = desired
            .iter()
            .map(|rule| desired_to_stored(owner, rule))
            .collect::<Result<Vec<_>>>()?;
        let inserts = desired
            .into_iter()
            .map(|desired| desired_to_insert(owner, desired))
            .collect::<Result<Vec<_>>>()?;
        reject_duplicate_identities(&inserts)?;

        let _guard = self.apply_lock.lock().await;
        let previous_rules = self.persisted_rules(Some(owner)).await?;
        let ingress_cleanup_candidates = ingress_redirects_from_rules(&previous_rules);
        let desired_identities: HashSet<TcRuleIdentity> = desired_rules
            .iter()
            .map(|rule| rule.identity.clone())
            .collect();

        let live = self.kernel.list().await?;
        let live_identities = complete_identities(&live);
        let stale = live
            .into_iter()
            .filter(|live| {
                live.identity.owner == owner && !desired_identities.contains(&live.identity)
            })
            .collect::<Vec<_>>();
        self.delete_rules(&stale, &desired_rules).await?;

        // A rule identical to the persisted one and present in the kernel
        // needs no tc call; running tc for every rule on every apply made
        // each change cost as much as the whole set.
        let previous: HashMap<&TcRuleIdentity, &StoredTcRule> = previous_rules
            .iter()
            .map(|rule| (&rule.identity, rule))
            .collect();
        let changed: Vec<StoredTcRule> = desired_rules
            .iter()
            .filter(|rule| {
                previous.get(&rule.identity) != Some(rule)
                    || !live_identities.contains(&rule.identity)
            })
            .cloned()
            .collect();
        self.ensure_rules(&changed).await?;
        let mut remaining_rules = self.persisted_rules(None).await?;
        remaining_rules.retain(|rule| rule.identity.owner != owner);
        remaining_rules.extend(desired_rules);
        self.cleanup_ingress_redirects(ingress_cleanup_candidates, &remaining_rules)
            .await?;
        self.repo().replace_owner(owner.as_tag(), inserts).await?;

        Ok(())
    }

    #[tracing::instrument(skip(self), fields(dev))]
    async fn ensure_dev_root(&self, dev: &str) -> Result<bool> {
        let _guard = self.apply_lock.lock().await;
        self.kernel.ensure_dev_root(dev).await
    }

    #[tracing::instrument(skip(self))]
    async fn reconcile(&self) -> Result<ReconcileReport> {
        let _guard = self.apply_lock.lock().await;
        let mut report = ReconcileReport::default();
        let persisted = self.persisted_rules(None).await?;
        let persisted_identities: HashSet<TcRuleIdentity> =
            persisted.iter().map(|rule| rule.identity.clone()).collect();
        let live = self.kernel.list().await?;
        let live_identities = complete_identities(&live);
        let missing_rules = persisted
            .iter()
            .filter(|rule| !live_identities.contains(&rule.identity))
            .cloned()
            .collect::<Vec<_>>();

        for rule in &persisted {
            if live_identities.contains(&rule.identity) {
                report.kept += 1;
            }
        }
        self.ensure_rules(&missing_rules).await?;
        report.reinserted += missing_rules.len();

        let stale = live
            .into_iter()
            .filter(|live| !persisted_identities.contains(&live.identity))
            .collect::<Vec<_>>();
        self.delete_rules(&stale, &persisted).await?;
        report.pruned += stale.len();
        let live_redirects = self.kernel.list_ingress_redirects().await?;
        self.cleanup_ingress_redirects(live_redirects, &persisted)
            .await?;

        Ok(report)
    }

    #[tracing::instrument(skip(self), fields(owner = owner.as_tag()))]
    async fn remove_owner(&self, owner: TcOwner) -> Result<()> {
        let _guard = self.apply_lock.lock().await;
        let previous_rules = self.persisted_rules(Some(owner)).await?;
        let ingress_cleanup_candidates = ingress_redirects_from_rules(&previous_rules);
        let live = self.kernel.list().await?;
        let stale = live
            .into_iter()
            .filter(|live| live.identity.owner == owner)
            .collect::<Vec<_>>();
        let remaining = self
            .persisted_rules(None)
            .await?
            .into_iter()
            .filter(|rule| rule.identity.owner != owner)
            .collect::<Vec<_>>();
        self.delete_rules(&stale, &remaining).await?;
        self.cleanup_ingress_redirects(ingress_cleanup_candidates, &remaining)
            .await?;
        self.repo().delete_owner(owner.as_tag()).await?;
        Ok(())
    }
}

const SYS_CLASS_NET: &str = "/sys/class/net";

/// Names of the network devices listed under `root` (`/sys/class/net`).
///
/// The directory also holds driver control files such as the bonding
/// driver's `bonding_masters`; only entries that expose an `ifindex`
/// attribute are devices.
async fn net_devices(root: &Path) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut entries = tokio::fs::read_dir(root).await?;
    while let Some(entry) = entries.next_entry().await? {
        match tokio::fs::metadata(entry.path().join("ifindex")).await {
            Ok(_) => out.push(entry.file_name().to_string_lossy().into_owned()),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(out)
}

#[derive(Debug, Clone)]
struct ShellTcKernel {
    bin: String,
    ip_bin: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum KernelBin {
    Tc,
    Ip,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KernelCommand {
    bin: KernelBin,
    args: Vec<String>,
    ok_if_exists: bool,
}

impl KernelCommand {
    fn tc(args: Vec<String>) -> Self {
        Self {
            bin: KernelBin::Tc,
            args,
            ok_if_exists: false,
        }
    }

    fn tc_existing_ok(args: Vec<String>) -> Self {
        Self {
            bin: KernelBin::Tc,
            args,
            ok_if_exists: true,
        }
    }

    fn ip(args: Vec<String>) -> Self {
        Self {
            bin: KernelBin::Ip,
            args,
            ok_if_exists: false,
        }
    }

    fn ip_existing_ok(args: Vec<String>) -> Self {
        Self {
            bin: KernelBin::Ip,
            args,
            ok_if_exists: true,
        }
    }
}

impl ShellTcKernel {
    async fn qdisc_json(&self, dev: &str) -> Result<String> {
        self.inventory_json(&["-j", "qdisc", "show", "dev", dev])
            .await
    }

    async fn filter_json(&self, dev: &str, parent: &str) -> Result<String> {
        self.inventory_json(&["-j", "filter", "show", "dev", dev, "parent", parent])
            .await
    }

    async fn inventory_json(&self, args: &[&str]) -> Result<String> {
        let output = Command::new(&self.bin)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .await
            .map_err(|error| NetctlError::Backend(format!("spawn {}: {error}", self.bin)))?;
        if !output.status.success() {
            return Err(NetctlError::Rejected(
                String::from_utf8_lossy(&output.stderr).into_owned(),
            ));
        }
        String::from_utf8(output.stdout)
            .map_err(|error| NetctlError::Backend(format!("decode tc inventory: {error}")))
    }

    fn new() -> Self {
        Self {
            bin: "tc".to_owned(),
            ip_bin: "ip".to_owned(),
        }
    }

    async fn run_bin(&self, bin: &str, args: &[String]) -> Result<(bool, String)> {
        let output = Command::new(bin)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .map_err(|e| NetctlError::Backend(format!("spawn {bin}: {e}")))?;
        Ok((
            output.status.success(),
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ))
    }

    async fn run(&self, args: Vec<String>) -> Result<(bool, String)> {
        self.run_bin(&self.bin, &args).await
    }

    async fn run_command(&self, command: &KernelCommand) -> Result<()> {
        let bin = match command.bin {
            KernelBin::Tc => self.bin.as_str(),
            KernelBin::Ip => self.ip_bin.as_str(),
        };
        let (ok, stderr) = self.run_bin(bin, &command.args).await?;
        if ok || (command.ok_if_exists && is_existing_object(&stderr)) {
            Ok(())
        } else {
            Err(NetctlError::Rejected(stderr))
        }
    }

    async fn run_delete(&self, args: Vec<String>) -> Result<()> {
        let (ok, stderr) = self.run(args).await?;
        if ok || is_missing_tc_object(&stderr) {
            Ok(())
        } else {
            Err(NetctlError::Rejected(stderr))
        }
    }

    async fn run_delete_command(&self, command: &KernelCommand) -> Result<()> {
        let bin = match command.bin {
            KernelBin::Tc => self.bin.as_str(),
            KernelBin::Ip => self.ip_bin.as_str(),
        };
        let (ok, stderr) = self.run_bin(bin, &command.args).await?;
        if ok || is_missing_tc_object(&stderr) {
            Ok(())
        } else {
            Err(NetctlError::Rejected(stderr))
        }
    }

    async fn run_probe_step(&self, dev: &str, step: &str, command: &KernelCommand) -> Option<bool> {
        let bin = match command.bin {
            KernelBin::Tc => self.bin.as_str(),
            KernelBin::Ip => self.ip_bin.as_str(),
        };
        match self.run_bin(bin, &command.args).await {
            Ok((true, _)) => Some(true),
            Ok((false, stderr)) if command.ok_if_exists && is_existing_object(&stderr) => {
                Some(false)
            }
            Ok((false, stderr)) => {
                tracing::warn!(
                    target: "nsp::tc",
                    dev,
                    step,
                    stderr,
                    "tc dev-root probe failed"
                );
                None
            }
            Err(err) => {
                tracing::warn!(
                    target: "nsp::tc",
                    dev,
                    step,
                    error = %err,
                    "tc dev-root probe failed"
                );
                None
            }
        }
    }

    async fn rollback_probe(&self, dev: &str, rollback: Vec<KernelCommand>) {
        for command in rollback.into_iter().rev() {
            if let Err(err) = self.run_delete_command(&command).await {
                tracing::warn!(
                    target: "nsp::tc",
                    dev,
                    error = %err,
                    "tc dev-root probe rollback failed"
                );
            }
        }
    }
}

#[async_trait]
impl TcKernel for ShellTcKernel {
    async fn ensure_device(&self, setup: &TcDeviceSetup) -> Result<()> {
        for mut command in device_setup_command_plan(setup)? {
            if command.args.first().map(String::as_str) == Some("filter") {
                let real_dev = setup.redirect_from.as_deref().expect("redirect command");
                let live = self.filter_json(real_dev, TC_INGRESS_PARENT).await?;
                let handles = parse_tc_ingress_redirect_handles(real_dev, &live)?;
                let existing = handles
                    .iter()
                    .find(|(redirect, _)| redirect.ifb_dev == setup.class_dev);
                use_kernel_handle(&mut command, existing.map(|(_, handle)| *handle));
            }
            self.run_command(&command).await?;
        }
        Ok(())
    }

    async fn ensure(&self, rule: &StoredTcRule, handle: Option<u32>) -> Result<()> {
        for mut command in ensure_command_plan(rule)? {
            if command.args.first().map(String::as_str) == Some("filter") {
                use_kernel_handle(&mut command, handle);
            }
            self.run_command(&command).await?;
        }
        Ok(())
    }

    async fn ensure_dev_root(&self, dev: &str) -> Result<bool> {
        if let Err(err) = validate_device_name("dev", dev) {
            tracing::warn!(
                target: "nsp::tc",
                dev,
                error = %err,
                "tc dev-root probe skipped invalid device"
            );
            return Ok(false);
        }

        let ifb_dev = format!("nsp-ifb-{dev}");
        if let Err(err) = validate_device_name("ifb_dev", &ifb_dev) {
            tracing::warn!(
                target: "nsp::tc",
                dev,
                ifb_dev,
                error = %err,
                "tc dev-root probe skipped invalid ifb device"
            );
            return Ok(false);
        }

        let steps = vec![
            (
                "root htb qdisc",
                KernelCommand::tc_existing_ok(vec![
                    "qdisc".to_owned(),
                    "add".to_owned(),
                    "dev".to_owned(),
                    dev.to_owned(),
                    "root".to_owned(),
                    "handle".to_owned(),
                    "1:".to_owned(),
                    "htb".to_owned(),
                    "default".to_owned(),
                    "9999".to_owned(),
                ]),
                Some(KernelCommand::tc(vec![
                    "qdisc".to_owned(),
                    "del".to_owned(),
                    "dev".to_owned(),
                    dev.to_owned(),
                    "root".to_owned(),
                ])),
            ),
            (
                "ingress qdisc",
                KernelCommand::tc_existing_ok(vec![
                    "qdisc".to_owned(),
                    "add".to_owned(),
                    "dev".to_owned(),
                    dev.to_owned(),
                    "handle".to_owned(),
                    "ffff:".to_owned(),
                    "ingress".to_owned(),
                ]),
                Some(KernelCommand::tc(vec![
                    "qdisc".to_owned(),
                    "del".to_owned(),
                    "dev".to_owned(),
                    dev.to_owned(),
                    "ingress".to_owned(),
                ])),
            ),
            (
                "ifb device",
                KernelCommand::ip_existing_ok(vec![
                    "link".to_owned(),
                    "add".to_owned(),
                    ifb_dev.clone(),
                    "type".to_owned(),
                    "ifb".to_owned(),
                ]),
                Some(KernelCommand::ip(vec![
                    "link".to_owned(),
                    "del".to_owned(),
                    ifb_dev.clone(),
                ])),
            ),
            (
                "ifb up",
                KernelCommand::ip(vec![
                    "link".to_owned(),
                    "set".to_owned(),
                    "dev".to_owned(),
                    ifb_dev.clone(),
                    "up".to_owned(),
                ]),
                None,
            ),
            (
                "ifb root htb qdisc",
                KernelCommand::tc_existing_ok(vec![
                    "qdisc".to_owned(),
                    "add".to_owned(),
                    "dev".to_owned(),
                    ifb_dev.clone(),
                    "root".to_owned(),
                    "handle".to_owned(),
                    "1:".to_owned(),
                    "htb".to_owned(),
                    "default".to_owned(),
                    "9999".to_owned(),
                ]),
                Some(KernelCommand::tc(vec![
                    "qdisc".to_owned(),
                    "del".to_owned(),
                    "dev".to_owned(),
                    ifb_dev,
                    "root".to_owned(),
                ])),
            ),
        ];

        let mut rollback = Vec::with_capacity(steps.len());
        for (step, command, undo) in steps {
            let Some(created) = self.run_probe_step(dev, step, &command).await else {
                self.rollback_probe(dev, rollback).await;
                return Ok(false);
            };
            if created {
                if let Some(undo) = undo {
                    rollback.push(undo);
                }
            }
        }

        self.rollback_probe(dev, rollback).await;
        Ok(true)
    }

    async fn delete(&self, live: &LiveTcRule) -> Result<()> {
        let identity = &live.identity;
        self.run_delete(vec![
            "filter".to_owned(),
            "del".to_owned(),
            "dev".to_owned(),
            identity.class_dev.clone(),
            "parent".to_owned(),
            identity.parent.clone(),
            "protocol".to_owned(),
            identity.filter_protocol.clone(),
            "prio".to_owned(),
            identity.filter_prio.to_string(),
            "handle".to_owned(),
            format!("0x{:x}", live.handle),
            identity.filter_kind.clone(),
        ])
        .await
    }

    async fn delete_class(&self, identity: &TcRuleIdentity) -> Result<()> {
        self.run_delete(vec![
            "class".to_owned(),
            "del".to_owned(),
            "dev".to_owned(),
            identity.class_dev.clone(),
            "parent".to_owned(),
            identity.parent.clone(),
            "classid".to_owned(),
            format!("1:{:x}", identity.class_id()?),
        ])
        .await
    }

    async fn list(&self) -> Result<Vec<LiveTcRule>> {
        let mut out = Vec::new();
        for dev in net_devices(Path::new(SYS_CLASS_NET)).await? {
            let live = self.filter_json(&dev, TC_PARENT_ROOT).await?;
            let mut rules = parse_tc_filter_json(&dev, TC_PARENT_ROOT, &live)?;
            if !rules.is_empty() {
                let leaves = parse_tc_fq_codel_leaves(&self.qdisc_json(&dev).await?)?;
                for rule in &mut rules {
                    rule.leaf = leaves.contains(&rule.identity.class_id()?);
                }
            }
            out.extend(rules);
        }
        Ok(out)
    }

    async fn list_ingress_redirects(&self) -> Result<Vec<IngressRedirect>> {
        let mut out = Vec::new();
        for dev in net_devices(Path::new(SYS_CLASS_NET)).await? {
            let live = self.filter_json(&dev, TC_INGRESS_PARENT).await?;
            out.extend(parse_tc_ingress_redirect_json(&dev, &live)?);
        }
        Ok(out)
    }

    async fn delete_ingress_redirect(&self, redirect: &IngressRedirect) -> Result<()> {
        let live = self
            .filter_json(&redirect.real_dev, TC_INGRESS_PARENT)
            .await?;
        for (_, handle) in parse_tc_ingress_redirect_handles(&redirect.real_dev, &live)?
            .into_iter()
            .filter(|(candidate, _)| candidate == redirect)
        {
            self.run_delete(vec![
                "filter".to_owned(),
                "del".to_owned(),
                "dev".to_owned(),
                redirect.real_dev.clone(),
                "parent".to_owned(),
                TC_INGRESS_PARENT.to_owned(),
                "protocol".to_owned(),
                TC_FILTER_PROTOCOL_IP.to_owned(),
                "prio".to_owned(),
                TC_INGRESS_REDIRECT_PRIO.to_string(),
                "handle".to_owned(),
                format!("0x{handle:x}"),
                TC_FILTER_KIND_U32.to_owned(),
            ])
            .await?;
        }
        Ok(())
    }
}

fn device_setup_command_plan(setup: &TcDeviceSetup) -> Result<Vec<KernelCommand>> {
    validate_device_name("class_dev", &setup.class_dev)?;
    if let Some(real_dev) = setup.redirect_from.as_deref() {
        validate_device_name("redirect_from", real_dev)?;
    }

    let mut commands = Vec::new();
    if setup.redirect_from.is_some() {
        commands.push(KernelCommand::ip_existing_ok(vec![
            "link".to_owned(),
            "add".to_owned(),
            setup.class_dev.clone(),
            "type".to_owned(),
            "ifb".to_owned(),
        ]));
        commands.push(KernelCommand::ip(vec![
            "link".to_owned(),
            "set".to_owned(),
            "dev".to_owned(),
            setup.class_dev.clone(),
            "up".to_owned(),
        ]));
    }

    commands.push(KernelCommand::tc_existing_ok(vec![
        "qdisc".to_owned(),
        "add".to_owned(),
        "dev".to_owned(),
        setup.class_dev.clone(),
        "root".to_owned(),
        "handle".to_owned(),
        TC_PARENT_ROOT.to_owned(),
        "htb".to_owned(),
    ]));

    if let Some(real_dev) = setup.redirect_from.as_deref() {
        commands.push(KernelCommand::tc_existing_ok(vec![
            "qdisc".to_owned(),
            "add".to_owned(),
            "dev".to_owned(),
            real_dev.to_owned(),
            "handle".to_owned(),
            TC_INGRESS_PARENT.to_owned(),
            "ingress".to_owned(),
        ]));
        commands.push(KernelCommand::tc(vec![
            "filter".to_owned(),
            "replace".to_owned(),
            "dev".to_owned(),
            real_dev.to_owned(),
            "parent".to_owned(),
            TC_INGRESS_PARENT.to_owned(),
            "protocol".to_owned(),
            TC_FILTER_PROTOCOL_IP.to_owned(),
            "prio".to_owned(),
            TC_INGRESS_REDIRECT_PRIO.to_string(),
            TC_FILTER_KIND_U32.to_owned(),
            "match".to_owned(),
            "u32".to_owned(),
            "0".to_owned(),
            "0".to_owned(),
            "action".to_owned(),
            "mirred".to_owned(),
            "egress".to_owned(),
            "redirect".to_owned(),
            "dev".to_owned(),
            setup.class_dev.clone(),
        ]));
    }

    Ok(commands)
}

fn ensure_command_plan(rule: &StoredTcRule) -> Result<Vec<KernelCommand>> {
    let class_dev = &rule.identity.class_dev;
    let mut commands = Vec::new();

    let rate = format!("{}kbit", rule.rate_kbps);
    commands.push(KernelCommand::tc(vec![
        "class".to_owned(),
        "replace".to_owned(),
        "dev".to_owned(),
        class_dev.clone(),
        "parent".to_owned(),
        rule.identity.parent.clone(),
        "classid".to_owned(),
        rule.classid_token(),
        "htb".to_owned(),
        "rate".to_owned(),
        rate.clone(),
        "ceil".to_owned(),
        rate,
        "quantum".to_owned(),
        TC_CLASS_QUANTUM.to_owned(),
    ]));
    // fq_codel keeps the class's own queue short and fair between the
    // user's flows; the default leaf is a FIFO as long as the device's tx
    // queue. One user's traffic needs few hash buckets. Added, not
    // replaced: fq_codel rejects a change of its flow count, so replacing
    // an existing leaf fails with EINVAL; an existing leaf is kept.
    commands.push(KernelCommand::tc_existing_ok(vec![
        "qdisc".to_owned(),
        "add".to_owned(),
        "dev".to_owned(),
        class_dev.clone(),
        "parent".to_owned(),
        rule.classid_token(),
        "fq_codel".to_owned(),
        "flows".to_owned(),
        TC_LEAF_FLOWS.to_owned(),
    ]));

    let mut filter_args = vec![
        "filter".to_owned(),
        "replace".to_owned(),
        "dev".to_owned(),
        class_dev.clone(),
        "parent".to_owned(),
        rule.identity.parent.clone(),
        "protocol".to_owned(),
        rule.identity.filter_protocol.clone(),
        "prio".to_owned(),
        rule.identity.filter_prio.to_string(),
        rule.identity.filter_kind.clone(),
    ];
    filter_args.extend(
        rule.filter
            .tc_match_tokens(&rule.identity.filter_protocol)?,
    );
    filter_args.push("flowid".to_owned());
    filter_args.push(rule.classid_token());
    commands.push(KernelCommand::tc(filter_args));

    Ok(commands)
}

fn use_kernel_handle(command: &mut KernelCommand, handle: Option<u32>) {
    if let Some(handle) = handle {
        let kind = command
            .args
            .iter()
            .position(|arg| arg == TC_FILTER_KIND_U32)
            .expect("u32 filter command");
        command
            .args
            .splice(kind..kind, ["handle".to_owned(), format!("0x{handle:x}")]);
    }
}

fn desired_to_stored(owner: TcOwner, desired: &DesiredClass) -> Result<StoredTcRule> {
    Ok(StoredTcRule {
        identity: TcRuleIdentity {
            owner,
            class_dev: desired.class_dev.clone(),
            parent: TC_PARENT_ROOT.into(),
            filter_kind: TC_FILTER_KIND_U32.into(),
            filter_protocol: desired.filter.filter_protocol().into(),
            filter_prio: filter_prio_for(owner, &desired.filter)?,
            filter_handle: handle_for_class(owner, desired.class_id)?,
        },
        redirect_from: desired.redirect_from.clone(),
        class_id: desired.class_id,
        rate_kbps: desired.rate_kbps,
        filter: desired.filter.clone(),
    })
}

fn desired_to_insert(owner: TcOwner, desired: DesiredClass) -> Result<TcRuleInsert> {
    validate_device_name("class_dev", &desired.class_dev)?;
    if let Some(redirect_from) = desired.redirect_from.as_deref() {
        validate_device_name("redirect_from", redirect_from)?;
    }
    if desired.rate_kbps == 0 {
        return Err(NetctlError::Invalid(
            "rate_kbps must be greater than zero".into(),
        ));
    }
    let rate_kbps = i64::try_from(desired.rate_kbps)
        .map_err(|_| NetctlError::Invalid("rate_kbps is too large".into()))?;
    let ranges = owner.ranges();
    if desired.class_id < ranges.class_min || desired.class_id > ranges.class_max {
        return Err(NetctlError::Invalid(format!(
            "class_id 0x{:x} outside {} range 0x{:x}..=0x{:x}",
            desired.class_id,
            owner.as_tag(),
            ranges.class_min,
            ranges.class_max
        )));
    }

    let filter_protocol = desired.filter.filter_protocol();
    let filter_prio = filter_prio_for(owner, &desired.filter)?;
    desired.filter.tc_match_tokens(filter_protocol)?;
    let filter_handle = handle_for_class(owner, desired.class_id)?;
    let id = stable_rule_id(
        owner,
        &desired.class_dev,
        TC_PARENT_ROOT,
        filter_prio,
        filter_handle,
        TC_FILTER_KIND_U32,
        filter_protocol,
    );
    let filter_spec = serde_json::to_string(&desired.filter)
        .map_err(|e| NetctlError::Invalid(format!("encode filter spec: {e}")))?;
    let comment_tag = format!("nsp:{}:{id}", owner.as_tag());

    Ok(TcRuleInsert {
        id,
        owner: owner.as_tag().to_owned(),
        class_dev: desired.class_dev,
        redirect_from: desired.redirect_from,
        parent: TC_PARENT_ROOT.to_owned(),
        direction: desired.direction.as_tag().to_owned(),
        class_id: i64::from(desired.class_id),
        rate_kbps,
        filter_kind: TC_FILTER_KIND_U32.to_owned(),
        filter_protocol: filter_protocol.to_owned(),
        filter_prio: i64::from(filter_prio),
        filter_handle: i64::from(filter_handle),
        filter_spec,
        comment_tag,
    })
}

fn reject_duplicate_identities(inserts: &[TcRuleInsert]) -> Result<()> {
    let mut seen = HashSet::new();
    for insert in inserts {
        let key = (
            insert.owner.as_str(),
            insert.class_dev.as_str(),
            insert.parent.as_str(),
            insert.filter_prio,
            insert.filter_handle,
            insert.filter_kind.as_str(),
            insert.filter_protocol.as_str(),
        );
        if !seen.insert(key) {
            return Err(NetctlError::Invalid(format!(
                "duplicate tc filter identity for {} on {} handle 0x{:x}",
                insert.owner, insert.class_dev, insert.filter_handle
            )));
        }
    }
    Ok(())
}

fn row_to_stored(row: TcRuleRow) -> Result<StoredTcRule> {
    let owner = TcOwner::from_tag(&row.owner)
        .ok_or_else(|| NetctlError::Invalid(format!("unknown tc owner: {}", row.owner)))?;
    Direction::from_tag(&row.direction)
        .ok_or_else(|| NetctlError::Invalid(format!("unknown tc direction: {}", row.direction)))?;
    let class_id = u32::try_from(row.class_id)
        .map_err(|_| NetctlError::Invalid(format!("invalid class_id: {}", row.class_id)))?;
    let rate_kbps = u64::try_from(row.rate_kbps)
        .map_err(|_| NetctlError::Invalid(format!("invalid rate_kbps: {}", row.rate_kbps)))?;
    let filter_prio = u16::try_from(row.filter_prio)
        .map_err(|_| NetctlError::Invalid(format!("invalid filter_prio: {}", row.filter_prio)))?;
    let filter_handle = u32::try_from(row.filter_handle).map_err(|_| {
        NetctlError::Invalid(format!("invalid filter_handle: {}", row.filter_handle))
    })?;
    let expected_handle = handle_for_class(owner, class_id)?;
    if filter_handle != expected_handle {
        return Err(NetctlError::Invalid(format!(
            "filter_handle 0x{filter_handle:x} does not match class_id 0x{class_id:x}"
        )));
    }
    if row.filter_kind != TC_FILTER_KIND_U32 {
        return Err(NetctlError::Invalid(format!(
            "unsupported tc filter kind: {}",
            row.filter_kind
        )));
    }
    let filter: FilterSpec = serde_json::from_str(&row.filter_spec)
        .map_err(|e| NetctlError::Invalid(format!("decode filter spec: {e}")))?;
    filter.tc_match_tokens(&row.filter_protocol)?;

    let expected_comment = format!("nsp:{}:{}", owner.as_tag(), row.id);
    if row.comment_tag != expected_comment {
        return Err(NetctlError::Invalid(format!(
            "tc comment_tag mismatch for {}",
            row.id
        )));
    }

    Ok(StoredTcRule {
        identity: TcRuleIdentity {
            owner,
            class_dev: row.class_dev,
            parent: row.parent,
            filter_kind: row.filter_kind,
            filter_protocol: row.filter_protocol,
            filter_prio,
            filter_handle,
        },
        redirect_from: row.redirect_from,
        class_id,
        rate_kbps,
        filter,
    })
}

fn handle_for_class(owner: TcOwner, class_id: u32) -> Result<u32> {
    let ranges = owner.ranges();
    if class_id < ranges.class_min || class_id > ranges.class_max {
        return Err(NetctlError::Invalid(format!(
            "class_id 0x{class_id:x} outside {} range",
            owner.as_tag()
        )));
    }
    Ok(ranges.handle_min + (class_id - ranges.class_min))
}

fn class_id_for_handle(owner: TcOwner, handle: u32) -> Result<u32> {
    let ranges = owner.ranges();
    if handle < ranges.handle_min || handle > ranges.handle_max {
        return Err(NetctlError::Invalid(format!(
            "filter_handle 0x{handle:x} outside {} range",
            owner.as_tag()
        )));
    }
    Ok(ranges.class_min + (handle - ranges.handle_min))
}

fn owner_for_class(filter_prio: u16, class_id: u32) -> Option<TcOwner> {
    [TcOwner::SsDriver, TcOwner::WgDriver]
        .into_iter()
        .find(|owner| {
            let ranges = owner.ranges();
            let udp_prio = ranges.filter_prio.saturating_add(TC_FILTER_UDP_PRIO_OFFSET);
            (filter_prio == ranges.filter_prio || filter_prio == udp_prio)
                && class_id >= ranges.class_min
                && class_id <= ranges.class_max
        })
}

fn filter_prio_for(owner: TcOwner, filter: &FilterSpec) -> Result<u16> {
    let base = owner.ranges().filter_prio;
    match filter {
        FilterSpec::UdpSrcPort(_) | FilterSpec::UdpDstPort(_) => base
            .checked_add(TC_FILTER_UDP_PRIO_OFFSET)
            .ok_or_else(|| NetctlError::Invalid("udp filter prio overflow".to_owned())),
        _ => Ok(base),
    }
}

fn stable_rule_id(
    owner: TcOwner,
    class_dev: &str,
    parent: &str,
    filter_prio: u16,
    filter_handle: u32,
    filter_kind: &str,
    filter_protocol: &str,
) -> String {
    format!(
        "{}-{}-{}-{:x}-{:x}-{}-{}",
        owner.as_tag(),
        sanitize_id_part(class_dev),
        sanitize_id_part(parent),
        filter_prio,
        filter_handle,
        sanitize_id_part(filter_kind),
        sanitize_id_part(filter_protocol)
    )
}

fn sanitize_id_part(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

fn validate_device_name(field: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() {
        return Err(NetctlError::Invalid(format!("{field} is empty")));
    }
    if value.chars().any(char::is_whitespace) {
        return Err(NetctlError::Invalid(format!(
            "{field} contains whitespace: {value}"
        )));
    }
    Ok(())
}

fn tcp_port_match_tokens(kind: &str, port: u16) -> Vec<String> {
    port_match_tokens("6", kind, port)
}

fn udp_port_match_tokens(kind: &str, port: u16) -> Vec<String> {
    port_match_tokens("17", kind, port)
}

fn port_match_tokens(protocol: &str, kind: &str, port: u16) -> Vec<String> {
    vec![
        "match".to_owned(),
        "ip".to_owned(),
        "protocol".to_owned(),
        protocol.to_owned(),
        "0xff".to_owned(),
        "match".to_owned(),
        "ip".to_owned(),
        kind.to_owned(),
        port.to_string(),
        "0xffff".to_owned(),
    ]
}

fn is_missing_tc_object(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("no such")
        || lower.contains("cannot find")
        || lower.contains("not found")
        || lower.contains("invalid argument")
}

fn is_existing_object(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("file exists")
        || lower.contains("already exists")
        || lower.contains("exclusivity flag on")
}

fn invalid_inventory(message: &str) -> NetctlError {
    NetctlError::Backend(format!("invalid tc inventory: {message}"))
}

fn inventory_handle(item: &serde_json::Value) -> Option<u32> {
    item.get("handle")
        .or_else(|| item.pointer("/options/handle"))
        .or_else(|| item.pointer("/options/fh"))
        .and_then(parse_u32_value)
}

fn validate_mirred_actions(value: &serde_json::Value) -> Result<()> {
    match value {
        serde_json::Value::Object(map) => {
            if map.get("kind").and_then(serde_json::Value::as_str) == Some("mirred") {
                for field in ["mirred_action", "direction", "to_dev"] {
                    if map.get(field).and_then(serde_json::Value::as_str).is_none() {
                        return Err(invalid_inventory("invalid mirred action"));
                    }
                }
            }
            for value in map.values() {
                validate_mirred_actions(value)?;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                validate_mirred_actions(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn parse_tc_inventory(text: &str) -> Result<Vec<serde_json::Value>> {
    let items = serde_json::from_str::<Vec<serde_json::Value>>(text)
        .map_err(|error| NetctlError::Backend(format!("decode tc inventory: {error}")))?;
    for item in &items {
        let map = item
            .as_object()
            .ok_or_else(|| invalid_inventory("filter must be an object"))?;
        for field in ["kind", "protocol"] {
            if map.get(field).and_then(serde_json::Value::as_str).is_none() {
                return Err(invalid_inventory("missing filter kind or protocol"));
            }
        }
        let priority = item.get("prio").or_else(|| item.get("pref"));
        if priority.and_then(parse_u16_value).is_none() {
            return Err(invalid_inventory("invalid filter priority"));
        }
        for field in ["prio", "pref"] {
            if map
                .get(field)
                .is_some_and(|value| parse_u16_value(value).is_none())
            {
                return Err(invalid_inventory("invalid filter priority"));
            }
        }
        if map.get("parent").is_some_and(|value| !value.is_string()) {
            return Err(invalid_inventory("invalid filter parent"));
        }
        if map.get("options").is_some_and(|value| !value.is_object()) {
            return Err(invalid_inventory("filter options must be an object"));
        }
        if item.get("kind").and_then(serde_json::Value::as_str) != Some(TC_FILTER_KIND_U32) {
            continue;
        }
        for value in [
            item.get("handle"),
            item.pointer("/options/handle"),
            item.pointer("/options/fh"),
        ]
        .into_iter()
        .flatten()
        {
            if parse_u32_value(value).is_none() {
                return Err(invalid_inventory("invalid u32 handle"));
            }
        }
        if let Some(flowid) = item.pointer("/options/flowid") {
            let (major, minor) = flowid
                .as_str()
                .and_then(|text| text.split_once(':'))
                .ok_or_else(|| invalid_inventory("invalid flowid"))?;
            if u16::from_str_radix(major, 16).is_err()
                || u16::from_str_radix(minor, 16).is_err()
                || inventory_handle(item).is_none()
            {
                return Err(invalid_inventory(
                    "invalid flowid or missing selector handle",
                ));
            }
        }
        if let Some(actions) = item.pointer("/options/actions") {
            let actions = actions
                .as_array()
                .ok_or_else(|| invalid_inventory("actions must be an array"))?;
            for action in actions {
                if action
                    .get("kind")
                    .and_then(serde_json::Value::as_str)
                    .is_none()
                {
                    return Err(invalid_inventory("invalid filter action"));
                }
            }
        }
        validate_mirred_actions(item)?;
    }
    Ok(items)
}

fn parse_tc_filter_json(dev: &str, parent: &str, text: &str) -> Result<Vec<LiveTcRule>> {
    Ok(parse_tc_inventory(text)?
        .iter()
        .filter_map(|item| {
            let filter_kind = item.get("kind")?.as_str()?.to_owned();
            if filter_kind != TC_FILTER_KIND_U32 {
                return None;
            }
            let filter_protocol = item.get("protocol")?.as_str()?.to_owned();
            let filter_prio = item
                .get("prio")
                .or_else(|| item.get("pref"))
                .and_then(parse_u16_value)?;
            let filter_handle = inventory_handle(item)?;
            let flowid = item.pointer("/options/flowid")?.as_str()?;
            let (major, minor) = flowid.split_once(':')?;
            if major != "1" {
                return None;
            }
            let class_id = u32::from_str_radix(minor, 16).ok()?;
            let owner = owner_for_class(filter_prio, class_id)?;
            let logical_handle = handle_for_class(owner, class_id).ok()?;
            Some(LiveTcRule {
                handle: filter_handle,
                leaf: false,
                identity: TcRuleIdentity {
                    owner,
                    class_dev: dev.to_owned(),
                    parent: parent.to_owned(),
                    filter_kind,
                    filter_protocol,
                    filter_prio,
                    filter_handle: logical_handle,
                },
            })
        })
        .collect())
}

/// Minors of the `1:` classes that carry an fq_codel leaf.
fn parse_tc_fq_codel_leaves(text: &str) -> Result<HashSet<u32>> {
    let items = serde_json::from_str::<Vec<serde_json::Value>>(text)
        .map_err(|error| NetctlError::Backend(format!("decode tc qdisc inventory: {error}")))?;
    let mut leaves = HashSet::new();
    for item in &items {
        let kind = item
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| invalid_inventory("qdisc without a kind"))?;
        let parent = match item.get("parent") {
            None => continue,
            Some(parent) => parent
                .as_str()
                .ok_or_else(|| invalid_inventory("invalid qdisc parent"))?,
        };
        if kind != "fq_codel" {
            continue;
        }
        if let Some(minor) = parent
            .strip_prefix(TC_PARENT_ROOT)
            .and_then(|minor| u32::from_str_radix(minor, 16).ok())
        {
            leaves.insert(minor);
        }
    }
    Ok(leaves)
}

fn parse_tc_ingress_redirect_json(real_dev: &str, text: &str) -> Result<Vec<IngressRedirect>> {
    Ok(parse_tc_ingress_redirect_handles(real_dev, text)?
        .into_iter()
        .map(|(redirect, _)| redirect)
        .collect())
}

fn parse_tc_ingress_redirect_handles(
    real_dev: &str,
    text: &str,
) -> Result<Vec<(IngressRedirect, u32)>> {
    let mut out = Vec::new();
    for item in parse_tc_inventory(text)? {
        if item.get("kind").and_then(serde_json::Value::as_str) != Some(TC_FILTER_KIND_U32)
            || item.get("protocol").and_then(serde_json::Value::as_str)
                != Some(TC_FILTER_PROTOCOL_IP)
            || item
                .get("prio")
                .or_else(|| item.get("pref"))
                .and_then(parse_u16_value)
                != Some(TC_INGRESS_REDIRECT_PRIO)
        {
            continue;
        }
        let Some(ifb_dev) = find_mirred_redirect_dev(&item) else {
            continue;
        };
        if !ifb_dev.starts_with("nsp-ifb-") {
            continue;
        }
        let handle =
            inventory_handle(&item).ok_or_else(|| invalid_inventory("missing redirect handle"))?;
        out.push((
            IngressRedirect {
                real_dev: real_dev.to_owned(),
                ifb_dev,
            },
            handle,
        ));
    }
    Ok(out)
}

fn find_mirred_redirect_dev(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::Object(map) => {
            let is_mirred = map
                .get("kind")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|kind| kind == "mirred");
            if is_mirred {
                if map.get("mirred_action").and_then(serde_json::Value::as_str) != Some("redirect")
                    || map.get("direction").and_then(serde_json::Value::as_str) != Some("egress")
                {
                    return None;
                }
                if let Some(dev) = map.get("to_dev").and_then(serde_json::Value::as_str) {
                    return Some(dev.to_owned());
                }
            }
            map.values().find_map(find_mirred_redirect_dev)
        }
        serde_json::Value::Array(items) => items.iter().find_map(find_mirred_redirect_dev),
        _ => None,
    }
}

fn parse_u16_value(value: &serde_json::Value) -> Option<u16> {
    if let Some(n) = value.as_u64() {
        return u16::try_from(n).ok();
    }
    let text = value.as_str()?.trim();
    text.parse::<u16>()
        .ok()
        .or_else(|| parse_handleish_string(text).and_then(|n| u16::try_from(n).ok()))
}

fn parse_u32_value(value: &serde_json::Value) -> Option<u32> {
    if let Some(n) = value.as_u64() {
        return u32::try_from(n).ok();
    }
    parse_handleish_string(value.as_str()?)
}

fn parse_handleish_string(value: &str) -> Option<u32> {
    if value.contains(':') {
        let parts = value.trim().split(':').collect::<Vec<_>>();
        if parts.len() > 3 {
            return None;
        }
        let component = |index: usize| {
            let part = parts.get(index).copied().unwrap_or("");
            if part.is_empty() {
                Some(0)
            } else {
                u32::from_str_radix(part, 16).ok()
            }
        };
        let table = component(0)?;
        let bucket = component(1)?;
        let node = component(2)?;
        if table > 0xfff || bucket > 0xff || node > 0xfff {
            return None;
        }
        return Some((table << 20) | (bucket << 12) | node);
    }
    u32::from_str_radix(value.trim().trim_start_matches("0x"), 16).ok()
}

#[cfg(test)]
mod tests {
    //! P11 coverage audit: this section extends command-plan coverage only for
    //! IP src/dst filter rendering. Existing tests already cover device setup,
    //! owner pruning, capacity, and ingress cleanup behavior.

    use super::*;
    use std::collections::HashMap;

    #[tokio::test]
    async fn net_devices_skips_entries_that_are_not_devices() {
        let root = tempfile::tempdir().unwrap();
        for dev in ["eth0", "wg0"] {
            std::fs::create_dir(root.path().join(dev)).unwrap();
            std::fs::write(root.path().join(dev).join("ifindex"), "1\n").unwrap();
        }
        // The bonding driver adds this control file next to the devices.
        std::fs::write(root.path().join("bonding_masters"), "\n").unwrap();

        let mut devices = net_devices(root.path()).await.unwrap();
        devices.sort();
        assert_eq!(devices, ["eth0", "wg0"]);
    }

    mod readable_kernel_state {
        use super::*;
        use std::{fs, os::unix::fs::PermissionsExt};

        #[tokio::test]
        async fn shaping_removal_rejects_unreadable_state_and_retains_recovery_intent() {
            let dir = tempfile::tempdir().unwrap();
            let mut observations = Vec::new();

            for (case, body) in [
                (
                    "permission-denied",
                    Some("#!/bin/bash\nprintf 'RTNETLINK answers: Operation not permitted\\n' >&2\nexit 13\n"),
                ),
                (
                    "invalid-json",
                    Some("#!/bin/bash\nprintf 'invalid kernel state\\n'\nexit 0\n"),
                ),
                ("missing-binary", None),
            ] {
                let bin_dir = dir.path().join(case);
                fs::create_dir(&bin_dir).unwrap();
                if let Some(body) = body {
                    let executable = bin_dir.join("tc");
                    fs::write(&executable, body).unwrap();
                    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
                    let control = std::process::Command::new(&executable)
                        .args(["-j", "filter", "show", "dev", "lo", "parent", "1:"])
                        .output()
                        .unwrap();
                    if case == "permission-denied" {
                        assert_eq!(control.status.code(), Some(13));
                        assert!(String::from_utf8_lossy(&control.stderr).contains("Operation not permitted"));
                    } else {
                        assert!(control.status.success());
                        assert!(serde_json::from_slice::<serde_json::Value>(&control.stdout).is_err());
                    }
                }
                let pool = nsp_db::open(&dir.path().join(format!("{case}.db")))
                    .await
                    .unwrap();
                let repo = TcRulesRepo::new(&pool);
                let id = "ss-driver-lo-1_-10-1153-u32-ip";
                repo.replace_owner(
                    "ss-driver",
                    vec![TcRuleInsert {
                        id: id.into(),
                        owner: "ss-driver".into(),
                        class_dev: "lo".into(),
                        redirect_from: None,
                        parent: "1:".into(),
                        direction: "egress".into(),
                        class_id: 0x1153,
                        rate_kbps: 256,
                        filter_kind: "u32".into(),
                        filter_protocol: "ip".into(),
                        filter_prio: 16,
                        filter_handle: 0x1153,
                        filter_spec: r#"{"type":"tcp_src_port","value":4435}"#.into(),
                        comment_tag: format!("nsp:ss-driver:{id}"),
                    }],
                )
                .await
                .unwrap();
                assert_eq!(repo.list(Some("ss-driver")).await.unwrap().len(), 1);
                let manager = ShellTcManager::with_kernel(pool.clone(), Arc::new(ShellTcKernel {
                    bin: bin_dir.join("tc").to_string_lossy().into_owned(),
                    ip_bin: "ip".into(),
                }));
                let outcome = manager.remove_owner(TcOwner::SsDriver).await;
                let retained = repo.list(Some("ss-driver")).await.unwrap().len();
                eprintln!("{case}: outcome={outcome:?}, retained={retained}");
                observations.push((case, outcome.is_err(), retained));
                pool.close().await;
            }

            assert_eq!(
                observations,
                vec![
                    ("permission-denied", true, 1),
                    ("invalid-json", true, 1),
                    ("missing-binary", true, 1),
                ],
                "unreadable kernel state must fail removal and preserve its recovery intent"
            );
        }
    }

    fn inspection_kernel(body: &str) -> (tempfile::TempDir, ShellTcKernel) {
        use std::{fs, os::unix::fs::PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let tc = dir.path().join("tc");
        fs::write(&tc, format!("#!/bin/bash\n{body}\n")).unwrap();
        fs::set_permissions(&tc, fs::Permissions::from_mode(0o700)).unwrap();
        let ip = dir.path().join("ip");
        fs::write(&ip, "#!/bin/bash\nexit 0\n").unwrap();
        fs::set_permissions(&ip, fs::Permissions::from_mode(0o700)).unwrap();
        let kernel = ShellTcKernel {
            bin: tc.to_string_lossy().into_owned(),
            ip_bin: ip.to_string_lossy().into_owned(),
        };
        (dir, kernel)
    }

    #[test]
    fn inventories_reject_invalid_shape_without_partial_results() {
        assert_eq!(parse_u16_value(&serde_json::json!("bad")), Some(0x0bad));
        for invalid in [
            "not-json",
            "{}",
            "null",
            "[null]",
            "[{}]",
            r#"[{"kind":"u32","protocol":"ip","pref":"invalid-priority"}]"#,
            r#"[{"kind":"u32","protocol":"ip","pref":16,"options":null}]"#,
            r#"[{"kind":"u32","protocol":"ip","pref":16,"options":{"fh":"invalid"}}]"#,
            r#"[{"kind":"u32","protocol":"ip","pref":16,"options":{"flowid":"1:1153"}}]"#,
            r#"[{"kind":"u32","protocol":"ip","pref":16,"options":{"fh":"800::1","flowid":false}}]"#,
            r#"[{"kind":"u32","protocol":"ip","pref":1,"options":{"actions":{}}}]"#,
            r#"[{"kind":"u32","protocol":"ip","pref":1,"options":{"actions":[null]}}]"#,
            r#"[{"kind":"u32","protocol":"ip","pref":1,"options":{"actions":[{"kind":"mirred","direction":"egress","mirred_action":"redirect"}]}}]"#,
            r#"[{"kind":"u32","protocol":"ip","pref":16,"options":{"fh":"800::1","flowid":"1:1153"}},null]"#,
        ] {
            assert!(
                parse_tc_filter_json("lo", "1:", invalid).is_err(),
                "{invalid}"
            );
            assert!(
                parse_tc_ingress_redirect_json("lo", invalid).is_err(),
                "{invalid}"
            );
        }
        for readable in [
            "[]",
            r#"[{"kind":"u32","protocol":"ip","pref":16},{"kind":"u32","protocol":"ip","pref":16,"options":{"fh":"800:","ht_divisor":1}}]"#,
            r#"[{"kind":"matchall","protocol":"all","pref":50,"options":{}}]"#,
        ] {
            assert!(parse_tc_filter_json("lo", "1:", readable)
                .unwrap()
                .is_empty());
            assert!(parse_tc_ingress_redirect_json("lo", readable)
                .unwrap()
                .is_empty());
        }
    }

    #[tokio::test]
    async fn both_inventory_readers_reject_failed_or_invalid_output() {
        for body in [
            "printf 'Operation not permitted\\n' >&2; exit 13",
            "printf 'not-json\\n'; exit 0",
            "printf '{}\\n'; exit 0",
            "printf '[null]\\n'; exit 0",
            "printf '\\377'; exit 0",
        ] {
            let (_dir, kernel) = inspection_kernel(body);
            assert!(kernel.list().await.is_err(), "{body}");
            assert!(kernel.list_ingress_redirects().await.is_err(), "{body}");
        }
        let (_dir, kernel) = inspection_kernel("printf '[]\\n'; exit 0");
        assert!(kernel.list().await.unwrap().is_empty());
        assert!(kernel.list_ingress_redirects().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn ingress_consumers_propagate_invalid_inventory() {
        for output in ["not-json", "{}", "[null]"] {
            let body = format!("if [ \"$1\" = -j ]; then printf '%s\\n' '{output}'; fi\nexit 0");
            let (_dir, kernel) = inspection_kernel(&body);
            let redirect = IngressRedirect {
                real_dev: "lo".into(),
                ifb_dev: "nsp-ifb-lo".into(),
            };
            let setup = TcDeviceSetup {
                class_dev: redirect.ifb_dev.clone(),
                redirect_from: Some(redirect.real_dev.clone()),
            };
            assert!(kernel.ensure_device(&setup).await.is_err());
            assert!(kernel.delete_ingress_redirect(&redirect).await.is_err());
        }
    }

    #[tokio::test]
    async fn removal_and_empty_apply_commit_only_after_complete_teardown() {
        let shape = r#"[{"kind":"u32","protocol":"ip","pref":16,"options":{"fh":"800::800","flowid":"1:1153"}}]"#;
        let redirect = r#"[{"kind":"u32","protocol":"ip","pref":1,"options":{"fh":"800::800","actions":[{"kind":"mirred","mirred_action":"redirect","direction":"egress","to_dev":"nsp-ifb-lo"}]}}]"#;
        let denied = "printf 'Operation not permitted\\n' >&2; exit 13";
        for operation in ["remove", "empty-apply"] {
            for case in [
                "ingress-denied",
                "ingress-json",
                "ingress-shape",
                "ingress-delete",
                "shaping-delete",
                "class-delete",
                "readable-empty",
            ] {
                let root_json = if matches!(case, "shaping-delete" | "class-delete") {
                    shape
                } else {
                    "[]"
                };
                let ingress_read = match case {
                    "ingress-denied" => denied.to_owned(),
                    "ingress-json" => "printf 'not-json\\n'; exit 0".to_owned(),
                    "ingress-shape" => "printf '{}\\n'; exit 0".to_owned(),
                    "ingress-delete" => format!("printf '%s\\n' '{redirect}'; exit 0"),
                    _ => "printf '[]\\n'; exit 0".to_owned(),
                };
                let teardown = match case {
                    "ingress-delete" | "shaping-delete" => denied.to_owned(),
                    "class-delete" => format!("if [ \"$1\" = class ]; then {denied}; fi; exit 0"),
                    _ => "exit 0".to_owned(),
                };
                let body = format!("if [ \"$1\" = -j ]; then\n case \"$*\" in\n *'parent ffff:'*) {ingress_read} ;;\n *'dev lo parent 1:'*) printf '%s\\n' '{root_json}'; exit 0 ;;\n *) printf '[]\\n'; exit 0 ;;\n esac\nfi\n{teardown}");
                let (_dir, kernel) = inspection_kernel(&body);
                let (_database, pool) = pool().await;
                let ingress = case.starts_with("ingress");
                let desired = DesiredClass {
                    class_dev: if ingress { "nsp-ifb-lo" } else { "lo" }.into(),
                    redirect_from: ingress.then(|| "lo".into()),
                    direction: if ingress {
                        Direction::Ingress
                    } else {
                        Direction::Egress
                    },
                    class_id: 0x1153,
                    rate_kbps: 256,
                    filter: if ingress {
                        FilterSpec::TcpDstPort(4435)
                    } else {
                        FilterSpec::TcpSrcPort(4435)
                    },
                };
                let repo = TcRulesRepo::new(&pool);
                repo.replace_owner(
                    "ss-driver",
                    vec![desired_to_insert(TcOwner::SsDriver, desired).unwrap()],
                )
                .await
                .unwrap();
                assert_eq!(repo.list(Some("ss-driver")).await.unwrap().len(), 1);
                let manager = ShellTcManager::with_kernel(pool.clone(), Arc::new(kernel));
                let result = if operation == "remove" {
                    manager.remove_owner(TcOwner::SsDriver).await
                } else {
                    manager.apply(TcOwner::SsDriver, Vec::new()).await
                };
                let retained = repo.list(Some("ss-driver")).await.unwrap();
                if case == "readable-empty" {
                    assert!(result.is_ok(), "{operation}/{case}: {result:?}");
                    assert!(retained.is_empty());
                } else {
                    assert!(result.is_err(), "{operation}/{case}: {result:?}");
                    assert_eq!(retained.len(), 1, "{operation}/{case}");
                    assert_eq!(retained[0].rate_kbps, 256);
                }
                pool.close().await;
            }
        }
    }

    #[derive(Default)]
    struct MockTcKernel {
        state: Mutex<MockState>,
    }

    #[derive(Default)]
    struct MockState {
        live: HashSet<TcRuleIdentity>,
        live_ingress_redirects: HashSet<IngressRedirect>,
        device_setups: Vec<TcDeviceSetup>,
        ensured: Vec<TcRuleIdentity>,
        deleted: Vec<TcRuleIdentity>,
        deleted_classes: Vec<TcRuleIdentity>,
        deleted_ingress_redirects: Vec<IngressRedirect>,
        dev_root_available: HashMap<String, bool>,
        dev_root_probes: Vec<String>,
        /// Live rules whose class lost its fq_codel leaf.
        leafless: HashSet<TcRuleIdentity>,
    }

    impl MockTcKernel {
        async fn inject(&self, identity: TcRuleIdentity) {
            self.state.lock().await.live.insert(identity);
        }

        async fn clear(&self) {
            self.state.lock().await.live.clear();
        }

        async fn strip_leaf(&self, identity: &TcRuleIdentity) {
            self.state.lock().await.leafless.insert(identity.clone());
        }

        async fn snapshot(&self) -> Vec<TcRuleIdentity> {
            self.state.lock().await.live.iter().cloned().collect()
        }

        async fn ensured(&self) -> Vec<TcRuleIdentity> {
            self.state.lock().await.ensured.clone()
        }

        async fn device_setups(&self) -> Vec<TcDeviceSetup> {
            self.state.lock().await.device_setups.clone()
        }

        async fn deleted(&self) -> Vec<TcRuleIdentity> {
            self.state.lock().await.deleted.clone()
        }

        async fn deleted_ingress_redirects(&self) -> Vec<IngressRedirect> {
            self.state.lock().await.deleted_ingress_redirects.clone()
        }

        async fn clear_calls(&self) {
            let mut state = self.state.lock().await;
            state.ensured.clear();
            state.deleted.clear();
            state.deleted_classes.clear();
            state.device_setups.clear();
            state.deleted_ingress_redirects.clear();
        }

        async fn set_dev_root_available(&self, dev: &str, available: bool) {
            self.state
                .lock()
                .await
                .dev_root_available
                .insert(dev.to_owned(), available);
        }
    }

    #[async_trait]
    impl TcKernel for MockTcKernel {
        async fn ensure_device(&self, setup: &TcDeviceSetup) -> Result<()> {
            let mut state = self.state.lock().await;
            state.device_setups.push(setup.clone());
            if let Some(real_dev) = setup.redirect_from.as_ref() {
                state.live_ingress_redirects.insert(IngressRedirect {
                    real_dev: real_dev.clone(),
                    ifb_dev: setup.class_dev.clone(),
                });
            }
            Ok(())
        }

        async fn ensure(&self, rule: &StoredTcRule, _handle: Option<u32>) -> Result<()> {
            let mut state = self.state.lock().await;
            state.ensured.push(rule.identity.clone());
            state.live.insert(rule.identity.clone());
            state.leafless.remove(&rule.identity);
            Ok(())
        }

        async fn ensure_dev_root(&self, dev: &str) -> Result<bool> {
            let mut state = self.state.lock().await;
            state.dev_root_probes.push(dev.to_owned());
            Ok(state.dev_root_available.get(dev).copied().unwrap_or(true))
        }

        async fn delete(&self, live: &LiveTcRule) -> Result<()> {
            let identity = &live.identity;
            let mut state = self.state.lock().await;
            state.deleted.push(identity.clone());
            state.live.remove(identity);
            Ok(())
        }

        async fn delete_class(&self, identity: &TcRuleIdentity) -> Result<()> {
            self.state
                .lock()
                .await
                .deleted_classes
                .push(identity.clone());
            Ok(())
        }

        async fn list(&self) -> Result<Vec<LiveTcRule>> {
            let state = self.state.lock().await;
            Ok(state
                .live
                .iter()
                .cloned()
                .map(|identity| LiveTcRule {
                    handle: identity.filter_handle,
                    leaf: !state.leafless.contains(&identity),
                    identity,
                })
                .collect())
        }

        async fn list_ingress_redirects(&self) -> Result<Vec<IngressRedirect>> {
            Ok(self
                .state
                .lock()
                .await
                .live_ingress_redirects
                .iter()
                .cloned()
                .collect())
        }

        async fn delete_ingress_redirect(&self, redirect: &IngressRedirect) -> Result<()> {
            let mut state = self.state.lock().await;
            state.deleted_ingress_redirects.push(redirect.clone());
            state.live_ingress_redirects.remove(redirect);
            Ok(())
        }
    }

    async fn pool() -> (tempfile::TempDir, Pool) {
        let dir = tempfile::Builder::new()
            .prefix("nsp-netctl-tc-")
            .tempdir()
            .expect("temp dir");
        let pool = nsp_db::open(&dir.path().join("t.db"))
            .await
            .expect("open db");
        (dir, pool)
    }

    fn manager(pool: Pool, kernel: Arc<MockTcKernel>) -> ShellTcManager {
        ShellTcManager::with_kernel(pool, kernel)
    }

    fn desired(class_id: u32, filter: FilterSpec) -> DesiredClass {
        DesiredClass {
            class_dev: "ifb0".to_owned(),
            redirect_from: None,
            direction: Direction::Egress,
            class_id,
            rate_kbps: 1024,
            filter,
        }
    }

    fn ingress_desired(class_id: u32, port: u16) -> DesiredClass {
        DesiredClass {
            class_dev: "nsp-ifb-eth0".to_owned(),
            redirect_from: Some("eth0".to_owned()),
            direction: Direction::Ingress,
            class_id,
            rate_kbps: 1024,
            filter: FilterSpec::TcpDstPort(port),
        }
    }

    fn eth0_redirect() -> IngressRedirect {
        IngressRedirect {
            real_dev: "eth0".to_owned(),
            ifb_dev: "nsp-ifb-eth0".to_owned(),
        }
    }

    fn identity(owner: TcOwner, class_dev: &str, class_id: u32) -> TcRuleIdentity {
        let ranges = owner.ranges();
        TcRuleIdentity {
            owner,
            class_dev: class_dev.to_owned(),
            parent: TC_PARENT_ROOT.to_owned(),
            filter_kind: TC_FILTER_KIND_U32.to_owned(),
            filter_protocol: TC_FILTER_PROTOCOL_IP.to_owned(),
            filter_prio: ranges.filter_prio,
            filter_handle: handle_for_class(owner, class_id).unwrap(),
        }
    }

    fn identity_for_filter(
        owner: TcOwner,
        class_dev: &str,
        class_id: u32,
        filter: &FilterSpec,
    ) -> TcRuleIdentity {
        let mut identity = identity(owner, class_dev, class_id);
        identity.filter_prio = filter_prio_for(owner, filter).unwrap();
        identity
    }

    fn stored_rule(class_id: u32, filter: FilterSpec) -> StoredTcRule {
        StoredTcRule {
            identity: identity_for_filter(TcOwner::SsDriver, "ifb0", class_id, &filter),
            redirect_from: None,
            class_id,
            rate_kbps: 1024,
            filter,
        }
    }

    fn filter_command_args(rule: &StoredTcRule) -> Vec<String> {
        ensure_command_plan(rule)
            .unwrap()
            .into_iter()
            .find(|command| command.args.first().map(String::as_str) == Some("filter"))
            .expect("filter command")
            .args
    }

    fn contains_arg_sequence(args: &[String], expected: &[&str]) -> bool {
        args.windows(expected.len()).any(|window| {
            window
                .iter()
                .map(String::as_str)
                .eq(expected.iter().copied())
        })
    }

    #[test]
    fn every_class_gets_an_fq_codel_leaf() {
        // Without a leaf the class falls back to a long FIFO: a peer that
        // fills its cap waits hundreds of milliseconds behind its own queue.
        let rule = StoredTcRule {
            identity: identity(TcOwner::SsDriver, "eth0", 0x1000),
            redirect_from: None,
            class_id: 0x1000,
            rate_kbps: 1000,
            filter: FilterSpec::TcpDstPort(10000),
        };
        let commands = ensure_command_plan(&rule).unwrap();
        let kinds: Vec<&str> = commands
            .iter()
            .map(|command| command.args[0].as_str())
            .collect();
        assert_eq!(kinds, ["class", "qdisc", "filter"]);
        assert_eq!(
            commands[1],
            KernelCommand::tc_existing_ok(
                ["qdisc", "add", "dev", "eth0", "parent", "1:1000", "fq_codel", "flows", "64"]
                    .map(str::to_owned)
                    .to_vec()
            )
        );
    }

    #[test]
    fn classes_carry_an_explicit_quantum() {
        // HTB derives the quantum from rate / r2q; above about 16 Mbit it
        // exceeds the kernel's limit and every class creation logs "quantum
        // of class ... is big". The classes never borrow, so the value has
        // no effect: an explicit one-packet quantum keeps the log quiet.
        let rule = StoredTcRule {
            identity: identity(TcOwner::SsDriver, "eth0", 0x1000),
            redirect_from: None,
            class_id: 0x1000,
            rate_kbps: 30_000,
            filter: FilterSpec::TcpDstPort(10000),
        };
        let class = &ensure_command_plan(&rule).unwrap()[0];
        assert_eq!(class.args[0], "class");
        assert!(contains_arg_sequence(&class.args, &["quantum", "1514"]));
    }

    #[test]
    fn fq_codel_leaves_are_read_from_the_qdisc_inventory() {
        let leaves = parse_tc_fq_codel_leaves(
            r#"[{"kind":"htb","handle":"1:","root":true,"options":{}},
                {"kind":"fq_codel","handle":"8001:","parent":"1:2cb5","options":{}},
                {"kind":"pfifo","handle":"8002:","parent":"1:10","options":{}},
                {"kind":"fq_codel","handle":"0:","parent":"ffff:fff1","options":{}},
                {"kind":"ingress","handle":"ffff:","parent":"ffff:fff1","options":{}}]"#,
        )
        .unwrap();
        assert_eq!(leaves, HashSet::from([0x2cb5]));
        assert!(parse_tc_fq_codel_leaves("not json").is_err());
    }

    #[test]
    fn kernel_u32_handles_preserve_owned_class_identity() {
        let live = parse_tc_filter_json(
            "eth0",
            "1:",
            r#"[{"kind":"u32","protocol":"ip","pref":16,"options":{"fh":"800::153","flowid":"1:1153"}},
                {"kind":"u32","protocol":"ip","pref":17,"options":{"fh":"801::153","flowid":"1:1153"}}]"#,
        ).unwrap();
        assert_eq!(
            live.len(),
            2,
            "both kernel filters must retain their owned identity"
        );
        assert_eq!(live[0].identity.class_id().unwrap(), 0x1153);
        assert_eq!(live[0].handle, 0x80000153);
        assert_eq!(live[1].identity.class_id().unwrap(), 0x1153);
        assert_eq!(live[1].handle, 0x80100153);
        let rule = StoredTcRule {
            identity: live[0].identity.clone(),
            redirect_from: None,
            class_id: 0x1153,
            rate_kbps: 256,
            filter: FilterSpec::TcpSrcPort(4435),
        };
        let mut command = ensure_command_plan(&rule).unwrap().pop().unwrap();
        assert!(!command.args.iter().any(|arg| arg == "handle"));
        use_kernel_handle(&mut command, Some(live[0].handle));
        assert!(contains_arg_sequence(
            &command.args,
            &["handle", "0x80000153"]
        ));
        assert!(contains_arg_sequence(&command.args, &["flowid", "1:1153"]));
    }

    #[test]
    fn kernel_u32_redirect_handle_preserves_ingress_ownership() {
        let live = parse_tc_ingress_redirect_json(
            "eth0",
            r#"[{"kind":"u32","protocol":"ip","pref":1,"options":{"fh":"800::1","actions":[{"kind":"mirred","mirred_action":"redirect","direction":"egress","to_dev":"nsp-ifb-eth0"}]}}]"#,
        ).unwrap();
        assert_eq!(live, vec![eth0_redirect()]);
        let handles = parse_tc_ingress_redirect_handles(
            "eth0",
            r#"[{"kind":"u32","protocol":"ip","pref":1,"options":{"fh":"800::1","actions":[{"kind":"mirred","mirred_action":"redirect","direction":"egress","to_dev":"nsp-ifb-eth0"}]}}]"#,
        ).unwrap();
        let setup = TcDeviceSetup {
            class_dev: "nsp-ifb-eth0".into(),
            redirect_from: Some("eth0".into()),
        };
        let mut command = device_setup_command_plan(&setup).unwrap().pop().unwrap();
        assert!(!command.args.iter().any(|arg| arg == "handle"));
        use_kernel_handle(&mut command, Some(handles[0].1));
        assert!(contains_arg_sequence(
            &command.args,
            &["handle", "0x80000001"]
        ));
    }

    #[test]
    fn kernel_redirect_uses_reported_target_device() {
        let live = parse_tc_ingress_redirect_handles(
            "eth0",
            r#"[{"protocol":"ip","pref":1,"kind":"u32","chain":0,"options":{"fh":"800::800","actions":[{"kind":"mirred","mirred_action":"redirect","direction":"egress","to_dev":"nsp-ifb-eth0","control_action":{"type":"stolen"}}]}}]"#,
        ).unwrap();
        assert_eq!(live, vec![(eth0_redirect(), 0x80000800)]);
        for action in [
            r#"{"kind":"mirred","mirred_action":"mirror","direction":"egress","to_dev":"nsp-ifb-eth0"}"#,
            r#"{"kind":"mirred","mirred_action":"redirect","direction":"ingress","to_dev":"nsp-ifb-eth0"}"#,
            r#"{"kind":"mirred","mirred_action":"redirect","direction":"egress","to_dev":"other-ifb"}"#,
        ] {
            let json = format!(
                r#"[{{"protocol":"ip","pref":1,"kind":"u32","options":{{"fh":"800::800","actions":[{action}]}}}}]"#
            );
            assert!(parse_tc_ingress_redirect_handles("eth0", &json)
                .unwrap()
                .is_empty());
        }
    }

    #[tokio::test]
    async fn removing_udp_filter_keeps_the_class_used_by_tcp() {
        let (_dir, pool) = pool().await;
        let kernel = Arc::new(MockTcKernel::default());
        let manager = manager(pool, kernel.clone());
        let tcp = desired(0x1000, FilterSpec::TcpSrcPort(4435));
        let udp = desired(0x1000, FilterSpec::UdpSrcPort(4435));
        manager
            .apply(TcOwner::SsDriver, vec![tcp.clone(), udp])
            .await
            .unwrap();
        kernel.clear_calls().await;
        manager.apply(TcOwner::SsDriver, vec![tcp]).await.unwrap();
        assert_eq!(kernel.deleted().await.len(), 1);
        assert!(
            kernel.state.lock().await.deleted_classes.is_empty(),
            "a retained filter still owns this class"
        );
    }

    #[test]
    fn ensure_creates_ifb_device_and_mirred_redirect_for_ingress_class() {
        let rule = StoredTcRule {
            identity: identity(TcOwner::SsDriver, "nsp-ifb-eth0", 0x1000),
            redirect_from: Some("eth0".to_owned()),
            class_id: 0x1000,
            rate_kbps: 1000,
            filter: FilterSpec::TcpDstPort(10000),
        };

        let device_commands = device_setup_command_plan(&TcDeviceSetup::from(&rule)).unwrap();
        let commands = ensure_command_plan(&rule).unwrap();

        assert_eq!(
            &device_commands,
            &[
                KernelCommand::ip_existing_ok(vec![
                    "link".to_owned(),
                    "add".to_owned(),
                    "nsp-ifb-eth0".to_owned(),
                    "type".to_owned(),
                    "ifb".to_owned(),
                ]),
                KernelCommand::ip(vec![
                    "link".to_owned(),
                    "set".to_owned(),
                    "dev".to_owned(),
                    "nsp-ifb-eth0".to_owned(),
                    "up".to_owned(),
                ]),
                KernelCommand::tc_existing_ok(vec![
                    "qdisc".to_owned(),
                    "add".to_owned(),
                    "dev".to_owned(),
                    "nsp-ifb-eth0".to_owned(),
                    "root".to_owned(),
                    "handle".to_owned(),
                    TC_PARENT_ROOT.to_owned(),
                    "htb".to_owned(),
                ]),
                KernelCommand::tc_existing_ok(vec![
                    "qdisc".to_owned(),
                    "add".to_owned(),
                    "dev".to_owned(),
                    "eth0".to_owned(),
                    "handle".to_owned(),
                    TC_INGRESS_PARENT.to_owned(),
                    "ingress".to_owned(),
                ]),
                KernelCommand::tc(vec![
                    "filter".to_owned(),
                    "replace".to_owned(),
                    "dev".to_owned(),
                    "eth0".to_owned(),
                    "parent".to_owned(),
                    TC_INGRESS_PARENT.to_owned(),
                    "protocol".to_owned(),
                    TC_FILTER_PROTOCOL_IP.to_owned(),
                    "prio".to_owned(),
                    TC_INGRESS_REDIRECT_PRIO.to_string(),
                    TC_FILTER_KIND_U32.to_owned(),
                    "match".to_owned(),
                    "u32".to_owned(),
                    "0".to_owned(),
                    "0".to_owned(),
                    "action".to_owned(),
                    "mirred".to_owned(),
                    "egress".to_owned(),
                    "redirect".to_owned(),
                    "dev".to_owned(),
                    "nsp-ifb-eth0".to_owned(),
                ]),
            ]
        );
        assert_eq!(
            commands
                .iter()
                .filter(|command| command.args.first().map(String::as_str) == Some("qdisc"))
                .count(),
            1,
            "only the class's fq_codel leaf"
        );
    }

    #[test]
    fn apply_renders_ip_dst_filter_spec_correctly() {
        let args = filter_command_args(&stored_rule(
            0x1000,
            FilterSpec::DstIp("10.66.0.2".parse().unwrap()),
        ));

        assert!(contains_arg_sequence(
            &args,
            &["match", "ip", "dst", "10.66.0.2/32"]
        ));
        assert!(contains_arg_sequence(&args, &["flowid", "1:1000"]));
    }

    #[test]
    fn apply_renders_ip_src_filter_spec_correctly() {
        let args = filter_command_args(&stored_rule(
            0x1001,
            FilterSpec::SrcIp("10.66.0.3".parse().unwrap()),
        ));

        assert!(contains_arg_sequence(
            &args,
            &["match", "ip", "src", "10.66.0.3/32"]
        ));
        assert!(contains_arg_sequence(&args, &["flowid", "1:1001"]));
    }

    #[test]
    fn apply_renders_udp_dst_filter_spec_correctly() {
        let args = filter_command_args(&stored_rule(0x1000, FilterSpec::UdpDstPort(10000)));

        assert!(contains_arg_sequence(
            &args,
            &["match", "ip", "protocol", "17", "0xff"]
        ));
        assert!(contains_arg_sequence(
            &args,
            &["match", "ip", "dport", "10000", "0xffff"]
        ));
        assert!(contains_arg_sequence(
            &args,
            &[
                "prio",
                &(SS_RANGES.filter_prio + TC_FILTER_UDP_PRIO_OFFSET).to_string()
            ]
        ));
        assert!(contains_arg_sequence(&args, &["flowid", "1:1000"]));
    }

    #[test]
    fn apply_renders_udp_src_filter_spec_correctly() {
        let args = filter_command_args(&stored_rule(0x1001, FilterSpec::UdpSrcPort(10001)));

        assert!(contains_arg_sequence(
            &args,
            &["match", "ip", "protocol", "17", "0xff"]
        ));
        assert!(contains_arg_sequence(
            &args,
            &["match", "ip", "sport", "10001", "0xffff"]
        ));
        assert!(contains_arg_sequence(&args, &["flowid", "1:1001"]));
    }

    #[tokio::test]
    async fn ensure_dev_root_returns_false_when_tc_unavailable() {
        let (_dir, pool) = pool().await;
        let kernel = Arc::new(MockTcKernel::default());
        kernel.set_dev_root_available("eth0", false).await;
        let mgr = manager(pool, kernel);

        assert!(!mgr.ensure_dev_root("eth0").await.unwrap());
    }

    #[tokio::test]
    async fn apply_persists_full_desired_set_for_owner() {
        let (_dir, pool) = pool().await;
        let kernel = Arc::new(MockTcKernel::default());
        let mgr = manager(pool.clone(), kernel);

        mgr.apply(
            TcOwner::SsDriver,
            vec![desired(0x1000, FilterSpec::TcpDstPort(10000))],
        )
        .await
        .unwrap();
        mgr.apply(
            TcOwner::WgDriver,
            vec![DesiredClass {
                class_dev: "ifb1".to_owned(),
                redirect_from: None,
                direction: Direction::Egress,
                class_id: 0x2000,
                rate_kbps: 2048,
                filter: FilterSpec::SrcIp("10.66.0.2".parse().unwrap()),
            }],
        )
        .await
        .unwrap();

        mgr.apply(
            TcOwner::SsDriver,
            vec![
                desired(0x1001, FilterSpec::SrcIp("10.0.0.1".parse().unwrap())),
                desired(0x1002, FilterSpec::DstIp("10.0.0.2".parse().unwrap())),
                desired(0x1003, FilterSpec::TcpSrcPort(20000)),
            ],
        )
        .await
        .unwrap();

        let repo = TcRulesRepo::new(&pool);
        let ss = repo.list(Some(TcOwner::SsDriver.as_tag())).await.unwrap();
        assert_eq!(ss.len(), 3);
        assert!(ss.iter().all(|row| row.owner == "ss-driver"));
        let wg = repo.list(Some(TcOwner::WgDriver.as_tag())).await.unwrap();
        assert_eq!(wg.len(), 1);
        assert_eq!(repo.list(None).await.unwrap().len(), 4);
    }

    #[tokio::test]
    async fn apply_runs_device_setup_once_for_multiple_classes_on_same_device() {
        let (_dir, pool) = pool().await;
        let kernel = Arc::new(MockTcKernel::default());
        let mgr = manager(pool, kernel.clone());

        mgr.apply(
            TcOwner::SsDriver,
            vec![
                desired(0x1000, FilterSpec::TcpDstPort(10000)),
                desired(0x1001, FilterSpec::TcpDstPort(10001)),
                desired(0x1002, FilterSpec::TcpDstPort(10002)),
            ],
        )
        .await
        .unwrap();

        assert_eq!(
            kernel.device_setups().await,
            vec![TcDeviceSetup {
                class_dev: "ifb0".to_owned(),
                redirect_from: None,
            }]
        );
        assert_eq!(kernel.ensured().await.len(), 3);
    }

    #[tokio::test]
    async fn apply_runs_tc_only_for_new_changed_or_missing_rules() {
        let (_dir, pool) = pool().await;
        let kernel = Arc::new(MockTcKernel::default());
        let mgr = manager(pool, kernel.clone());
        let rule = |class, port, rate: u64| DesiredClass {
            rate_kbps: rate,
            ..desired(class, FilterSpec::TcpDstPort(port))
        };
        mgr.apply(
            TcOwner::SsDriver,
            vec![rule(0x1000, 10000, 100), rule(0x1001, 10001, 100)],
        )
        .await
        .unwrap();
        kernel.clear_calls().await;

        // Unchanged: nothing to run.
        mgr.apply(
            TcOwner::SsDriver,
            vec![rule(0x1000, 10000, 100), rule(0x1001, 10001, 100)],
        )
        .await
        .unwrap();
        assert!(kernel.ensured().await.is_empty());

        // One rate changed, one rule added.
        mgr.apply(
            TcOwner::SsDriver,
            vec![
                rule(0x1000, 10000, 100),
                rule(0x1001, 10001, 200),
                rule(0x1002, 10002, 100),
            ],
        )
        .await
        .unwrap();
        let mut changed: Vec<u32> = kernel
            .ensured()
            .await
            .iter()
            .map(|id| id.class_id().unwrap())
            .collect();
        changed.sort_unstable();
        assert_eq!(changed, vec![0x1001, 0x1002]);
        kernel.clear_calls().await;

        // A rule gone from the kernel is put back.
        let lost = kernel
            .snapshot()
            .await
            .into_iter()
            .find(|id| id.class_id().unwrap() == 0x1000)
            .unwrap();
        kernel.state.lock().await.live.remove(&lost);
        mgr.apply(
            TcOwner::SsDriver,
            vec![
                rule(0x1000, 10000, 100),
                rule(0x1001, 10001, 200),
                rule(0x1002, 10002, 100),
            ],
        )
        .await
        .unwrap();
        assert_eq!(kernel.ensured().await, vec![lost]);
    }

    #[tokio::test]
    async fn apply_and_reconcile_reinstall_a_rule_without_its_leaf() {
        let (_dir, pool) = pool().await;
        let kernel = Arc::new(MockTcKernel::default());
        let mgr = manager(pool, kernel.clone());
        let rules = || vec![desired(0x1000, FilterSpec::TcpDstPort(10000))];
        mgr.apply(TcOwner::SsDriver, rules()).await.unwrap();
        let id = kernel.snapshot().await.pop().unwrap();
        kernel.clear_calls().await;

        // A class left without its leaf (an older version, or by hand) is
        // not complete: apply puts the rule back...
        kernel.strip_leaf(&id).await;
        mgr.apply(TcOwner::SsDriver, rules()).await.unwrap();
        assert_eq!(kernel.ensured().await, vec![id.clone()]);
        kernel.clear_calls().await;
        mgr.apply(TcOwner::SsDriver, rules()).await.unwrap();
        assert!(kernel.ensured().await.is_empty());

        // ...and so does reconcile, without deleting the filter first.
        kernel.strip_leaf(&id).await;
        let report = mgr.reconcile().await.unwrap();
        assert_eq!(kernel.ensured().await, vec![id]);
        assert_eq!((report.reinserted, report.pruned), (1, 0));
        assert!(kernel.deleted().await.is_empty());
    }

    #[tokio::test]
    async fn apply_accepts_tcp_and_udp_filters_sharing_one_class_id() {
        let (_dir, pool) = pool().await;
        let kernel = Arc::new(MockTcKernel::default());
        let mgr = manager(pool.clone(), kernel.clone());

        mgr.apply(
            TcOwner::SsDriver,
            vec![
                desired(0x1000, FilterSpec::TcpSrcPort(10000)),
                desired(0x1000, FilterSpec::UdpSrcPort(10000)),
            ],
        )
        .await
        .unwrap();

        let rows = TcRulesRepo::new(&pool)
            .list(Some(TcOwner::SsDriver.as_tag()))
            .await
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(kernel.device_setups().await.len(), 1);
        assert_eq!(
            kernel.ensured().await,
            vec![
                identity_for_filter(
                    TcOwner::SsDriver,
                    "ifb0",
                    0x1000,
                    &FilterSpec::TcpSrcPort(10000),
                ),
                identity_for_filter(
                    TcOwner::SsDriver,
                    "ifb0",
                    0x1000,
                    &FilterSpec::UdpSrcPort(10000),
                ),
            ]
        );
    }

    #[tokio::test]
    async fn apply_runs_ifb_setup_once_for_multiple_ingress_classes_on_same_pair() {
        let (_dir, pool) = pool().await;
        let kernel = Arc::new(MockTcKernel::default());
        let mgr = manager(pool, kernel.clone());

        mgr.apply(
            TcOwner::SsDriver,
            vec![
                ingress_desired(0x1000, 10000),
                ingress_desired(0x1001, 10001),
            ],
        )
        .await
        .unwrap();

        assert_eq!(
            kernel.device_setups().await,
            vec![TcDeviceSetup {
                class_dev: "nsp-ifb-eth0".to_owned(),
                redirect_from: Some("eth0".to_owned()),
            }]
        );
        assert_eq!(kernel.ensured().await.len(), 2);
    }

    #[tokio::test]
    async fn apply_rejects_class_id_outside_owner_range() {
        let (_dir, pool) = pool().await;
        let kernel = Arc::new(MockTcKernel::default());
        let mgr = manager(pool.clone(), kernel.clone());

        let err = mgr
            .apply(
                TcOwner::SsDriver,
                vec![desired(0x2000, FilterSpec::TcpDstPort(10000))],
            )
            .await
            .unwrap_err();

        assert!(matches!(err, NetctlError::Invalid(_)));
        assert!(TcRulesRepo::new(&pool).list(None).await.unwrap().is_empty());
        assert!(kernel.ensured().await.is_empty());
    }

    #[test]
    fn apply_rejects_filter_spec_using_wrong_protocol() {
        let err = FilterSpec::SrcIp("10.0.0.1".parse().unwrap())
            .tc_match_tokens("ipv6")
            .unwrap_err();
        assert!(matches!(err, NetctlError::Invalid(_)));
    }

    #[tokio::test]
    async fn reconcile_deletes_kernel_row_with_no_db_row() {
        let (_dir, pool) = pool().await;
        let kernel = Arc::new(MockTcKernel::default());
        let mgr = manager(pool, kernel.clone());
        kernel
            .inject(identity(TcOwner::SsDriver, "ifb0", 0x1000))
            .await;

        let report = mgr.reconcile().await.unwrap();

        assert_eq!(report.pruned, 1);
        assert!(kernel.snapshot().await.is_empty());
    }

    #[tokio::test]
    async fn reconcile_installs_db_row_missing_from_kernel() {
        let (_dir, pool) = pool().await;
        let kernel = Arc::new(MockTcKernel::default());
        let mgr = manager(pool, kernel.clone());

        mgr.apply(
            TcOwner::SsDriver,
            vec![desired(0x1000, FilterSpec::TcpDstPort(10000))],
        )
        .await
        .unwrap();
        kernel.clear().await;

        let report = mgr.reconcile().await.unwrap();

        assert_eq!(report.reinserted, 1);
        assert_eq!(kernel.snapshot().await.len(), 1);
    }

    #[tokio::test]
    async fn reconcile_prunes_owner_after_desired_set_becomes_empty() {
        let (_dir, pool) = pool().await;
        let kernel = Arc::new(MockTcKernel::default());
        let mgr = manager(pool.clone(), kernel.clone());

        mgr.apply(
            TcOwner::SsDriver,
            vec![desired(0x1000, FilterSpec::TcpDstPort(10000))],
        )
        .await
        .unwrap();
        mgr.apply(
            TcOwner::WgDriver,
            vec![DesiredClass {
                class_dev: "ifb1".to_owned(),
                redirect_from: None,
                direction: Direction::Egress,
                class_id: 0x2000,
                rate_kbps: 2048,
                filter: FilterSpec::SrcIp("10.66.0.2".parse().unwrap()),
            }],
        )
        .await
        .unwrap();
        TcRulesRepo::new(&pool)
            .delete_owner(TcOwner::SsDriver.as_tag())
            .await
            .unwrap();
        kernel.clear_calls().await;

        let report = mgr.reconcile().await.unwrap();

        assert_eq!(report.kept, 1);
        assert_eq!(report.pruned, 1);
        assert_eq!(report.reinserted, 0);
        assert_eq!(
            kernel.deleted().await,
            vec![identity(TcOwner::SsDriver, "ifb0", 0x1000)]
        );
        let live = kernel.snapshot().await;
        assert_eq!(live.len(), 1);
        assert_eq!(live[0], identity(TcOwner::WgDriver, "ifb1", 0x2000));
    }

    #[tokio::test]
    async fn apply_accepts_exact_owner_capacity_and_rejects_one_past_range() {
        let (_dir, pool) = pool().await;
        let kernel = Arc::new(MockTcKernel::default());
        let mgr = manager(pool.clone(), kernel.clone());
        let ranges = ShellTcManager::owner_ranges(TcOwner::SsDriver);
        let desired_set = (0..ranges.capacity())
            .map(|offset| {
                desired(
                    ranges.class_min + offset,
                    FilterSpec::TcpDstPort(u16::try_from(offset).unwrap()),
                )
            })
            .collect::<Vec<_>>();

        mgr.apply(TcOwner::SsDriver, desired_set).await.unwrap();

        assert_eq!(
            TcRulesRepo::new(&pool)
                .list(Some(TcOwner::SsDriver.as_tag()))
                .await
                .unwrap()
                .len(),
            usize::try_from(ranges.capacity()).unwrap()
        );
        assert_eq!(
            kernel.ensured().await.len(),
            usize::try_from(ranges.capacity()).unwrap()
        );

        let err = mgr
            .apply(
                TcOwner::SsDriver,
                vec![desired(
                    ranges.class_max + 1,
                    FilterSpec::TcpDstPort(u16::try_from(ranges.capacity()).unwrap()),
                )],
            )
            .await
            .unwrap_err();

        assert!(matches!(err, NetctlError::Invalid(_)));
        assert_eq!(
            TcRulesRepo::new(&pool)
                .list(Some(TcOwner::SsDriver.as_tag()))
                .await
                .unwrap()
                .len(),
            usize::try_from(ranges.capacity()).unwrap()
        );
    }

    #[tokio::test]
    async fn remove_owner_drops_db_rows_only_for_that_owner() {
        let (_dir, pool) = pool().await;
        let kernel = Arc::new(MockTcKernel::default());
        let mgr = manager(pool.clone(), kernel.clone());

        mgr.apply(
            TcOwner::SsDriver,
            vec![desired(0x1000, FilterSpec::TcpDstPort(10000))],
        )
        .await
        .unwrap();
        mgr.apply(
            TcOwner::WgDriver,
            vec![DesiredClass {
                class_dev: "ifb1".to_owned(),
                redirect_from: None,
                direction: Direction::Egress,
                class_id: 0x2000,
                rate_kbps: 2048,
                filter: FilterSpec::SrcIp("10.66.0.2".parse().unwrap()),
            }],
        )
        .await
        .unwrap();

        mgr.remove_owner(TcOwner::SsDriver).await.unwrap();

        let repo = TcRulesRepo::new(&pool);
        assert!(repo
            .list(Some(TcOwner::SsDriver.as_tag()))
            .await
            .unwrap()
            .is_empty());
        assert_eq!(
            repo.list(Some(TcOwner::WgDriver.as_tag()))
                .await
                .unwrap()
                .len(),
            1
        );
        let live = kernel.snapshot().await;
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].owner, TcOwner::WgDriver);
    }

    #[tokio::test]
    async fn clearing_last_ingress_classes_removes_real_dev_redirect() {
        let (_dir, pool) = pool().await;
        let kernel = Arc::new(MockTcKernel::default());
        let mgr = manager(pool, kernel.clone());

        mgr.apply(
            TcOwner::SsDriver,
            vec![
                ingress_desired(0x1000, 10000),
                ingress_desired(0x1001, 10001),
            ],
        )
        .await
        .unwrap();
        kernel.clear_calls().await;

        mgr.apply(TcOwner::SsDriver, Vec::new()).await.unwrap();

        assert_eq!(
            kernel.deleted_ingress_redirects().await,
            vec![eth0_redirect()]
        );
        assert!(kernel.list_ingress_redirects().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn remove_owner_cleans_ingress_redirect_when_ifb_becomes_empty() {
        let (_dir, pool) = pool().await;
        let kernel = Arc::new(MockTcKernel::default());
        let mgr = manager(pool, kernel.clone());

        mgr.apply(
            TcOwner::SsDriver,
            vec![
                ingress_desired(0x1000, 10000),
                ingress_desired(0x1001, 10001),
            ],
        )
        .await
        .unwrap();
        kernel.clear_calls().await;

        mgr.remove_owner(TcOwner::SsDriver).await.unwrap();

        assert_eq!(
            kernel.deleted_ingress_redirects().await,
            vec![eth0_redirect()]
        );
        assert!(kernel.list_ingress_redirects().await.unwrap().is_empty());
    }

    #[test]
    fn owner_ranges_are_disjoint_for_ss_and_wg() {
        let ss = ShellTcManager::owner_ranges(TcOwner::SsDriver);
        let wg = ShellTcManager::owner_ranges(TcOwner::WgDriver);
        assert!(ss.class_max < wg.class_min || wg.class_max < ss.class_min);
        assert!(ss.handle_max < wg.handle_min || wg.handle_max < ss.handle_min);
    }

    #[test]
    fn owner_ranges_capacity_is_power_of_two() {
        for owner in [TcOwner::SsDriver, TcOwner::WgDriver] {
            let ranges = ShellTcManager::owner_ranges(owner);
            assert!(ranges.capacity().is_power_of_two());
        }
    }
}
