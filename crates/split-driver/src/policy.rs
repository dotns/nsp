//! Policy-routing management for split-tunnel rules and tables.

use std::{
    ffi::OsString,
    net::IpAddr,
    path::{Path, PathBuf},
    process::{Output, Stdio},
};

use async_trait::async_trait;
use tokio::{
    fs,
    process::{Child, Command},
};

/// Reserved ip-rule priority band. Anything in this band is nsp-owned;
/// anything outside it is operator territory and the reconciler never touches it.
pub const RULE_PRIORITY_BAND_MIN: u32 = 30_000;
pub const RULE_PRIORITY_BAND_MAX: u32 = 30_099;

/// Routing table used for China-region split routes.
pub const TABLE_NSP_CN: &str = "nsp_cn";
/// Routing table used for default split routes.
pub const TABLE_NSP_DEFAULT: &str = "nsp_default";
/// Numeric table ID for `TABLE_NSP_CN`.
pub const TABLE_ID_NSP_CN: u32 = 200;
/// Numeric table ID for `TABLE_NSP_DEFAULT`.
pub const TABLE_ID_NSP_DEFAULT: u32 = 201;
/// Routing table containing only China-region destination prefixes.
pub const TABLE_NSP_CN_DST: &str = "nsp_cn_dst";
/// Numeric table ID for destination-based relay routing.
pub const TABLE_ID_NSP_CN_DST: u32 = 202;

/// Path of the rt_tables drop-in nsp owns. Operator may pre-create it;
/// `ensure_rt_tables_file` writes/overwrites only when content differs.
pub const RT_TABLES_PATH: &str = "/etc/iproute2/rt_tables.d/nsp.conf";

const DEFAULT_IP_PATH: &str = "/sbin/ip";
const RT_TABLES_CONTENT: &str = "200 nsp_cn\n201 nsp_default\n202 nsp_cn_dst\n";

/// Errors returned by the policy-routing manager.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// The ip binary could not be found.
    #[error("ip CLI not found on PATH")]
    NotInstalled,
    /// ip returned a non-zero status or malformed output.
    #[error("ip command failed: {0}")]
    Command(String),
    /// A desired rule tried to leave the nsp-owned priority band.
    #[error(
        "rule priority {0} is outside the nsp band {min}..={max}",
        min = RULE_PRIORITY_BAND_MIN,
        max = RULE_PRIORITY_BAND_MAX
    )]
    RulePriorityOutOfBand(u32),
    /// A desired row referenced a table outside the nsp namespace.
    #[error("unknown nsp routing table: {0}")]
    UnknownTable(String),
    /// Local I/O failed while spawning ip or updating rt_tables.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

/// One `ip rule` row. Always pinned by `(priority, fwmark/0xffffffff)` to a named nsp table.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct DesiredRule {
    /// Must be in `RULE_PRIORITY_BAND_MIN..=RULE_PRIORITY_BAND_MAX`.
    pub priority: u32,
    /// Matched as `fwmark <hex>/0xffffffff`.
    pub fwmark: u32,
    /// `fwmark` mask. Desired rules use `0xffffffff`; live rules with a different mask are stale.
    pub fwmark_mask: u32,
    /// `TABLE_NSP_CN` or `TABLE_NSP_DEFAULT`.
    pub table: &'static str,
}

/// One `ip route ... table <T>` row.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct DesiredRoute {
    /// `TABLE_NSP_CN` or `TABLE_NSP_DEFAULT`.
    pub table: &'static str,
    /// Non-unicast route kind such as `blackhole`, `unreachable`, or `throw`.
    pub kind: Option<String>,
    /// `default` or a CIDR.
    pub dst: String,
    /// Optional next-hop gateway.
    pub gateway: Option<IpAddr>,
    /// Output interface.
    pub dev: String,
    /// Route priority; absent is the ordinary default priority.
    pub metric: Option<u32>,
}

/// Counts of policy-routing changes applied by `reconcile`.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub struct ReconcileReport {
    /// Number of missing rules added.
    pub added_rules: usize,
    /// Number of stale rules removed.
    pub removed_rules: usize,
    /// Number of missing routes added.
    pub added_routes: usize,
    /// Number of stale routes removed.
    pub removed_routes: usize,
}

/// Manager for `ip rule` and `ip route table` state used by split routing.
#[async_trait]
pub trait PolicyManager: Send + Sync {
    /// Idempotently install the nsp table entries in `RT_TABLES_PATH`.
    ///
    /// Returns `true` when the file was modified.
    async fn ensure_rt_tables_file(&self) -> Result<bool, PolicyError>;

    /// Add one nsp-owned policy rule.
    async fn add_rule(&self, rule: DesiredRule) -> Result<(), PolicyError>;

    /// Delete one nsp-owned policy rule.
    async fn del_rule(&self, rule: DesiredRule) -> Result<(), PolicyError>;

    /// Enumerate live rules inside the nsp priority band only.
    async fn list_nsp_rules(&self) -> Result<Vec<DesiredRule>, PolicyError>;

    /// Add or replace one route in an nsp-owned routing table.
    async fn add_route(&self, route: DesiredRoute) -> Result<(), PolicyError>;

    /// Delete one route from an nsp-owned routing table.
    async fn del_route(&self, route: DesiredRoute) -> Result<(), PolicyError>;

    /// Enumerate live routes in the nsp tables only.
    async fn list_nsp_routes(&self) -> Result<Vec<DesiredRoute>, PolicyError>;
}

/// Converge live policy-routing state to `desired_rules` + `desired_routes`.
///
/// DB wins. Operator rows outside the nsp namespace are never read or written.
/// Returns counts of (added_rules, removed_rules, added_routes, removed_routes).
pub async fn reconcile<M: PolicyManager + ?Sized>(
    mgr: &M,
    desired_rules: &[DesiredRule],
    desired_routes: &[DesiredRoute],
) -> Result<ReconcileReport, PolicyError> {
    for rule in desired_rules {
        validate_rule(*rule)?;
    }
    for route in desired_routes {
        validate_install_route(route)?;
    }

    let live_rules = mgr.list_nsp_rules().await?;
    let live_routes = mgr.list_nsp_routes().await?;
    let mut report = ReconcileReport::default();
    let mut routes: Vec<_> = desired_routes.iter().collect();
    routes.sort_by_key(|route| route.kind.as_deref() != Some("unreachable"));
    for route in routes {
        if !live_routes.contains(route) {
            mgr.add_route(route.clone()).await?;
            report.added_routes += 1;
        }
    }

    for rule in desired_rules {
        if !live_rules.contains(rule) {
            mgr.add_rule(*rule).await?;
            report.added_rules += 1;
        }
    }
    for rule in live_rules {
        if !desired_rules.contains(&rule) {
            mgr.del_rule(rule).await?;
            report.removed_rules += 1;
        }
    }

    for route in live_routes {
        if !desired_routes.contains(&route) && !desired_routes_replaces(&route, desired_routes) {
            mgr.del_route(route).await?;
            report.removed_routes += 1;
        }
    }

    Ok(report)
}

/// Production backend that shells out to the `ip` CLI.
#[derive(Debug, Clone)]
pub struct ShellPolicyManager {
    bin: String,
}

impl ShellPolicyManager {
    #[cfg(test)]
    pub(crate) fn with_test_binary(bin: String) -> Self {
        Self { bin }
    }

    /// Build a manager using `/sbin/ip` when present, otherwise `ip` from `PATH`.
    pub fn new() -> Self {
        let bin = if Path::new(DEFAULT_IP_PATH).exists() {
            DEFAULT_IP_PATH.to_owned()
        } else {
            "ip".to_owned()
        };
        Self { bin }
    }

    async fn output(&self, args: &[String]) -> Result<Output, PolicyError> {
        tracing::debug!(
            target: "nsp::split::policy",
            bin = %self.bin,
            args = ?args,
            "running ip command"
        );

        let mut command = Command::new(&self.bin);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = spawn_with_retry(&mut command)
            .await
            .map_err(map_spawn_error)?;
        child.wait_with_output().await.map_err(map_spawn_error)
    }
}

pub(crate) async fn spawn_with_retry(command: &mut Command) -> std::io::Result<Child> {
    let mut retries = 5;
    loop {
        match command.spawn() {
            Ok(child) => return Ok(child),
            Err(err) if err.kind() == std::io::ErrorKind::ExecutableFileBusy && retries > 0 => {
                // A concurrent fork can retain a CLOEXEC writer until its exec.
                retries -= 1;
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            Err(err) => return Err(err),
        }
    }
}

impl Default for ShellPolicyManager {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl PolicyManager for ShellPolicyManager {
    async fn ensure_rt_tables_file(&self) -> Result<bool, PolicyError> {
        ensure_rt_tables_file_at(Path::new(RT_TABLES_PATH)).await
    }

    async fn add_rule(&self, rule: DesiredRule) -> Result<(), PolicyError> {
        validate_rule(rule)?;
        let args = rule_args("add", rule);
        let output = self.output(&args).await?;
        if output.status.success() {
            Ok(())
        } else {
            Err(PolicyError::Command(command_detail(&args, &output)))
        }
    }

    async fn del_rule(&self, rule: DesiredRule) -> Result<(), PolicyError> {
        validate_rule(rule)?;
        let args = rule_args("del", rule);
        let output = self.output(&args).await?;
        if output.status.success() {
            Ok(())
        } else {
            Err(PolicyError::Command(command_detail(&args, &output)))
        }
    }

    async fn list_nsp_rules(&self) -> Result<Vec<DesiredRule>, PolicyError> {
        let args = strings(["-j", "rule", "show"]);
        let output = self.output(&args).await?;
        if output.status.success() {
            parse_rules_json(snapshot_json_text(&output)?)
        } else {
            Err(PolicyError::Command(command_detail(&args, &output)))
        }
    }

    async fn add_route(&self, route: DesiredRoute) -> Result<(), PolicyError> {
        validate_install_route(&route)?;
        // Use replace so dev/gateway changes do not hit RTNETLINK "File exists".
        let args = route_args("replace", &route);
        let output = self.output(&args).await?;
        if output.status.success() {
            Ok(())
        } else {
            Err(PolicyError::Command(command_detail(&args, &output)))
        }
    }

    async fn del_route(&self, route: DesiredRoute) -> Result<(), PolicyError> {
        validate_table(route.table)?;
        let args = route_args("del", &route);
        let output = self.output(&args).await?;
        if output.status.success() {
            Ok(())
        } else {
            Err(PolicyError::Command(command_detail(&args, &output)))
        }
    }

    async fn list_nsp_routes(&self) -> Result<Vec<DesiredRoute>, PolicyError> {
        // Dumping all tables succeeds even when an nsp table has no kernel FIB.
        let args = strings(["-j", "route", "show", "table", "all"]);
        let output = self.output(&args).await?;
        if !output.status.success() {
            return Err(PolicyError::Command(command_detail(&args, &output)));
        }
        parse_routes_json(snapshot_json_text(&output)?)
    }
}

async fn ensure_rt_tables_file_at(path: &Path) -> Result<bool, PolicyError> {
    match fs::read_to_string(path).await {
        Ok(existing) if existing == RT_TABLES_CONTENT => return Ok(false),
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(PolicyError::Io(err)),
    }

    let tmp = tmp_path(path);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).await?;
        }
    }
    fs::write(&tmp, RT_TABLES_CONTENT).await?;
    fs::rename(&tmp, path).await?;
    Ok(true)
}

fn tmp_path(path: &Path) -> PathBuf {
    let mut tmp = OsString::from(path.as_os_str());
    tmp.push(".tmp");
    PathBuf::from(tmp)
}

fn rule_args(verb: &str, rule: DesiredRule) -> Vec<String> {
    vec![
        "rule".to_owned(),
        verb.to_owned(),
        "fwmark".to_owned(),
        format!("0x{:x}/0x{:x}", rule.fwmark, rule.fwmark_mask),
        "table".to_owned(),
        rule.table.to_owned(),
        "priority".to_owned(),
        rule.priority.to_string(),
    ]
}

fn route_args(verb: &str, route: &DesiredRoute) -> Vec<String> {
    let mut args = vec!["route".to_owned(), verb.to_owned()];
    if let Some(kind) = route.kind.as_ref() {
        args.push(kind.clone());
    }
    args.push(route.dst.clone());
    if let Some(gateway) = route.gateway {
        args.push("via".to_owned());
        if route_is_cross_family(route) {
            args.push(if gateway.is_ipv4() { "inet" } else { "inet6" }.to_owned());
        }
        args.push(gateway.to_string());
    }
    if !route.dev.is_empty() {
        args.push("dev".to_owned());
        args.push(route.dev.clone());
    }
    if let Some(metric) = route.metric {
        args.extend(["metric".to_owned(), metric.to_string()]);
    }
    args.extend(["table".to_owned(), route.table.to_owned()]);
    args
}

// An unspecified/default destination uses the IPv4 command family. Explicit
// destinations carry their family; IpAddr preserves the next-hop family and host.
fn route_is_cross_family(route: &DesiredRoute) -> bool {
    let destination_is_ipv6 = route
        .dst
        .split('/')
        .next()
        .and_then(|host| host.parse::<IpAddr>().ok())
        .is_some_and(|host| host.is_ipv6());
    route
        .gateway
        .is_some_and(|gateway| gateway.is_ipv6() != destination_is_ipv6)
}

fn validate_install_route(route: &DesiredRoute) -> Result<(), PolicyError> {
    validate_table(route.table)?;
    if route_is_cross_family(route) {
        return Err(PolicyError::Command(
            "cross-family next hops cannot be installed".to_owned(),
        ));
    }
    Ok(())
}

fn strings<const N: usize>(items: [&str; N]) -> Vec<String> {
    items.into_iter().map(ToOwned::to_owned).collect()
}

fn validate_rule(rule: DesiredRule) -> Result<(), PolicyError> {
    if !(RULE_PRIORITY_BAND_MIN..=RULE_PRIORITY_BAND_MAX).contains(&rule.priority) {
        return Err(PolicyError::RulePriorityOutOfBand(rule.priority));
    }
    validate_table(rule.table)?;
    Ok(())
}

fn validate_table(table: &str) -> Result<&'static str, PolicyError> {
    match table {
        TABLE_NSP_CN => Ok(TABLE_NSP_CN),
        TABLE_NSP_DEFAULT => Ok(TABLE_NSP_DEFAULT),
        TABLE_NSP_CN_DST => Ok(TABLE_NSP_CN_DST),
        _ => Err(PolicyError::UnknownTable(table.to_owned())),
    }
}

fn desired_routes_replaces(route: &DesiredRoute, desired_routes: &[DesiredRoute]) -> bool {
    desired_routes.iter().any(|desired| {
        desired.table == route.table
            && desired.dst == route.dst
            && desired.metric.unwrap_or(0) == route.metric.unwrap_or(0)
    })
}

fn map_spawn_error(err: std::io::Error) -> PolicyError {
    if err.kind() == std::io::ErrorKind::NotFound {
        PolicyError::NotInstalled
    } else {
        PolicyError::Io(err)
    }
}

fn command_detail(args: &[String], output: &Output) -> String {
    let command = if args.is_empty() {
        "ip".to_owned()
    } else {
        format!("ip {}", args.join(" "))
    };
    let stderr = stderr_text(output);
    if stderr.is_empty() {
        format!("`{command}` failed with {}", output.status)
    } else {
        format!("`{command}` failed with {}: {stderr}", output.status)
    }
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).trim().to_owned()
}

fn snapshot_json_text(output: &Output) -> Result<&str, PolicyError> {
    std::str::from_utf8(&output.stdout).map_err(|err| {
        PolicyError::Command(format!("policy snapshot JSON was not valid UTF-8: {err}"))
    })
}

fn parse_rules_json(output: &str) -> Result<Vec<DesiredRule>, PolicyError> {
    let rows = parse_snapshot_objects(output, "ip -j rule show")?;
    validate_snapshot_fields(
        &rows,
        &[
            ("priority", SnapshotField::Unsigned),
            ("pref", SnapshotField::Unsigned),
            ("fwmark", SnapshotField::Mark),
            ("fwmask", SnapshotField::Mark),
            ("table", SnapshotField::Table),
        ],
    )?;
    let mut rules = Vec::new();
    for row in rows {
        let priority_key = if row.get("priority").is_some() {
            "priority"
        } else {
            "pref"
        };
        let Some(priority) =
            json_scalar_field(&row, priority_key).and_then(|value| parse_u32_text(&value))
        else {
            continue;
        };
        if !(RULE_PRIORITY_BAND_MIN..=RULE_PRIORITY_BAND_MAX).contains(&priority) {
            continue;
        }
        let Some(fwmark) =
            json_scalar_field(&row, "fwmark").and_then(|value| parse_u32_text(&value))
        else {
            continue;
        };
        let Some(table) =
            json_scalar_field(&row, "table").and_then(|value| rule_table_from_text(&value))
        else {
            continue;
        };
        rules.push(DesiredRule {
            priority,
            fwmark,
            fwmark_mask: json_scalar_field(&row, "fwmask")
                .and_then(|value| parse_u32_text(&value))
                .unwrap_or(u32::MAX),
            table,
        });
    }
    Ok(rules)
}

fn parse_routes_json(output: &str) -> Result<Vec<DesiredRoute>, PolicyError> {
    let rows = parse_snapshot_objects(output, "ip -j route show table all")?;
    validate_snapshot_fields(
        &rows,
        &[
            ("table", SnapshotField::Table),
            ("type", SnapshotField::Text),
            ("metric", SnapshotField::Unsigned),
            ("dst", SnapshotField::Text),
            ("dev", SnapshotField::Text),
            ("gateway", SnapshotField::Address),
            ("via", SnapshotField::Via),
        ],
    )?;
    let mut routes = Vec::new();
    for row in rows {
        // The main table has no table field. Reserved tables may be named or numeric.
        let Some(table) =
            json_scalar_field(&row, "table").and_then(|value| table_from_text(&value))
        else {
            continue;
        };
        let kind = json_string_field(&row, "type")?.filter(|value| value != "unicast");
        let dst = json_string_field(&row, "dst")?.unwrap_or_else(|| "default".to_owned());
        let dev = json_string_field(&row, "dev")?.unwrap_or_default();
        // RTA_VIA carries an explicit next-hop family. Keep it when present;
        // both possible next-hop fields have already been validated for every row.
        let gateway = row
            .get("via")
            .filter(|value| !value.is_null())
            .and_then(parse_via)
            .or(json_string_field(&row, "gateway")?
                .map(|value| parse_ip_addr_text(&value))
                .transpose()?);
        routes.push(DesiredRoute {
            table,
            kind,
            dst,
            gateway,
            dev,
            metric: row
                .get("metric")
                .and_then(json_unsigned)
                .filter(|metric| *metric != 0),
        });
    }
    Ok(routes)
}

fn parse_snapshot_objects(
    output: &str,
    command: &str,
) -> Result<Vec<serde_json::Value>, PolicyError> {
    // Validate the entire document before table or priority filtering. A broken
    // unrelated row must not conceal a damaged snapshot or publish partial state.
    let document: serde_json::Value = serde_json::from_str(output)
        .map_err(|err| PolicyError::Command(format!("failed to parse `{command}` JSON: {err}")))?;
    match document {
        serde_json::Value::Array(rows) if rows.iter().all(serde_json::Value::is_object) => Ok(rows),
        _ => Err(PolicyError::Command(format!(
            "`{command}` JSON was not an array of objects"
        ))),
    }
}

#[derive(Clone, Copy)]
enum SnapshotField {
    Unsigned,
    Mark,
    Table,
    Text,
    Address,
    Via,
}

fn json_unsigned(value: &serde_json::Value) -> Option<u32> {
    value.as_u64().and_then(|number| u32::try_from(number).ok())
}

fn validate_snapshot_fields(
    rows: &[serde_json::Value],
    fields: &[(&str, SnapshotField)],
) -> Result<(), PolicyError> {
    for row in rows {
        for &(field, kind) in fields {
            let Some(value) = row.get(field).filter(|value| !value.is_null()) else {
                continue;
            };
            let allowed = match kind {
                SnapshotField::Unsigned => json_unsigned(value).is_some(),
                SnapshotField::Mark => {
                    json_unsigned(value).is_some()
                        || value.as_str().and_then(parse_u32_text).is_some()
                }
                SnapshotField::Table => json_unsigned(value).is_some() || value.is_string(),
                SnapshotField::Text => value.is_string(),
                SnapshotField::Via => parse_via(value).is_some(),
                SnapshotField::Address => value
                    .as_str()
                    .is_some_and(|text| text.parse::<IpAddr>().is_ok()),
            };
            if !allowed {
                return Err(PolicyError::Command(format!(
                    "policy snapshot field `{field}` violated its schema"
                )));
            }
        }
    }
    Ok(())
}

fn parse_via(value: &serde_json::Value) -> Option<IpAddr> {
    if let Some(text) = value.as_str() {
        return text.parse().ok();
    }
    let object = value.as_object()?;
    let family = object.get("family")?.as_str()?;
    let host: IpAddr = object.get("host")?.as_str()?.parse().ok()?;
    match (family, host) {
        ("inet", IpAddr::V4(_)) | ("inet6", IpAddr::V6(_)) => Some(host),
        _ => None,
    }
}

fn json_scalar_field(object: &serde_json::Value, key: &str) -> Option<String> {
    match object.get(key)? {
        serde_json::Value::String(value) => Some(value.clone()),
        serde_json::Value::Number(value) => Some(value.to_string()),
        _ => None,
    }
}

fn json_string_field(object: &serde_json::Value, key: &str) -> Result<Option<String>, PolicyError> {
    object
        .get(key)
        .filter(|value| !value.is_null())
        .map(|value| {
            value.as_str().map(str::to_owned).ok_or_else(|| {
                PolicyError::Command(format!("route snapshot field `{key}` was not a string"))
            })
        })
        .transpose()
}

fn rule_table_from_text(value: &str) -> Option<&'static str> {
    if value == TABLE_NSP_CN_DST || value.parse::<u32>().ok() == Some(TABLE_ID_NSP_CN_DST) {
        Some(TABLE_NSP_CN_DST)
    } else {
        table_from_text(value)
    }
}

fn table_from_text(value: &str) -> Option<&'static str> {
    match value {
        TABLE_NSP_CN => Some(TABLE_NSP_CN),
        TABLE_NSP_DEFAULT => Some(TABLE_NSP_DEFAULT),
        value if value == TABLE_ID_NSP_CN.to_string() => Some(TABLE_NSP_CN),
        value if value == TABLE_ID_NSP_DEFAULT.to_string() => Some(TABLE_NSP_DEFAULT),
        _ => None,
    }
}

fn parse_ip_addr_text(value: &str) -> Result<IpAddr, PolicyError> {
    value
        .parse()
        .map_err(|err| PolicyError::Command(format!("failed to parse route gateway: {err}")))
}

fn parse_u32_text(value: &str) -> Option<u32> {
    let value = value.trim();
    value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .map_or_else(
            || value.parse().ok(),
            |hex| u32::from_str_radix(hex, 16).ok(),
        )
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn shell_exec_reports_a_writer_that_outlives_the_retry_limit() {
        use std::{io::Write, os::unix::fs::PermissionsExt};

        let dir = tempfile::tempdir().unwrap();
        let executable = dir.path().join("ip");
        let marker = dir.path().join("executed");
        let mut writer = std::fs::File::create(&executable).unwrap();
        write!(
            writer,
            "#!/bin/sh\nprintf 'unexpected' > '{}'\n",
            marker.display()
        )
        .unwrap();
        writer
            .set_permissions(std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let manager = ShellPolicyManager::with_test_binary(executable.to_string_lossy().into());
        let error = manager.output(&[]).await.unwrap_err();
        assert!(matches!(error, PolicyError::Io(ref error) if error.raw_os_error() == Some(26)));
        assert!(
            !marker.exists(),
            "a rejected spawn must never execute the script"
        );
        drop(writer);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[allow(unsafe_code)] // A real fork before exec is needed to retain the writer.
    async fn shell_exec_recovers_after_a_concurrent_fork_releases_the_writer() {
        use std::{
            future::Future,
            io::{Read, Write},
            os::unix::{fs::PermissionsExt, process::CommandExt},
            task::Poll,
        };

        let dir = tempfile::tempdir().unwrap();
        let executable = dir.path().join("ip");
        let marker = dir.path().join("executed");
        let mut writer = std::fs::File::create(&executable).unwrap();
        let (mut parent, mut child) = std::os::unix::net::UnixStream::pair().unwrap();
        parent
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let fork = std::thread::spawn(move || {
            let mut command = std::process::Command::new("/bin/true");
            // SAFETY: after fork, only socket reads/writes occur before exec.
            // The handshake keeps the inherited CLOEXEC writer alive until released.
            unsafe {
                command.pre_exec(move || {
                    child.write_all(&[1])?;
                    child.read_exact(&mut [0])?;
                    Ok(())
                });
            }
            command.status().unwrap()
        });
        parent.read_exact(&mut [0]).unwrap();
        let script = format!(
            "#!/bin/sh\nprintf 'inherited-writer-script' > '{}'\nprintf '[]'\n",
            marker.display()
        );
        writer.write_all(script.as_bytes()).unwrap();
        writer
            .set_permissions(std::fs::Permissions::from_mode(0o755))
            .unwrap();
        drop(writer);

        // Control: exec is still excluded after the original writer closes.
        let busy = std::process::Command::new(&executable)
            .output()
            .expect_err("the concurrent fork still owns the writable descriptor");
        assert_eq!(busy.raw_os_error(), Some(26));
        eprintln!("original writer closed; concurrent fork retained writer; exec: {busy}");
        assert!(!marker.exists(), "the rejected command must not run");

        let manager = ShellPolicyManager::with_test_binary(executable.to_string_lossy().into());
        let mut output = Box::pin(manager.output(&[]));
        let first = std::future::poll_fn(|cx| Poll::Ready(output.as_mut().poll(cx))).await;
        // Release and reap the real fork even when the first spawn fails.
        parent.write_all(&[1]).unwrap();
        assert!(fork.join().unwrap().success());
        assert!(first.is_pending(), "spawn must retry ETXTBSY: {first:?}");
        let result = output.await.unwrap();
        assert!(result.status.success());
        assert_eq!(result.stdout, b"[]");
        assert_eq!(
            std::fs::read_to_string(marker).unwrap(),
            "inherited-writer-script"
        );
        assert_eq!(std::fs::read_to_string(executable).unwrap(), script);
    }

    #[rustfmt::skip]
    #[cfg(unix)]
    #[tokio::test]
    async fn shell_live_mask_survives_reading_and_triggers_repair() {
        let dir = tempfile::tempdir().unwrap();
        let snapshot = dir.path().join("rules.json");
        let commands = dir.path().join("commands.log");
        let executable = dir.path().join("ip");
        std::fs::write(
            &executable,
            format!(
                "#!/usr/bin/env bash\nif [ \"$1 $2\" = '-j rule' ]; then\n  cat '{}'\nelif [ \"$1 $2\" = '-j route' ]; then\n  printf '[]\\n'\nelse\n  printf '%s\\n' \"$*\" >> '{}'\nfi\n",
                snapshot.display(), commands.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755)).unwrap();
        let manager = ShellPolicyManager::with_test_binary(executable.to_string_lossy().into_owned());
        let desired = DesiredRule {
            priority: 30000,
            fwmark: 0x100,
            fwmark_mask: u32::MAX,
            table: TABLE_NSP_CN,
        };
        // iproute2 omits the mask field for a full mask. Explicit full masks agree.
        for document in [
            r#"[{"priority":30000,"src":"all","fwmark":"0x100","table":"nsp_cn"}]"#,
            r#"[{"priority":30000,"src":"all","fwmark":"0x100","fwmask":"0xffffffff","table":"nsp_cn"}]"#,
        ] {
            std::fs::write(&snapshot, document).unwrap();
            assert_eq!(manager.list_nsp_rules().await.unwrap(), vec![desired]);
            assert_eq!(
                reconcile(&manager, &[desired], &[]).await.unwrap(),
                ReconcileReport::default()
            );
            assert!(
                !commands.exists(),
                "an already correct live rule was mutated"
            );
        }
        // Non-full masks are separate JSON fields in iproute2's print_rule output.
        std::fs::write(
            &snapshot,
            r#"[{"priority":30000,"src":"all","fwmark":"0x100","fwmask":"0xff","table":"nsp_cn"}]"#,
        )
        .unwrap();
        let live = manager.list_nsp_rules().await.unwrap();
        let report = reconcile(&manager, &[desired], &[]).await.unwrap();
        let emitted = if commands.exists() {
            std::fs::read_to_string(&commands).unwrap()
        } else {
            String::new()
        };
        // Command errors must not satisfy the rule-reading assertion by accident.
        std::fs::write(&executable, "#!/usr/bin/env bash\nexit 13\n").unwrap();
        assert!(matches!(
            manager.list_nsp_rules().await,
            Err(PolicyError::Command(_))
        ));
        assert!(matches!(
            reconcile(&manager, &[desired], &[]).await,
            Err(PolicyError::Command(_))
        ));
        assert_eq!(
            (report.added_rules, report.removed_rules),
            (1, 1),
            "a live non-full mask must be replaced: decoded={live:?}, emitted={emitted:?}"
        );
        assert_eq!(
            live,
            vec![DesiredRule {
                fwmark_mask: 0xff,
                ..desired
            }]
        );
        assert!(emitted.contains("rule add fwmark 0x100/0xffffffff table nsp_cn priority 30000"));
        assert!(emitted.contains("rule del fwmark 0x100/0xff table nsp_cn priority 30000"));
    }

    #[rustfmt::skip]
    #[cfg(unix)]
    #[tokio::test]
    async fn operator_cross_family_next_hop_does_not_block_owned_routes() {
        let dir = tempfile::tempdir().unwrap();
        let snapshot = dir.path().join("routes.json");
        let mutations = dir.path().join("mutations.log");
        let executable = dir.path().join("ip");
        std::fs::write(
            &executable,
            format!(
                "#!/usr/bin/env bash\nif [ \"$1 $2\" = '-j rule' ]; then\n  printf '[]\\n'\nelif [ \"$1 $2\" = '-j route' ]; then\n  cat '{}'\nelse\n  printf '%s\\n' \"$*\" >> '{}'\nfi\n",
                snapshot.display(), mutations.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755)).unwrap();
        let manager = ShellPolicyManager::with_test_binary(executable.to_string_lossy().into_owned());
        let owned = serde_json::json!({"table":"nsp_cn","dst":"default","dev":"eth0"});
        let desired = vec![DesiredRoute {
            table: TABLE_NSP_CN,
            kind: None,
            metric: None,
            dst: "default".to_owned(),
            gateway: None,
            dev: "eth0".to_owned(),
        }];
        // An ordinary operator gateway and a matching owned route require no changes.
        let operator = serde_json::json!({
            "table":"main","dst":"198.51.100.0/24","gateway":"192.0.2.1","dev":"eth1"
        });
        std::fs::write(
            &snapshot,
            serde_json::to_vec(&[owned.clone(), operator]).unwrap(),
        )
        .unwrap();
        assert_eq!(manager.list_nsp_routes().await.unwrap(), desired);
        assert_eq!(
            reconcile(&manager, &[], &desired).await.unwrap(),
            ReconcileReport::default()
        );

        let mut failures = Vec::new();
        for table in [
            None,
            Some(serde_json::json!(254)),
            Some(serde_json::json!("main")),
        ] {
            // iproute2 prints cross-family next hops as via:{family,host} objects.
            let mut operator = serde_json::json!({
                "dst":"198.51.100.0/24","dev":"eth1",
                "via":{"family":"inet6","host":"2001:db8::1"}
            });
            if let Some(table) = table {
                operator["table"] = table;
            }
            for rows in [
                vec![owned.clone(), operator.clone()],
                vec![operator.clone(), owned.clone()],
            ] {
                std::fs::write(&snapshot, serde_json::to_vec(&rows).unwrap()).unwrap();
                let routes = manager.list_nsp_routes().await;
                if !matches!(&routes, Ok(actual) if actual == &desired) {
                    failures.push(format!("snapshot {rows:?}, reading: {routes:?}"));
                }
                let report = reconcile(&manager, &[], &desired).await;
                if !matches!(report, Ok(actual) if actual == ReconcileReport::default()) {
                    failures.push(format!("snapshot {rows:?}, convergence: {report:?}"));
                }
            }
        }
        assert!(!mutations.exists(), "operator routes must never be mutated");
        // A failed external command remains an error rather than an empty snapshot.
        std::fs::write(&executable, "#!/usr/bin/env bash\nexit 13\n").unwrap();
        assert!(matches!(
            manager.list_nsp_routes().await,
            Err(PolicyError::Command(_))
        ));
        assert!(matches!(
            reconcile(&manager, &[], &desired).await,
            Err(PolicyError::Command(_))
        ));
        assert!(
            failures.is_empty(),
            "legitimate operator routes blocked owned policy convergence: {failures:#?}"
        );
    }

    #[test]
    fn relay_rules_are_owned_but_destination_routes_are_not_reconciled() {
        let rules = parse_rules_json(r#"[{"priority":30002,"fwmark":258,"table":202},{"priority":30003,"fwmark":258,"table":"nsp_default"}]"#).unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].table, TABLE_NSP_CN_DST);
        let routes = parse_routes_json(r#"[{"table":202,"dst":"1.0.1.0/24","dev":"cn0"},{"table":"nsp_cn_dst","dst":"2.0.0.0/8","dev":"cn0"}]"#).unwrap();
        assert!(routes.is_empty());
        assert!(validate_rule(rules[0]).is_ok());
    }

    #[test]
    fn producer_mask_and_via_schema_validate_every_row() {
        use serde_json::json;
        let owned_rule = json!({"priority":30000,"fwmark":"0x100","table":200});
        for mask in [
            json!(0),
            json!(4294967295u32),
            json!("0xff"),
            json!("0xffffffff"),
        ] {
            let mut row = owned_rule.clone();
            row["fwmask"] = mask.clone();
            let projected = parse_rules_json(&json!([row]).to_string()).unwrap();
            let expected = json_unsigned(&mask)
                .or_else(|| mask.as_str().and_then(parse_u32_text))
                .unwrap();
            assert_eq!(projected[0].fwmark_mask, expected);
        }
        for mask in [
            json!(-1),
            json!(4294967296u64),
            json!(1.5),
            json!("0x100000000"),
            json!("0xff/0xff"),
            json!(true),
            json!([]),
            json!({}),
        ] {
            for table in [json!(200), json!(254)] {
                let row = json!({"priority":100,"fwmark":0,"fwmask":mask,"table":table});
                for rows in [json!([owned_rule, row]), json!([row, owned_rule])] {
                    assert!(matches!(
                        parse_rules_json(&rows.to_string()),
                        Err(PolicyError::Command(_))
                    ));
                }
            }
        }
        let owned = json!({"table":200,"dst":"default","dev":"eth0"});
        for (via, address) in [
            (json!("192.0.2.1"), "192.0.2.1"),
            (json!({"family":"inet","host":"192.0.2.1"}), "192.0.2.1"),
            (
                json!({"family":"inet6","host":"2001:db8::1"}),
                "2001:db8::1",
            ),
        ] {
            let mut row = owned.clone();
            row["via"] = via;
            row["gateway"] = json!("192.0.2.254");
            assert_eq!(
                parse_routes_json(&json!([row]).to_string()).unwrap()[0].gateway,
                Some(address.parse().unwrap())
            );
        }
        for via in [
            json!(false),
            json!(1),
            json!([]),
            json!({}),
            json!({"family":"inet6","host":"192.0.2.1"}),
            json!({"family":"inet","host":"2001:db8::1"}),
            json!({"family":"other","host":"192.0.2.1"}),
            json!({"family":null,"host":"192.0.2.1"}),
            json!({"family":"inet","host":null}),
            json!({"family":"inet","host":"broken"}),
        ] {
            for table in [json!(200), json!(254)] {
                let row = json!({"table":table,"gateway":"192.0.2.1","via":via});
                for rows in [json!([owned, row]), json!([row, owned])] {
                    assert!(matches!(
                        parse_routes_json(&rows.to_string()),
                        Err(PolicyError::Command(_))
                    ));
                }
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shell_owned_cross_family_via_is_replaced_or_deleted_without_installation() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("ip");
        let snapshot = dir.path().join("routes.json");
        let commands = dir.path().join("commands.log");
        std::fs::write(&bin, format!("#!/bin/sh\nif [ \"$1 $2\" = '-j rule' ]; then printf '[]'; elif [ \"$1 $2\" = '-j route' ]; then cat '{}'; else printf '%s\\n' \"$*\" >> '{}'; fi\n",snapshot.display(),commands.display())).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let manager = ShellPolicyManager::with_test_binary(bin.to_string_lossy().into_owned());
        for (dst, family, host, same_family_host) in [
            ("198.51.100.0/24", "inet6", "2001:db8::1", "192.0.2.1"),
            ("2001:db8:1::/64", "inet", "192.0.2.1", "2001:db8::1"),
        ] {
            let row = serde_json::json!({"table":200,"dst":dst,"dev":"eth0","via":{"family":family,"host":host}});
            std::fs::write(&snapshot, serde_json::to_vec(&vec![row]).unwrap()).unwrap();
            let live = manager.list_nsp_routes().await.unwrap().remove(0);
            assert_eq!(live.gateway, Some(host.parse().unwrap()));
            let desired = DesiredRoute {
                gateway: Some(same_family_host.parse().unwrap()),
                ..live.clone()
            };
            assert_ne!(live, desired);
            let report = reconcile(&manager, &[], std::slice::from_ref(&desired))
                .await
                .unwrap();
            assert_eq!((report.added_routes, report.removed_routes), (1, 0));
            let emitted = std::fs::read_to_string(&commands).unwrap();
            assert_eq!(
                emitted,
                format!("route replace {dst} via {same_family_host} dev eth0 table nsp_cn\n")
            );
            std::fs::remove_file(&commands).unwrap();
            assert!(matches!(
                manager.add_route(live.clone()).await,
                Err(PolicyError::Command(_))
            ));
            assert!(matches!(
                reconcile(&manager, &[], std::slice::from_ref(&live)).await,
                Err(PolicyError::Command(_))
            ));
            assert!(!commands.exists());
            let report = reconcile(&manager, &[], &[]).await.unwrap();
            assert_eq!(report.removed_routes, 1);
            assert_eq!(
                std::fs::read_to_string(&commands).unwrap(),
                format!("route del {dst} via {family} {host} dev eth0 table nsp_cn\n")
            );
            std::fs::remove_file(&commands).unwrap();
        }
    }

    use std::sync::{Mutex, MutexGuard};

    use super::*;

    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[cfg(unix)]
    #[rustfmt::skip]
    #[tokio::test]
    async fn snapshot_rejects_mixed_valid_and_malformed_rows() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("ip");
        let snapshot = dir.path().join("snapshot.json");
        std::fs::write(&bin, format!("#!/bin/sh\ncat '{}'\n", snapshot.display())).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let manager = ShellPolicyManager::with_test_binary(bin.to_string_lossy().into_owned());

        std::fs::write(&snapshot, "[]").unwrap();
        assert!(manager.list_nsp_routes().await.unwrap().is_empty());
        assert!(manager.list_nsp_rules().await.unwrap().is_empty());

        let valid = r#"{"priority":30000,"fwmark":"0x100","table":200,"dst":"default","dev":"eth0"}"#;
        std::fs::write(&snapshot, format!("[{valid}]")).unwrap();
        assert_eq!(manager.list_nsp_routes().await.unwrap().len(), 1);
        assert_eq!(manager.list_nsp_rules().await.unwrap().len(), 1);

        let mut accepted = Vec::new();
        for table in [200, 202] {
            let malformed =
                format!(r#"{{"priority":100,"table":{table},"metadata":{{"flag":true,}}}}"#);
            for document in [
                format!("[{valid},{malformed}]"),
                format!("[{malformed},{valid}]"),
            ] {
                std::fs::write(&snapshot, &document).unwrap();
                if !matches!(
                    manager.list_nsp_routes().await,
                    Err(PolicyError::Command(_))
                ) {
                    accepted.push(("routes", document.clone()));
                }
                if !matches!(manager.list_nsp_rules().await, Err(PolicyError::Command(_))) {
                    accepted.push(("rules", document));
                }
            }
        }
        assert!(
            accepted.is_empty(),
            "accepted damaged snapshots: {accepted:?}"
        );
    }

    #[rustfmt::skip]
    #[cfg(unix)]
    #[tokio::test]
    async fn owned_rule_command_cannot_publish_partial_decoding() {
        let dir = tempfile::tempdir().unwrap();
        let snapshot = dir.path().join("snapshot.json");
        let executable = dir.path().join("ip");
        std::fs::write(
            &executable,
            format!("#!/usr/bin/env bash\ncat '{}'\n", snapshot.display()),
        )
        .unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755)).unwrap();
        let manager = ShellPolicyManager::with_test_binary(executable.to_string_lossy().into_owned());
        let valid = r#"{"priority":30000,"table":200,"fwmark":"0x100","dst":"default","dev":"eth0"}"#;
        std::fs::write(&snapshot, format!("[{valid}]")).unwrap();
        assert_eq!(manager.list_nsp_rules().await.unwrap().len(), 1);
        assert_eq!(manager.list_nsp_routes().await.unwrap().len(), 1);
        let mut accepted = Vec::new();
        for (name, invalid) in [
            (
                "rule mark object",
                r#"{"priority":30001,"table":200,"fwmark":{"value":257}}"#,
            ),
            (
                "rule priority array",
                r#"{"priority":[30001],"table":200,"fwmark":"0x101"}"#,
            ),
            (
                "table array",
                r#"{"priority":30001,"table":[200],"fwmark":"0x101","dst":"default"}"#,
            ),
        ] {
            std::fs::write(&snapshot, format!("[{valid},{invalid}]")).unwrap();
            let result = manager.list_nsp_rules().await;
            if !matches!(result, Err(PolicyError::Command(_))) {
                accepted.push((name, format!("rules: {result:?}")));
            }
            if name == "table array" {
                let result = manager.list_nsp_routes().await;
                if !matches!(result, Err(PolicyError::Command(_))) {
                    accepted.push((name, format!("routes: {result:?}")));
                }
            }
        }
        // A failed command must not be confused with a readable empty snapshot.
        std::fs::write(&executable, "#!/usr/bin/env bash\nexit 13\n").unwrap();
        assert!(matches!(
            manager.list_nsp_rules().await,
            Err(PolicyError::Command(_))
        ));
        assert!(matches!(
            manager.list_nsp_routes().await,
            Err(PolicyError::Command(_))
        ));
        assert!(accepted.is_empty(), "unreadable required fields were silently published as a successful partial snapshot: {accepted:?}");
    }

    #[rustfmt::skip]
    #[cfg(unix)]
    #[tokio::test]
    async fn numeric_policy_reading_preserves_every_live_row_or_fails() {
        let dir = tempfile::tempdir().unwrap();
        let snapshot = dir.path().join("snapshot.json");
        let executable = dir.path().join("ip");
        std::fs::write(
            &executable,
            format!("#!/usr/bin/env bash\ncat '{}'\n", snapshot.display()),
        )
        .unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755)).unwrap();
        let manager = ShellPolicyManager::with_test_binary(executable.to_string_lossy().into_owned());
        let valid = serde_json::json!({
            "priority":30000,"fwmark":256,"table":200,"dst":"default","dev":"eth0"
        });
        let desired_rules = [DesiredRule {
            priority: 30000,
            fwmark: 256,
            fwmark_mask: u32::MAX,
            table: TABLE_NSP_CN,
        }];
        let desired_routes = [DesiredRoute {
            table: TABLE_NSP_CN,
            kind: None,
            metric: None,
            dst: "default".to_owned(),
            gateway: None,
            dev: "eth0".to_owned(),
        }];
        // Known readable data and legitimate operator integers remain successful.
        let operator = serde_json::json!({"priority":100,"fwmark":257,"table":202});
        std::fs::write(
            &snapshot,
            serde_json::to_vec(&[valid.clone(), operator]).unwrap(),
        )
        .unwrap();
        assert_eq!(manager.list_nsp_rules().await.unwrap(), desired_rules);
        assert_eq!(manager.list_nsp_routes().await.unwrap(), desired_routes);
        assert_eq!(
            reconcile(&manager, &desired_rules, &desired_routes)
                .await
                .unwrap(),
            ReconcileReport::default()
        );

        let mut accepted = Vec::new();
        for field in ["priority", "pref", "fwmark", "table"] {
            for number in [
                serde_json::json!(-1),
                serde_json::json!(30000.5),
                serde_json::json!(4294967296_u64),
            ] {
                let mut invalid = serde_json::json!({
                    "priority":30001,"fwmark":257,"table":200,"dst":"default","dev":"eth0"
                });
                if field == "pref" {
                    invalid.as_object_mut().unwrap().remove("priority");
                }
                invalid[field] = number.clone();
                for rows in [
                    vec![valid.clone(), invalid.clone()],
                    vec![invalid.clone(), valid.clone()],
                ] {
                    std::fs::write(&snapshot, serde_json::to_vec(&rows).unwrap()).unwrap();
                    let rules = manager.list_nsp_rules().await;
                    if !matches!(rules, Err(PolicyError::Command(_))) {
                        accepted.push(format!("{field}={number}, rules: {rules:?}"));
                    }
                    if field == "table" {
                        let routes = manager.list_nsp_routes().await;
                        if !matches!(routes, Err(PolicyError::Command(_))) {
                            accepted.push(format!("{field}={number}, routes: {routes:?}"));
                        }
                    }
                    let result = reconcile(&manager, &desired_rules, &desired_routes).await;
                    if !matches!(result, Err(PolicyError::Command(_))) {
                        accepted.push(format!("{field}={number}, convergence: {result:?}"));
                    }
                }
            }
        }
        // An unrelated command failure must also fail the same reading/convergence.
        std::fs::write(&executable, "#!/usr/bin/env bash\nexit 13\n").unwrap();
        assert!(matches!(
            manager.list_nsp_rules().await,
            Err(PolicyError::Command(_))
        ));
        assert!(matches!(
            manager.list_nsp_routes().await,
            Err(PolicyError::Command(_))
        ));
        assert!(matches!(
            reconcile(&manager, &desired_rules, &desired_routes).await,
            Err(PolicyError::Command(_))
        ));
        assert!(
            accepted.is_empty(),
            "invalid unsigned numbers were accepted as complete live state: {accepted:#?}"
        );
    }

    #[derive(Debug, Clone, Eq, PartialEq)]
    enum MockOp {
        EnsureRtTablesFile,
        AddRule(DesiredRule),
        DelRule(DesiredRule),
        ListRules,
        AddRoute(DesiredRoute),
        DelRoute(DesiredRoute),
        ListRoutes,
    }

    #[derive(Debug, Default)]
    struct MockPolicyManager {
        ops: Mutex<Vec<MockOp>>,
        live_rules: Mutex<Vec<DesiredRule>>,
        live_routes: Mutex<Vec<DesiredRoute>>,
        rt_tables_modified: bool,
    }

    impl MockPolicyManager {
        fn with_live(rules: Vec<DesiredRule>, routes: Vec<DesiredRoute>) -> Self {
            Self {
                live_rules: Mutex::new(rules),
                live_routes: Mutex::new(routes),
                ..Self::default()
            }
        }

        fn ops(&self) -> Vec<MockOp> {
            lock(&self.ops).clone()
        }
    }

    #[async_trait]
    impl PolicyManager for MockPolicyManager {
        async fn ensure_rt_tables_file(&self) -> Result<bool, PolicyError> {
            lock(&self.ops).push(MockOp::EnsureRtTablesFile);
            Ok(self.rt_tables_modified)
        }

        async fn add_rule(&self, rule: DesiredRule) -> Result<(), PolicyError> {
            lock(&self.ops).push(MockOp::AddRule(rule));
            Ok(())
        }

        async fn del_rule(&self, rule: DesiredRule) -> Result<(), PolicyError> {
            lock(&self.ops).push(MockOp::DelRule(rule));
            Ok(())
        }

        async fn list_nsp_rules(&self) -> Result<Vec<DesiredRule>, PolicyError> {
            lock(&self.ops).push(MockOp::ListRules);
            Ok(lock(&self.live_rules).clone())
        }

        async fn add_route(&self, route: DesiredRoute) -> Result<(), PolicyError> {
            lock(&self.ops).push(MockOp::AddRoute(route));
            Ok(())
        }

        async fn del_route(&self, route: DesiredRoute) -> Result<(), PolicyError> {
            lock(&self.ops).push(MockOp::DelRoute(route));
            Ok(())
        }

        async fn list_nsp_routes(&self) -> Result<Vec<DesiredRoute>, PolicyError> {
            lock(&self.ops).push(MockOp::ListRoutes);
            Ok(lock(&self.live_routes).clone())
        }
    }

    fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex.lock().expect("mock mutex poisoned")
    }

    fn rule(priority: u32) -> DesiredRule {
        DesiredRule {
            priority,
            fwmark: 0x100,
            fwmark_mask: u32::MAX,
            table: TABLE_NSP_CN,
        }
    }

    #[test]
    fn unreachable_metric_round_trips_and_has_distinct_identity() {
        let fallback = DesiredRoute {
            table: TABLE_NSP_DEFAULT,
            kind: Some("unreachable".into()),
            dst: "default".into(),
            gateway: None,
            dev: String::new(),
            metric: Some(u32::MAX),
        };
        let parsed = parse_routes_json(
            r#"[{"table":201,"type":"unreachable","dst":"default","metric":4294967295}]"#,
        )
        .unwrap();
        assert_eq!(parsed, vec![fallback.clone()]);
        assert_eq!(
            route_args("replace", &fallback),
            strings([
                "route",
                "replace",
                "unreachable",
                "default",
                "metric",
                "4294967295",
                "table",
                "nsp_default"
            ])
        );
        let ordinary = DesiredRoute {
            table: TABLE_NSP_DEFAULT,
            ..route("default")
        };
        assert!(!desired_routes_replaces(&fallback, &[ordinary]));
    }

    fn route(dst: &str) -> DesiredRoute {
        DesiredRoute {
            table: TABLE_NSP_CN,
            kind: None,
            metric: None,
            dst: dst.to_owned(),
            gateway: None,
            dev: "eth0".to_owned(),
        }
    }

    #[tokio::test]
    async fn reconcile_adds_missing_rules() {
        let mgr = MockPolicyManager::default();
        let report = reconcile(&mgr, &[rule(30_000)], &[]).await.unwrap();
        assert_eq!(report.added_rules, 1);
        assert!(mgr.ops().contains(&MockOp::AddRule(rule(30_000))));
    }

    #[tokio::test]
    async fn reconcile_removes_stale_rules() {
        let mgr = MockPolicyManager::with_live(vec![rule(30_000)], vec![]);
        let report = reconcile(&mgr, &[], &[]).await.unwrap();
        assert_eq!(report.removed_rules, 1);
        assert!(mgr.ops().contains(&MockOp::DelRule(rule(30_000))));
    }

    #[tokio::test]
    async fn reconcile_keeps_matching_rules() {
        let mgr = MockPolicyManager::with_live(vec![rule(30_000)], vec![]);
        let report = reconcile(&mgr, &[rule(30_000)], &[]).await.unwrap();
        assert_eq!((report.added_rules, report.removed_rules), (0, 0));
    }

    #[tokio::test]
    async fn reconcile_repairs_live_rule_with_non_full_fwmark_mask() {
        assert!(matches!(
            parse_rules_json(r#"[{"priority":30000,"fwmark":"0x100/0xff","table":"nsp_cn"}]"#),
            Err(PolicyError::Command(_))
        ));
        let live = parse_rules_json(
            r#"[{"priority":30000,"fwmark":"0x100","fwmask":"0xff","table":"nsp_cn"}]"#,
        )
        .unwrap();
        assert_eq!(live[0].fwmark_mask, 0xff);
        let desired = rule(30_000);
        let mgr = MockPolicyManager::with_live(live.clone(), vec![]);

        let report = reconcile(&mgr, &[desired], &[]).await.unwrap();

        assert_eq!((report.added_rules, report.removed_rules), (1, 1));
        let ops = mgr.ops();
        assert!(ops.contains(&MockOp::DelRule(live[0])));
        assert!(ops.contains(&MockOp::AddRule(desired)));
    }

    #[tokio::test]
    async fn reconcile_adds_missing_routes() {
        let mgr = MockPolicyManager::default();
        let report = reconcile(&mgr, &[], &[route("default")]).await.unwrap();
        assert_eq!(report.added_routes, 1);
        assert!(mgr.ops().contains(&MockOp::AddRoute(route("default"))));
    }

    #[tokio::test]
    async fn reconcile_removes_stale_routes() {
        let mgr = MockPolicyManager::with_live(vec![], vec![route("10.0.0.0/8")]);
        let report = reconcile(&mgr, &[], &[]).await.unwrap();
        assert_eq!(report.removed_routes, 1);
        assert!(mgr.ops().contains(&MockOp::DelRoute(route("10.0.0.0/8"))));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reconcile_deletes_live_no_dev_routes_from_nsp_tables() {
        use std::os::unix::fs::PermissionsExt;

        let dir_guard = tempfile::tempdir().unwrap();
        let dir = dir_guard.path();
        let ip = dir.join("ip");
        let log = dir.join("ip.log");
        let cn_routes = dir.join("cn-routes.json");
        std::fs::write(
            &cn_routes,
            r#"[{"table":200,"type":"blackhole","dst":"203.0.113.0/24"}]"#,
        )
        .unwrap();
        std::fs::write(
            &ip,
            format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> '{}'\n\
                 case \"$*\" in\n\
                 \"-j rule show\") printf '[]' ;;\n\
                 \"-j route show table all\") cat '{}' ;;\n\
                 \"route del blackhole 203.0.113.0/24 table nsp_cn\") exit 0 ;;\n\
                 *) echo \"unexpected: $*\" >&2; exit 2 ;;\n\
                 esac\n",
                log.display(),
                cn_routes.display()
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&ip).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&ip, perms).unwrap();
        let mgr = ShellPolicyManager {
            bin: ip.to_string_lossy().into_owned(),
        };

        let report = reconcile(&mgr, &[], &[]).await.unwrap();

        assert_eq!(report.removed_routes, 1);
        let log = std::fs::read_to_string(&log).unwrap();
        assert!(log.contains("route del blackhole 203.0.113.0/24 table nsp_cn"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reconcile_replaces_default_route_when_dev_or_gateway_changes() {
        use std::os::unix::fs::PermissionsExt;

        let dir_guard = tempfile::tempdir().unwrap();
        let dir = dir_guard.path();
        let ip = dir.join("ip");
        let log = dir.join("ip.log");
        let cn_routes = dir.join("cn-routes.json");
        let default_routes = dir.join("default-routes.json");
        std::fs::write(
            &cn_routes,
            r#"[{"table":"nsp_cn","dst":"198.51.100.0/24","dev":"eth9"}]"#,
        )
        .unwrap();
        std::fs::write(
            &default_routes,
            r#"[{"table":201,"dst":"default","gateway":"192.0.2.1","dev":"eth0"}]"#,
        )
        .unwrap();
        std::fs::write(
            &ip,
            format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> '{}'\n\
                 case \"$*\" in\n\
                 \"-j rule show\") printf '[]' ;;\n\
                 \"-j route show table all\") printf '['; sed 's/^\\[//;s/\\]$//' '{}'; printf ','; sed 's/^\\[//;s/\\]$//' '{}'; printf ']' ;;\n\
                 \"route replace default via 192.0.2.2 dev eth1 table nsp_default\") exit 0 ;;\n\
                 \"route del 198.51.100.0/24 dev eth9 table nsp_cn\") exit 0 ;;\n\
                 \"route add default\"*) echo \"RTNETLINK answers: File exists\" >&2; exit 17 ;;\n\
                 \"route del default\"*) echo \"unexpected stale default delete\" >&2; exit 2 ;;\n\
                 *) echo \"unexpected: $*\" >&2; exit 2 ;;\n\
                 esac\n",
                log.display(),
                cn_routes.display(),
                default_routes.display(),
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&ip).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&ip, perms).unwrap();
        let mgr = ShellPolicyManager {
            bin: ip.to_string_lossy().into_owned(),
        };
        let desired = [DesiredRoute {
            table: TABLE_NSP_DEFAULT,
            kind: None,
            metric: None,
            dst: "default".to_owned(),
            gateway: Some("192.0.2.2".parse().unwrap()),
            dev: "eth1".to_owned(),
        }];

        let report = reconcile(&mgr, &[], &desired).await.unwrap();

        assert_eq!((report.added_routes, report.removed_routes), (1, 1));
        let log = std::fs::read_to_string(&log).unwrap();
        assert!(log.contains("route replace default via 192.0.2.2 dev eth1 table nsp_default"));
        assert!(log.contains("route del 198.51.100.0/24 dev eth9 table nsp_cn"));
        assert!(!log.contains("route add default"));
        assert!(!log.contains("route del default via 192.0.2.1 dev eth0 table nsp_default"));
    }

    #[test]
    fn complete_snapshot_schema_accepts_unsigned_bounds_and_operator_values() {
        for number in [0_u32, u32::MAX] {
            for field in ["priority", "pref", "fwmark", "table"] {
                let mut row = serde_json::json!({"priority":30000,"fwmark":256,"table":200});
                if field == "pref" {
                    row.as_object_mut().unwrap().remove("priority");
                }
                row[field] = serde_json::json!(number);
                let document = serde_json::to_string(&vec![row]).unwrap();
                let rules = parse_rules_json(&document).unwrap();
                if field == "fwmark" {
                    assert_eq!(rules.len(), 1);
                    assert_eq!(rules[0].fwmark, number);
                } else {
                    assert!(rules.is_empty());
                }
                if field == "table" {
                    assert!(parse_routes_json(&document).unwrap().is_empty());
                }
            }
        }
        for mark in ["0", "4294967295", "0x0", "0xffffffff"] {
            let document =
                serde_json::json!([{"priority":30000,"fwmark":mark,"table":"nsp_cn"}]).to_string();
            let rules = parse_rules_json(&document).unwrap();
            assert_eq!(rules.len(), 1);
            assert_eq!(rules[0].fwmark, parse_u32_text(mark).unwrap());
        }
        assert!(
            parse_rules_json(r#"[{"priority":100,"fwmark":256,"table":200}]"#)
                .unwrap()
                .is_empty()
        );
        assert!(
            parse_rules_json(r#"[{"priority":30000,"fwmark":256,"table":203}]"#)
                .unwrap()
                .is_empty()
        );
        assert!(parse_routes_json(r#"[{"table":203},{"table":"operator"}]"#)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn complete_snapshot_schema_rejects_domains_before_filters_and_aliases() {
        let valid = serde_json::json!({"priority":30000,"fwmark":256,"table":200});
        for field in ["priority", "pref", "fwmark", "table"] {
            for number in [
                "-1",
                "-0.5",
                "0.5",
                "1e-1",
                "4294967296",
                "18446744073709551615",
                "1e100",
            ] {
                let mut row = serde_json::json!({"priority":100,"fwmark":256,"table":202});
                row[field] = serde_json::from_str(number).unwrap();
                for rows in [
                    vec![valid.clone(), row.clone()],
                    vec![row.clone(), valid.clone()],
                ] {
                    let document = serde_json::to_string(&rows).unwrap();
                    assert!(
                        matches!(parse_rules_json(&document), Err(PolicyError::Command(_))),
                        "field {field}, number {number}"
                    );
                    if field == "table" {
                        assert!(matches!(
                            parse_routes_json(&document),
                            Err(PolicyError::Command(_))
                        ));
                    }
                }
            }
        }
        for mark in [
            "invalid",
            "-1",
            "0.5",
            "1e3",
            "4294967296",
            "0x100000000",
            "0x100/0xff",
            "0x100/invalid",
        ] {
            let document =
                serde_json::json!([{"priority":100,"fwmark":mark,"table":"operator"}]).to_string();
            assert!(
                matches!(parse_rules_json(&document), Err(PolicyError::Command(_))),
                "mark {mark}"
            );
        }
    }

    #[test]
    fn complete_snapshot_schema_validates_all_route_fields_before_preference() {
        let valid = serde_json::json!({"table":200,"dst":"default","dev":"eth0"});
        for field in ["type", "dst", "dev", "gateway", "via"] {
            for value in [
                serde_json::json!(true),
                serde_json::json!(0),
                serde_json::json!({}),
                serde_json::json!([]),
            ] {
                let mut row = serde_json::json!({"table":"operator","gateway":"192.0.2.1"});
                row[field] = value;
                for rows in [
                    vec![valid.clone(), row.clone()],
                    vec![row.clone(), valid.clone()],
                ] {
                    assert!(
                        matches!(
                            parse_routes_json(&serde_json::to_string(&rows).unwrap()),
                            Err(PolicyError::Command(_))
                        ),
                        "field {field}"
                    );
                }
            }
        }
        for row in [
            serde_json::json!({"table":200,"gateway":"192.0.2.1","via":"invalid"}),
            serde_json::json!({"table":"operator","gateway":"invalid"}),
            serde_json::json!({"table":202,"via":"invalid"}),
        ] {
            assert!(matches!(
                parse_routes_json(&serde_json::json!([row]).to_string()),
                Err(PolicyError::Command(_))
            ));
        }
        let routes = parse_routes_json(
            r#"[{"table":200,"type":null,"dst":null,"dev":null,"gateway":null,"via":null}]"#,
        )
        .unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].dst, "default");
        assert_eq!(routes[0].dev, "");
        assert_eq!(routes[0].gateway, None);
        let routes =
            parse_routes_json(r#"[{"table":200,"gateway":null,"via":"192.0.2.1"}]"#).unwrap();
        assert_eq!(routes[0].gateway, Some("192.0.2.1".parse().unwrap()));
    }

    #[test]
    fn snapshot_scalar_types_reject_filtered_rows_without_partial_results() {
        let valid = serde_json::json!({"priority":30000,"fwmark":"0x100","table":200});
        for field in ["priority", "pref", "fwmark", "table"] {
            let mut forbidden = vec![
                serde_json::json!({}),
                serde_json::json!([]),
                serde_json::json!(true),
            ];
            if matches!(field, "priority" | "pref") {
                forbidden.push(serde_json::json!("30000"));
            }
            for value in forbidden {
                for priority in [100, 30000] {
                    for table in [200, 202] {
                        let mut row =
                            serde_json::json!({"priority":priority,"fwmark":"0x100","table":table});
                        row[field] = value.clone();
                        for rows in [
                            vec![valid.clone(), row.clone()],
                            vec![row.clone(), valid.clone()],
                        ] {
                            assert!(
                                matches!(
                                    parse_rules_json(&serde_json::to_string(&rows).unwrap()),
                                    Err(PolicyError::Command(_))
                                ),
                                "field {field}, rows {rows:?}"
                            );
                        }
                    }
                }
            }
        }
        for table in [
            serde_json::json!({}),
            serde_json::json!([]),
            serde_json::json!(false),
        ] {
            for rows in [
                vec![valid.clone(), serde_json::json!({"table":table})],
                vec![serde_json::json!({"table":table}), valid.clone()],
            ] {
                assert!(matches!(
                    parse_routes_json(&serde_json::to_string(&rows).unwrap()),
                    Err(PolicyError::Command(_))
                ));
            }
        }
    }

    #[test]
    fn snapshot_scalar_values_keep_null_missing_and_non_owned_filters() {
        let rules = parse_rules_json(
            r#"[
            {"priority":30000,"pref":30001,"fwmark":"0x100","table":"200"},
            {"pref":30001,"fwmark":257,"table":"nsp_default"},
            {"priority":null,"pref":30002,"fwmark":"0x100","table":200},
            {"pref":null,"fwmark":"0x100","table":200},
            {"fwmark":"0x100","table":200},
            {"priority":100,"fwmark":"0x100","table":200},
            {"priority":30002,"fwmark":null,"table":200},
            {"priority":30002,"table":200},
            {"priority":30002,"fwmark":"0x100","table":null},
            {"priority":30002,"fwmark":"0x100"},
            {"priority":30002,"fwmark":"0x100","table":203},
            {"priority":30002,"fwmark":"0x100","table":"unowned"}
        ]"#,
        )
        .unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].priority, 30000);
        assert_eq!(rules[1].priority, 30001);
        assert_eq!(rules[1].fwmark, 257);
        assert_eq!(rules[1].table, TABLE_NSP_DEFAULT);
        let routes = parse_routes_json(r#"[{"table":200},{"table":"nsp_default"},{},{"table":null},{"table":203},{"table":"unowned"}]"#).unwrap();
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].table, TABLE_NSP_CN);
        assert_eq!(routes[1].table, TABLE_NSP_DEFAULT);
    }

    #[test]
    fn rule_snapshot_preserves_filters_and_reads_only_top_level_fields() {
        let rules = parse_rules_json(
            r#"[
                {"priority":29999,"fwmark":"0x100","table":200},
                {"priority":30100,"fwmark":"0x100","table":200},
                {"priority":30000,"fwmark":256,"table":200},
                {"pref":30001,"fwmark":"0x101","table":"nsp_default"},
                {"priority":null,"pref":30002,"fwmark":"0x100","table":200},
                {"priority":30004,"fwmark":"0x100","table":203},
                {"metadata":{"priority":30005,"fwmark":"0x100","table":200}}
            ]"#,
        )
        .unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].priority, 30000);
        assert_eq!(rules[0].fwmark, 256);
        assert_eq!(rules[0].fwmark_mask, u32::MAX);
        assert_eq!(rules[0].table, TABLE_NSP_CN);
        assert_eq!(rules[1].priority, 30001);
        assert_eq!(rules[1].fwmark, 257);
        assert_eq!(rules[1].fwmark_mask, u32::MAX);
        assert_eq!(rules[1].table, TABLE_NSP_DEFAULT);
        assert!(parse_rules_json("[]").unwrap().is_empty());
    }

    #[test]
    fn route_snapshot_decodes_strings_and_ignores_nested_ownership_fields() {
        let routes = parse_routes_json(
            r#"[
                {"metadata":{"table":200,"dst":"unowned"},"dst":"default","dev":"operator0"},
                {"table":200,"metadata":{"dst":"unowned","dev":"operator0"},"dst":"198.51.100.0/24","dev":"eth\u0039","type":"unicast","via":"192.0.2.1"}
            ]"#,
        )
        .unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].dst, "198.51.100.0/24");
        assert_eq!(routes[0].dev, "eth9");
        assert_eq!(routes[0].gateway, Some("192.0.2.1".parse().unwrap()));
        assert_eq!(routes[0].kind, None);
        for output in [
            r#"[{"table":200,"dst":false}]"#,
            r#"[{"table":200,"dev":{}}]"#,
            r#"[{"table":200,"dst":"bad\q"}]"#,
            r#"[{"table":202,"metadata":{"values":[1,]}}]"#,
        ] {
            assert!(matches!(
                parse_routes_json(output),
                Err(PolicyError::Command(_))
            ));
        }
    }

    #[test]
    fn rule_snapshot_rejects_malformed_document_without_partial_acceptance() {
        for output in [
            "garbage",
            "{}",
            "[null]",
            "[broken]",
            "[{},]",
            "[{}{}]",
            r#"[{"priority":30000,"fwmark":"0x100","table":200},{"priority":100,"metadata":{"values":[1,]}}]"#,
        ] {
            assert!(matches!(
                parse_rules_json(output),
                Err(PolicyError::Command(_))
            ));
        }
    }

    #[test]
    fn rule_snapshot_rejects_invalid_objects_before_priority_and_table_filtering() {
        let mut accepted = Vec::new();
        for (priority, table) in [(30000, 200), (100, 200), (30000, 202)] {
            for row in [
                format!(r#"[{{"priority":{priority},"table":{table},"fwmark":"0x100",}}]"#),
                format!(r#"[{{"priority":{priority},"table":{table},"fwmark":"0x100" garbage}}]"#),
                format!(
                    r#"[{{"priority":{priority},"table":{table},"metadata":{{"nested":true,}}}}]"#
                ),
            ] {
                if !matches!(parse_rules_json(&row), Err(PolicyError::Command(_))) {
                    accepted.push(row);
                }
            }
        }
        assert!(accepted.is_empty(), "accepted invalid rows: {accepted:?}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn snapshot_shell_rejects_invalid_utf8_before_filtering() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("ip");
        let output = dir.path().join("snapshot.json");
        std::fs::write(&bin, format!("#!/bin/sh\ncat '{}'\n", output.display())).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let manager = ShellPolicyManager::with_test_binary(bin.to_string_lossy().into_owned());
        let mut accepted = Vec::new();
        for table in [200, 202] {
            let mut row =
                format!(r#"[{{"priority":30000,"fwmark":"0x100","table":{table},"dst":"invalid"#)
                    .into_bytes();
            row.push(0xff);
            row.extend_from_slice(b"\"}]");
            std::fs::write(&output, row).unwrap();
            if !matches!(
                manager.list_nsp_routes().await,
                Err(PolicyError::Command(_))
            ) {
                accepted.push(("routes", table));
            }
            if !matches!(manager.list_nsp_rules().await, Err(PolicyError::Command(_))) {
                accepted.push(("rules", table));
            }
        }
        assert!(
            accepted.is_empty(),
            "accepted invalid UTF-8 rows: {accepted:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rule_snapshot_shell_rejects_invalid_objects_before_filtering() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("ip");
        let output = dir.path().join("rules.json");
        std::fs::write(&bin, format!("#!/bin/sh\ncat '{}'\n", output.display())).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let manager = ShellPolicyManager::with_test_binary(bin.to_string_lossy().into_owned());
        let mut accepted = Vec::new();
        for (priority, table) in [(30000, 200), (100, 200), (30000, 202)] {
            let row = format!(r#"[{{"priority":{priority},"table":{table},"fwmark":"0x100",}}]"#);
            std::fs::write(&output, &row).unwrap();
            if !matches!(manager.list_nsp_rules().await, Err(PolicyError::Command(_))) {
                accepted.push(row);
            }
        }
        assert!(accepted.is_empty(), "accepted invalid rows: {accepted:?}");
    }

    #[test]
    fn route_snapshot_filters_named_and_numeric_tables_without_operator_routes() {
        let routes = parse_routes_json(
            r#"[
            {"dst":"default","dev":"eth0"},
            {"table":"local","dst":"127.0.0.1","dev":"lo"},
            {"table":202,"dst":"default","dev":"operator0"},
            {"table":200,"dst":"203.0.113.0/24","dev":"eth1"},
            {"table":"nsp_default","dst":"default","dev":"eth2"},
            {"table":"201","type":"blackhole","dst":"198.51.100.0/24"},
            {"table":"nsp_cn","dst":"192.0.2.0/24","dev":"eth3"}
        ]"#,
        )
        .unwrap();
        assert_eq!(routes.len(), 4);
        assert_eq!(routes[0].table, TABLE_NSP_CN);
        assert_eq!(routes[1].table, TABLE_NSP_DEFAULT);
        assert_eq!(routes[2].kind.as_deref(), Some("blackhole"));
        assert_eq!(routes[3].table, TABLE_NSP_CN);
        assert!(parse_routes_json("[]").unwrap().is_empty());
    }

    #[test]
    fn route_snapshot_rejects_malformed_output_and_gateway() {
        for output in [
            "garbage",
            "{}",
            "[{",
            "[null]",
            "[broken]",
            "[{},]",
            "[{}{}]",
            r#"[{"table":200,"gateway":"not-an-address"}]"#,
            r#"[{"table":200,"dst":"default"},{"table":202,"dst":"default",}]"#,
        ] {
            assert!(
                matches!(parse_routes_json(output), Err(PolicyError::Command(_))),
                "accepted {output}"
            );
        }
    }

    #[test]
    fn route_snapshot_rejects_invalid_object_syntax_before_table_filtering() {
        let mut accepted = Vec::new();
        for table in [200, 202] {
            for row in [
                format!(r#"[{{"table":{table},"dst":"198.51.100.0/24",}}]"#),
                format!(r#"[{{"table":{table},"dst":"198.51.100.0/24" garbage}}]"#),
                format!(r#"[{{"table":{table},"metadata":{{"nested":true,}}}}]"#),
            ] {
                if !matches!(parse_routes_json(&row), Err(PolicyError::Command(_))) {
                    accepted.push(row);
                }
            }
        }
        assert!(accepted.is_empty(), "accepted invalid rows: {accepted:?}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn route_snapshot_shell_rejects_invalid_object_syntax_before_filtering() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("ip");
        let output = dir.path().join("routes.json");
        std::fs::write(&bin, format!("#!/bin/sh\ncat '{}'\n", output.display())).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let manager = ShellPolicyManager::with_test_binary(bin.to_string_lossy().into_owned());
        let mut accepted = Vec::new();
        for table in [200, 202] {
            for row in [
                format!(r#"[{{"table":{table},"dst":"198.51.100.0/24",}}]"#),
                format!(r#"[{{"table":{table},"dst":"198.51.100.0/24" garbage}}]"#),
            ] {
                std::fs::write(&output, &row).unwrap();
                if !matches!(
                    manager.list_nsp_routes().await,
                    Err(PolicyError::Command(_))
                ) {
                    accepted.push(row);
                }
            }
        }
        assert!(accepted.is_empty(), "accepted invalid rows: {accepted:?}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn route_snapshot_preserves_command_and_missing_binary_errors() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("ip");
        std::fs::write(
            &bin,
            "#!/bin/sh\nprintf 'permission denied\\n' >&2\nexit 2\n",
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let manager = ShellPolicyManager::with_test_binary(bin.to_string_lossy().into_owned());
        assert!(
            matches!(manager.list_nsp_routes().await, Err(PolicyError::Command(detail)) if detail.contains("permission denied"))
        );
        let missing = ShellPolicyManager::with_test_binary(
            dir.path().join("missing").to_string_lossy().into_owned(),
        );
        assert!(matches!(
            missing.list_nsp_routes().await,
            Err(PolicyError::NotInstalled)
        ));
    }

    #[tokio::test]
    async fn reconcile_keeps_matching_routes() {
        let mgr = MockPolicyManager::with_live(vec![], vec![route("default")]);
        let report = reconcile(&mgr, &[], &[route("default")]).await.unwrap();
        assert_eq!((report.added_routes, report.removed_routes), (0, 0));
    }

    #[tokio::test]
    async fn reconcile_combines_rule_and_route_diffs_in_one_pass() {
        let stale_rule = DesiredRule {
            priority: 30_002,
            fwmark: 0x102,
            fwmark_mask: u32::MAX,
            table: TABLE_NSP_CN,
        };
        let desired_default_route = DesiredRoute {
            table: TABLE_NSP_DEFAULT,
            dev: "eth1".to_owned(),
            ..route("default")
        };
        let stale_route = DesiredRoute {
            table: TABLE_NSP_DEFAULT,
            kind: None,
            metric: None,
            dst: "198.51.100.0/24".to_owned(),
            dev: "eth1".to_owned(),
            gateway: None,
        };
        let mgr = MockPolicyManager::with_live(
            vec![rule(30_000), stale_rule],
            vec![route("default"), stale_route.clone()],
        );

        let report = reconcile(
            &mgr,
            &[rule(30_000), rule(30_001)],
            &[route("default"), desired_default_route.clone()],
        )
        .await
        .unwrap();

        assert_eq!(
            report,
            ReconcileReport {
                added_rules: 1,
                removed_rules: 1,
                added_routes: 1,
                removed_routes: 1,
            }
        );
        let ops = mgr.ops();
        assert!(ops.contains(&MockOp::AddRule(rule(30_001))));
        assert!(ops.contains(&MockOp::DelRule(stale_rule)));
        assert!(ops.contains(&MockOp::AddRoute(desired_default_route)));
        assert!(ops.contains(&MockOp::DelRoute(stale_route)));
    }

    #[tokio::test]
    #[ignore = "route reconciliation currently compares default dst strings without normalization"]
    async fn reconcile_normalises_default_route_dst() {
        let live = DesiredRoute {
            dst: "0.0.0.0/0".to_owned(),
            ..route("default")
        };
        let mgr = MockPolicyManager::with_live(vec![], vec![live]);

        let report = reconcile(&mgr, &[], &[route("default")]).await.unwrap();

        assert_eq!((report.added_routes, report.removed_routes), (0, 0));
    }

    #[tokio::test]
    async fn reconcile_rejects_out_of_band_priority() {
        let mgr = MockPolicyManager::default();
        let err = reconcile(&mgr, &[rule(29_999)], &[]).await.unwrap_err();
        assert!(matches!(err, PolicyError::RulePriorityOutOfBand(29_999)));
        assert!(mgr.ops().is_empty());
    }

    #[tokio::test]
    async fn reconcile_rejects_unknown_table() {
        let mgr = MockPolicyManager::default();
        let desired = [DesiredRoute {
            table: "foo",
            ..route("default")
        }];
        let err = reconcile(&mgr, &[], &desired).await.unwrap_err();
        assert!(matches!(err, PolicyError::UnknownTable(table) if table == "foo"));
        assert!(mgr.ops().is_empty());
    }

    #[test]
    fn rt_tables_test_paths_are_independently_allocated() {
        let paths = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        (0..10000)
                            .map(|_| temp_rt_tables_path())
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            workers
                .into_iter()
                .flat_map(|worker| worker.join().unwrap())
                .collect::<Vec<_>>()
        });
        let unique: std::collections::HashSet<_> = paths.iter().map(|(_, path)| path).collect();
        assert_eq!(
            unique.len(),
            paths.len(),
            "concurrent temporary file paths collided"
        );
    }

    #[tokio::test]
    async fn ensure_rt_tables_file_idempotent() {
        let (_dir, path) = temp_rt_tables_path();
        fs::write(&path, RT_TABLES_CONTENT).await.unwrap();
        let modified = ensure_rt_tables_file_at(&path).await.unwrap();
        fs::remove_file(&path).await.unwrap();
        assert!(!modified);
    }

    #[tokio::test]
    async fn ensure_rt_tables_file_writes_when_content_differs() {
        let (_dir, path) = temp_rt_tables_path();
        fs::write(&path, "1 local\n").await.unwrap();

        let modified = ensure_rt_tables_file_at(&path).await.unwrap();
        let content = fs::read_to_string(&path).await.unwrap();
        fs::remove_file(&path).await.unwrap();

        assert!(modified);
        assert_eq!(content, RT_TABLES_CONTENT);
    }

    #[tokio::test]
    async fn ensure_rt_tables_file_creates_missing_parent_dir() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing/rt_tables.d/nsp.conf");

        let modified = ensure_rt_tables_file_at(&path).await.unwrap();
        let content = fs::read_to_string(&path).await.unwrap();

        assert!(modified);
        assert_eq!(content, RT_TABLES_CONTENT);
    }

    fn temp_rt_tables_path() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nsp.conf");
        (dir, path)
    }
}
