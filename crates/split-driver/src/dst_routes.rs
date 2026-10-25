//! Batch-managed destination routes, deliberately outside policy reconciliation.

use std::{net::IpAddr, path::Path, process::Stdio};

use async_trait::async_trait;
use ipnetwork::Ipv4Network;
use tokio::{io::AsyncWriteExt, process::Command};

use crate::policy::{spawn_with_retry, PolicyError, TABLE_ID_NSP_CN_DST};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DstRoutes {
    pub cidrs: Vec<Ipv4Network>,
    pub dev: String,
    pub gateway: Option<IpAddr>,
}

#[async_trait]
pub(super) trait DstRouteManager: Send + Sync {
    async fn rebuild(&self, routes: Option<&DstRoutes>) -> Result<(), PolicyError>;
}

pub(super) struct ShellDstRouteManager {
    bin: String,
    #[cfg(test)]
    namespace: Option<String>,
}

impl ShellDstRouteManager {
    pub fn new() -> Self {
        Self {
            bin: if Path::new("/sbin/ip").exists() {
                "/sbin/ip"
            } else {
                "ip"
            }
            .into(),
            #[cfg(test)]
            namespace: None,
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(&self.bin);
        #[cfg(test)]
        if let Some(namespace) = &self.namespace {
            command.args(["-n", namespace]);
        }
        command.kill_on_drop(true);
        command
    }

    async fn has_routes(&self) -> Result<bool, PolicyError> {
        // Dump all tables: a filtered dump fails when the FIB has not been created yet.
        let mut command = self.command();
        command
            .args(["-j", "route", "show", "table", "all"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = spawn_with_retry(&mut command)
            .await?
            .wait_with_output()
            .await?;
        if !output.status.success() {
            return Err(PolicyError::Command(format!(
                "ip route snapshot failed with {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        let rows: Vec<serde_json::Map<String, serde_json::Value>> =
            serde_json::from_slice(&output.stdout)
                .map_err(|err| PolicyError::Command(err.to_string()))?;
        Ok(rows.iter().any(|row| {
            row.get("table").is_some_and(|table| {
                table.as_u64() == Some(u64::from(TABLE_ID_NSP_CN_DST))
                    || table.as_str().is_some_and(|table| {
                        table == crate::policy::TABLE_NSP_CN_DST
                            || table.parse::<u32>().ok() == Some(TABLE_ID_NSP_CN_DST)
                    })
            })
        }))
    }
}

#[async_trait]
impl DstRouteManager for ShellDstRouteManager {
    async fn rebuild(&self, routes: Option<&DstRoutes>) -> Result<(), PolicyError> {
        let batch = batch_text(routes, self.has_routes().await?)?;
        if batch.is_empty() {
            return Ok(());
        }
        let mut command = self.command();
        command
            .args(["-batch", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = spawn_with_retry(&mut command).await?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| std::io::Error::other("ip batch stdin missing"))?;
        let (_, output) = tokio::try_join!(
            async {
                stdin.write_all(batch.as_bytes()).await?;
                stdin.shutdown().await?;
                drop(stdin);
                Ok::<_, std::io::Error>(())
            },
            child.wait_with_output()
        )?;
        if !output.status.success() {
            return Err(PolicyError::Command(format!(
                "ip -batch failed with {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(())
    }
}

fn batch_text(routes: Option<&DstRoutes>, flush: bool) -> Result<String, PolicyError> {
    let mut text = if flush {
        format!("route flush table {TABLE_ID_NSP_CN_DST}\n")
    } else {
        String::new()
    };
    if let Some(routes) = routes {
        if routes.dev.is_empty()
            || routes
                .dev
                .chars()
                .any(|c| c.is_whitespace() || ['\'', '"', '\\', '#'].contains(&c))
            || routes.gateway.is_some_and(|ip| ip.is_ipv6())
        {
            return Err(PolicyError::Command(
                "invalid IPv4 destination route interface or gateway".into(),
            ));
        }
        for cidr in &routes.cidrs {
            let gateway = routes
                .gateway
                .map(|ip| format!(" via {ip}"))
                .unwrap_or_default();
            text.push_str(&format!(
                "route add {}/{}{} dev {} table {TABLE_ID_NSP_CN_DST}\n",
                cidr.network(),
                cidr.prefix(),
                gateway,
                routes.dev
            ));
        }
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_routes_with_and_without_gateway() {
        let mut routes = DstRoutes {
            cidrs: vec!["1.0.1.0/24".parse().unwrap(), "2.0.0.0/8".parse().unwrap()],
            dev: "cn0".into(),
            gateway: None,
        };
        assert_eq!(batch_text(Some(&routes), true).unwrap(),
            "route flush table 202\nroute add 1.0.1.0/24 dev cn0 table 202\nroute add 2.0.0.0/8 dev cn0 table 202\n");
        routes.gateway = Some("192.0.2.1".parse().unwrap());
        assert_eq!(batch_text(Some(&routes), true).unwrap(),
            "route flush table 202\nroute add 1.0.1.0/24 via 192.0.2.1 dev cn0 table 202\nroute add 2.0.0.0/8 via 192.0.2.1 dev cn0 table 202\n");
        assert_eq!(batch_text(None, true).unwrap(), "route flush table 202\n");
    }

    #[test]
    fn batch_rejects_interface_injection() {
        let routes = DstRoutes {
            cidrs: vec!["1.0.1.0/24".parse().unwrap()],
            dev: "cn0\nroute flush table main".into(),
            gateway: None,
        };
        assert!(batch_text(Some(&routes), true).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shell_batch_handles_cold_tables_and_propagates_failures() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("ip");
        let snapshot = dir.path().join("routes.json");
        let batch = dir.path().join("batch");
        std::fs::write(&snapshot, "[]").unwrap();
        std::fs::write(&bin, format!(
            "#!/usr/bin/env bash\ncase \"$*\" in\n'-j route show table all') cat '{}' ;;\n'-batch -') cat > '{}'; if [[ $(< '{}') == 'route flush'* ]] && test \"$(cat '{}')\" = '[]'; then exit 1; fi ;;\n*) exit 2 ;;\nesac\n",
            snapshot.display(), batch.display(), batch.display(), snapshot.display()
        )).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let manager = ShellDstRouteManager {
            bin: bin.to_string_lossy().into_owned(),
            namespace: None,
        };
        let routes = DstRoutes {
            cidrs: vec!["1.0.1.0/24".parse().unwrap()],
            dev: "cn0".into(),
            gateway: None,
        };
        manager.rebuild(Some(&routes)).await.unwrap();
        assert_eq!(
            std::fs::read_to_string(&batch).unwrap(),
            "route add 1.0.1.0/24 dev cn0 table 202\n"
        );
        std::fs::write(
            &snapshot,
            r#"[{"table":202,"dst":"1.0.1.0/24","dev":"cn0"}]"#,
        )
        .unwrap();
        manager.rebuild(None).await.unwrap();
        assert_eq!(
            std::fs::read_to_string(&batch).unwrap(),
            "route flush table 202\n"
        );
        std::fs::write(&snapshot, "invalid").unwrap();
        assert!(manager.rebuild(None).await.is_err());
        std::fs::write(&bin, "#!/usr/bin/env bash\nexit 1\n").unwrap();
        assert!(manager.rebuild(Some(&routes)).await.is_err());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires CAP_NET_ADMIN and network namespace support"]
    async fn relay_mark_routes_cn_and_default_destinations() {
        use std::process::Command as StdCommand;
        let caps = std::fs::read_to_string("/proc/self/status").unwrap();
        let caps = caps
            .lines()
            .find_map(|line| line.strip_prefix("CapEff:\t"))
            .unwrap();
        assert_ne!(u64::from_str_radix(caps, 16).unwrap() & (1 << 12), 0);

        struct Namespace(String);
        impl Drop for Namespace {
            fn drop(&mut self) {
                let _ = StdCommand::new("ip")
                    .args(["netns", "del", &self.0])
                    .status();
            }
        }
        let name = format!("nsp-udp-test-{}", std::process::id());
        assert!(StdCommand::new("ip")
            .args(["netns", "add", &name])
            .status()
            .unwrap()
            .success());
        let ns = Namespace(name);
        let ip = |args: &[&str]| {
            let output = StdCommand::new("ip")
                .args(["-n", &ns.0])
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap()
        };
        for dev in ["cn0", "default0"] {
            ip(&["link", "add", dev, "type", "dummy"]);
            ip(&["link", "set", dev, "up"]);
        }
        ip(&["address", "add", "192.0.2.2/24", "dev", "cn0"]);
        ip(&["address", "add", "198.51.100.2/24", "dev", "default0"]);
        let routes = DstRoutes {
            cidrs: vec!["1.0.1.0/24".parse().unwrap()],
            dev: "cn0".into(),
            gateway: Some("192.0.2.1".parse().unwrap()),
        };
        let manager = ShellDstRouteManager {
            bin: "ip".into(),
            namespace: Some(ns.0.clone()),
        };
        manager.rebuild(Some(&routes)).await.unwrap();
        ip(&["route", "add", "default", "dev", "default0", "table", "201"]);
        ip(&[
            "rule", "add", "fwmark", "0x102", "table", "202", "priority", "30002",
        ]);
        ip(&[
            "rule", "add", "fwmark", "0x102", "table", "201", "priority", "30003",
        ]);
        assert!(ip(&["route", "get", "1.0.1.1", "mark", "0x102"]).contains("dev cn0"));
        assert!(ip(&["route", "get", "8.8.8.8", "mark", "0x102"]).contains("dev default0"));
    }
}
