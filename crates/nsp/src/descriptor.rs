//! Public service description sent to the control center.

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use nsp_core::config::ProxyConfig;
use nsp_ss_driver::SsDriver;
use nsp_wg_driver::WgDriver;
use serde_json::{json, Map, Value};

pub async fn build(
    config: &ProxyConfig,
    ss: Option<&SsDriver>,
    wg: Option<&WgDriver>,
    quic_pin: Option<&str>,
) -> Result<Value> {
    let host = config
        .http
        .domain
        .clone()
        .unwrap_or_else(|| config.http.listen.ip().to_string());
    if host.is_empty() || host == "0.0.0.0" || host == "::" {
        return Err(anyhow!(
            "set http.domain to the node's public host before enrollment"
        ));
    }
    let mut service = Map::new();
    service.insert("public_host".into(), json!(host));
    let mut capabilities = Vec::new();
    if config.shadowsocks.enabled {
        let ss = ss.ok_or_else(|| anyhow!("Shadowsocks is enabled without a driver"))?;
        let key = ss
            .ensure_server_psk()
            .await
            .context("load SS identity key")?;
        service.insert("ss_shared_port".into(), json!(config.shadowsocks.port));
        service.insert(
            "ss_dedicated_port_start".into(),
            json!(config.shadowsocks.port_range.low),
        );
        service.insert(
            "ss_dedicated_port_end".into(),
            json!(config.shadowsocks.port_range.high),
        );
        service.insert("ss_identity_key".into(), json!(STANDARD.encode(key)));
        capabilities.push("ss");
    }
    if config.wireguard.enabled {
        let wg = wg.ok_or_else(|| anyhow!("WireGuard is enabled without a driver"))?;
        let status = wg.status_view().await.context("load WG server identity")?;
        service.insert("wg_port".into(), json!(config.wireguard.port));
        service.insert("wg_public_key".into(), json!(status.server_public_key));
        let mut reserved = Vec::new();
        if let Some(subnet) = wg.subnet().await {
            reserved.push(reserved_address(&subnet.to_string())?);
            if let Some(dns_secondary) = wg.current_dns_secondary().await {
                let address = dns_secondary.to_string();
                if subnet.contains(dns_secondary) && !reserved.contains(&address) {
                    reserved.push(address);
                }
            }
        }
        service.insert("wg_reserved_addresses".into(), json!(reserved));
        capabilities.push("wg");
    }
    if config.proxy.enabled {
        service.insert("socks5_port".into(), json!(config.proxy.socks5_port));
        service.insert("http_connect_port".into(), json!(config.proxy.http_port));
        capabilities.extend(["socks5", "http_connect"]);
    }
    if config.obfuscation.enabled {
        let pin = quic_pin.ok_or_else(|| anyhow!("QUIC requires a certificate pin"))?;
        service.insert("quic_port".into(), json!(config.obfuscation.listen.port()));
        service.insert("quic_cert_pin".into(), json!(pin));
        service.insert(
            "quic_profile".into(),
            json!({"alpn": "nspwg/1", "server_name": host}),
        );
        capabilities.push("quic");
    }
    capabilities.sort_unstable();
    service.insert("capabilities".into(), json!(capabilities));
    Ok(Value::Object(service))
}

/// Refresh business policy and node-local endpoint overrides for every status.
pub async fn refresh(
    pool: &nsp_db::Pool,
    config: &ProxyConfig,
    ss: Option<&SsDriver>,
    wg: Option<&WgDriver>,
    quic_pin: Option<&str>,
) -> Result<Value> {
    let mut effective = config.clone();
    if let Some(policy) = nsp_db::SettingsRepo::new(pool)
        .effective_managed_policy()
        .await?
    {
        effective = crate::managed_policy::merge(&effective, &policy)
            .map_err(|code| anyhow!(code.as_str()))?;
    }
    let host = nsp_db::SettingsRepo::new(pool).get().await?;
    effective.shadowsocks.port = u16::try_from(host.ss_listen_port)?;
    effective.wireguard.port = u16::try_from(host.wg_listen_port)?;
    build(&effective, ss, wg, quic_pin).await
}

fn reserved_address(subnet: &str) -> Result<String> {
    let (network, prefix) = subnet
        .split_once('/')
        .ok_or_else(|| anyhow!("WG subnet requires CIDR notation"))?;
    let addr: std::net::Ipv4Addr = network.parse().context("parse WG subnet address")?;
    let prefix: u32 = prefix.parse().context("parse WG subnet prefix")?;
    if prefix > 30 {
        return Err(anyhow!("WG subnet has no reserved service address"));
    }
    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
    Ok(std::net::Ipv4Addr::from((u32::from(addr) & mask) + 1).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nsp_core::crypto::MasterKey;
    use nsp_ss_driver::SsDriverConfig;
    use std::sync::Arc;

    #[tokio::test]
    async fn descriptor_advertises_live_dns_secondary_reservation() {
        use nsp_core::driver::Driver;
        use nsp_wg_driver::WgConfig;

        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("node.sqlite")).await.unwrap();
        let mut config = ProxyConfig::default();
        config.http.domain = Some("node.example.invalid".into());
        config.wireguard.enabled = true;
        config.wireguard.subnet = "10.66.66.0/24".into();
        let wg = WgDriver::new(
            WgConfig::from_core(&config.wireguard, config.http.domain.clone()).unwrap(),
            pool,
            Arc::new(MasterKey::generate()),
            None,
        );
        wg.spawn().await.unwrap();
        let dns_address = "10.66.66.2".parse().unwrap();
        wg.reserve_dns_secondary(dns_address).await.unwrap();
        assert_eq!(wg.current_dns_secondary().await, Some(dns_address));

        let descriptor = build(&config, None, Some(&wg), None).await.unwrap();
        assert_eq!(
            descriptor["wg_reserved_addresses"],
            json!(["10.66.66.1", "10.66.66.2"])
        );
    }

    #[test]
    fn descriptor_reserved_address_comes_from_subnet() {
        assert_eq!(reserved_address("10.255.4.0/24").unwrap(), "10.255.4.1");
    }

    #[tokio::test]
    async fn descriptor_uses_effective_host_and_never_serializes_private_key_paths() {
        let mut config = ProxyConfig::default();
        config.http.domain = Some("node.example.invalid".into());
        config.tls.key_path = Some("/private/do-not-send.pem".into());
        let value = build(&config, None, None, None).await.unwrap();
        assert_eq!(value["public_host"], "node.example.invalid");
        assert_eq!(value["capabilities"], json!([]));
        assert!(!value.to_string().contains("/private/do-not-send.pem"));
    }

    #[tokio::test]
    async fn descriptor_uses_node_generated_ss_identity_and_effective_ports() {
        let dir = tempfile::tempdir().unwrap();
        let pool = nsp_db::open(&dir.path().join("node.sqlite")).await.unwrap();
        let master = Arc::new(MasterKey::generate());
        let mut config = ProxyConfig::default();
        config.http.domain = Some("node.example.invalid".into());
        config.shadowsocks.enabled = true;
        config.shadowsocks.port = 4500;
        let ss = SsDriver::new(
            SsDriverConfig::new(
                "127.0.0.1".parse().unwrap(),
                4500,
                "node.example.invalid".into(),
                1,
            ),
            pool,
            master,
        );
        let descriptor = build(&config, Some(&ss), None, None).await.unwrap();
        assert_eq!(descriptor["ss_shared_port"], 4500);
        assert_eq!(
            descriptor["ss_dedicated_port_start"],
            config.shadowsocks.port_range.low
        );
        assert_eq!(
            descriptor["ss_dedicated_port_end"],
            config.shadowsocks.port_range.high
        );
        let key = STANDARD
            .decode(descriptor["ss_identity_key"].as_str().unwrap())
            .unwrap();
        assert_eq!(key.len(), 16);
        assert_eq!(descriptor["capabilities"], json!(["ss"]));
    }
}
