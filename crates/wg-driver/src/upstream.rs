//! An owned single-peer WireGuard client. Split routing owns all routes.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use defguard_wireguard_rs::{
    host::Host, key::Key, net::IpAddrMask, peer::Peer, InterfaceConfiguration, Kernel, WGApi,
    WireguardInterfaceApi,
};
use nsp_core::config::UpstreamConfig;
use nsplane::{AllowedIp, Peer as UserspacePeer};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    str::FromStr,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::sync::Mutex;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::backend::kernel::{blocking, ip_addr_add, ip_link_set_up};
use crate::backend::userspace::{endpoint_path, open_data_plane, Device};
use crate::backend::{BackendKind, KernelBackend, WgBackend};

#[derive(Debug, thiserror::Error)]
pub enum UpstreamError {
    #[error("upstream configuration: {0}")]
    Config(String),
    #[error("upstream operation: {0}")]
    Operation(String),
}

type Result<T> = std::result::Result<T, UpstreamError>;

fn operation(error: impl std::fmt::Display) -> UpstreamError {
    UpstreamError::Operation(error.to_string())
}

/// Link state and the configured peer's current counters.
#[derive(Debug, Clone, Default)]
pub struct UpstreamStatus {
    pub up: bool,
    pub last_handshake: Option<Duration>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub endpoint: Option<SocketAddr>,
}

impl UpstreamStatus {
    /// The tunnel carries traffic: the link is up and the peer completed a
    /// handshake within the last 180 s (WireGuard rekeys every 120 s).
    pub fn healthy(&self) -> bool {
        self.up
            && self
                .last_handshake
                .is_some_and(|age| age < Duration::from_secs(180))
    }
}

#[derive(Default)]
struct State {
    device: Option<Device>,
    routes_dirty: bool,
    stopped: bool,
}

/// Serializes ensure, status and shutdown without DB or server-driver state.
pub struct UpstreamTunnel {
    config: UpstreamConfig,
    state: Arc<Mutex<State>>,
}

impl UpstreamTunnel {
    pub fn new(config: UpstreamConfig) -> Result<Self> {
        config.validate().map_err(UpstreamError::Config)?;
        Ok(Self {
            config,
            state: Arc::new(Mutex::new(State::default())),
        })
    }

    pub fn interface(&self) -> &str {
        &self.config.interface
    }

    /// Returns true when the link was created since the last successful ensure.
    pub async fn ensure(&self) -> Result<bool> {
        let mut state = self.state.clone().lock_owned().await;
        if state.stopped {
            return Err(operation("tunnel is shut down"));
        }
        let link = link_state(self.interface()).await?;
        let requested = BackendKind::parse(&self.config.backend).map_err(operation)?;
        let kernel = match requested {
            BackendKind::Kernel => true,
            BackendKind::Userspace => false,
            BackendKind::Auto => match &link {
                Some(link) => link.kind == "wireguard",
                None => state.device.is_none() && KernelBackend::new().availability().available,
            },
        };
        if let Some(link) = &link {
            let expected = if kernel { "wireguard" } else { "tun" };
            if link.kind != expected {
                return Err(operation(format!(
                    "{} is not a {expected} link",
                    self.interface()
                )));
            }
        }
        state.routes_dirty |= link.is_none();
        if kernel {
            let cfg = build_interface_config(&self.config)?;
            let exists = link.is_some();
            // Keep the lifecycle lock inside the blocking operation even if its caller is aborted.
            state = blocking(move || -> Result<_> {
                let mut api = WGApi::<Kernel>::new(cfg.name.clone()).map_err(operation)?;
                let live = if exists {
                    Some(api.read_interface_data().map_err(operation)?)
                } else {
                    None
                };
                match changes(live.as_ref(), &cfg) {
                    Change::Create => {
                        api.create_interface().map_err(operation)?;
                        api.configure_interface(&cfg).map_err(operation)?;
                    }
                    Change::Interface => api.configure_interface(&cfg).map_err(operation)?,
                    Change::Peer | Change::Nothing => {
                        let live = live
                            .as_ref()
                            .ok_or_else(|| operation("missing live interface"))?;
                        if live.fwmark.unwrap_or(0) != 0 {
                            return Err(operation(
                                "existing upstream interface must have fwmark 0",
                            ));
                        }
                        let desired = &cfg.peers[0];
                        for key in live.peers.keys().filter(|key| **key != desired.public_key) {
                            api.remove_peer(key).map_err(operation)?;
                        }
                        if !live
                            .peers
                            .get(&desired.public_key)
                            .is_some_and(|peer| peer_matches(peer, desired))
                        {
                            api.configure_peer(desired).map_err(operation)?;
                        }
                    }
                }
                Ok(state)
            })
            .await?;
        } else {
            if link.is_none() {
                if let Some(device) = state.device.take() {
                    device.stop().await;
                }
            }
            let peer = userspace_peer(&self.config)?;
            if let Some(device) = state.device.as_ref() {
                let peers = device.handle.peers().await.map_err(operation)?;
                for current in &peers {
                    if current.public_key != peer.public_key {
                        device
                            .handle
                            .remove_peer(current.public_key)
                            .await
                            .map_err(operation)?;
                    }
                }
                if !peers.iter().any(|current| {
                    current.public_key == peer.public_key
                        && current.path.map(|path| path.addr) == peer.path.map(|path| path.addr)
                        && current.persistent_keepalive.unwrap_or(0)
                            == peer.persistent_keepalive.unwrap_or(0)
                        && current.allowed_ips == peer.allowed_ips
                }) {
                    device
                        .handle
                        .add_or_update_peer(peer)
                        .await
                        .map_err(operation)?;
                }
            } else {
                // Like the kernel interface, the socket carries no fwmark.
                let (tun, transport) = open_data_plane(self.interface(), self.config.listen_port)
                    .map_err(operation)?;
                let (source, sink) = tun.split().map_err(operation)?;
                let device = Device::start(
                    source,
                    sink,
                    transport,
                    StaticSecret::from(
                        self.config
                            .private_key_bytes()
                            .map_err(UpstreamError::Config)?,
                    ),
                    None,
                )
                .map_err(operation)?;
                if let Err(err) = device.handle.add_or_update_peer(peer).await {
                    device.stop().await;
                    return Err(operation(err));
                }
                state.device = Some(device);
                state.routes_dirty = true;
            }
        }
        let address: ipnetwork::Ipv4Network = self.config.address.parse().map_err(operation)?;
        ip_addr_add(
            self.config.interface.clone(),
            address.ip(),
            address.prefix(),
        )
        .await
        .map_err(operation)?;
        // /proc/sys is read-only in containers, so the host (or the container
        // runtime's sysctls) provides a non-strict rp_filter; only check it.
        let read = |name: String| async move {
            tokio::fs::read_to_string(format!("/proc/sys/net/ipv4/conf/{name}/rp_filter"))
                .await
                .map_err(operation)
        };
        check_rp_filter(
            self.interface(),
            &read("all".to_owned()).await?,
            &read(self.interface().to_owned()).await?,
        )?;
        ip_link_set_up(self.config.interface.clone(), self.config.mtu)
            .await
            .map_err(operation)?;
        Ok(std::mem::take(&mut state.routes_dirty))
    }

    pub async fn status(&self) -> Result<UpstreamStatus> {
        let state = self.state.lock().await;
        let Some(link) = link_state(self.interface()).await? else {
            return Ok(UpstreamStatus::default());
        };
        let key = self
            .config
            .peer_key_bytes()
            .map_err(UpstreamError::Config)?;
        if let Some(device) = &state.device {
            let peers = device.handle.peers().await.map_err(operation)?;
            let peer = peers.iter().find(|peer| peer.public_key.to_bytes() == key);
            return Ok(
                peer.map_or_else(UpstreamStatus::default, |peer| UpstreamStatus {
                    up: link.up,
                    last_handshake: peer.last_handshake,
                    rx_bytes: peer.rx,
                    tx_bytes: peer.tx,
                    endpoint: peer.path.map(|path| path.addr),
                }),
            );
        }
        if link.kind != "wireguard" {
            return Err(operation("upstream link is not WireGuard"));
        }
        let interface = self.config.interface.clone();
        let live = blocking(move || WGApi::<Kernel>::new(interface)?.read_interface_data())
            .await
            .map_err(operation)?;
        Ok(live
            .peers
            .get(&Key::new(key))
            .map_or_else(UpstreamStatus::default, |peer| UpstreamStatus {
                up: link.up,
                last_handshake: peer
                    .last_handshake
                    .filter(|time| *time != SystemTime::UNIX_EPOCH)
                    .and_then(|time| SystemTime::now().duration_since(time).ok()),
                rx_bytes: peer.rx_bytes,
                tx_bytes: peer.tx_bytes,
                endpoint: peer.endpoint,
            }))
    }

    pub async fn shutdown(&self) -> Result<()> {
        let mut state = self.state.lock().await;
        state.stopped = true;
        if let Some(device) = state.device.take() {
            device.stop().await;
            // The kernel unregisters the TUN device after its last fd closes.
            tokio::time::timeout(Duration::from_secs(3), async {
                while link_state(self.interface()).await?.is_some() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Ok::<_, UpstreamError>(())
            })
            .await
            .map_err(operation)??;
        } else if let Some(link) = link_state(self.interface()).await? {
            if link.kind != "wireguard" {
                return Err(operation("refusing to delete a non-upstream link"));
            }
            ip(&["link", "del", "dev", self.interface()]).await?;
        }
        Ok(())
    }
}

/// Replies from the tunnel arrive on an interface the main table does not
/// route back to, so strict reverse-path filtering drops them. The kernel
/// applies max(conf/all, conf/<iface>): 0 off, 1 strict, 2 loose.
fn check_rp_filter(interface: &str, all: &str, iface: &str) -> Result<()> {
    let parse = |value: &str| {
        value
            .trim()
            .parse::<u8>()
            .map_err(|_| operation(format!("unreadable rp_filter value {value:?}")))
    };
    if parse(all)?.max(parse(iface)?) == 1 {
        return Err(operation(format!(
            "strict rp_filter on {interface} drops tunnel replies; set \
             net.ipv4.conf.all.rp_filter to 2 (loose) or 0 on the host"
        )));
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum Change {
    Create,
    Interface,
    Peer,
    Nothing,
}

fn changes(live: Option<&Host>, cfg: &InterfaceConfiguration) -> Change {
    let Some(live) = live else {
        return Change::Create;
    };
    if live
        .private_key
        .as_ref()
        .map(|key| B64.encode(key.as_array()))
        .as_deref()
        != Some(cfg.prvkey.as_str())
        || (cfg.port != 0 && live.listen_port != cfg.port)
    {
        return Change::Interface;
    }
    if live.peers.len() != 1
        || !live
            .peers
            .get(&cfg.peers[0].public_key)
            .is_some_and(|peer| peer_matches(peer, &cfg.peers[0]))
    {
        return Change::Peer;
    }
    Change::Nothing
}

fn peer_matches(live: &Peer, desired: &Peer) -> bool {
    live.public_key == desired.public_key
        && live.endpoint == desired.endpoint
        && live.persistent_keepalive_interval.unwrap_or(0)
            == desired.persistent_keepalive_interval.unwrap_or(0)
        && live.allowed_ips == desired.allowed_ips
}

fn build_interface_config(cfg: &UpstreamConfig) -> Result<InterfaceConfiguration> {
    let mut private_key = cfg.private_key_bytes().map_err(UpstreamError::Config)?;
    // WireGuard stores the X25519 scalar with these bits clamped.
    private_key[0] &= 248;
    private_key[31] = (private_key[31] & 127) | 64;
    let mut peer = Peer::new(Key::new(
        cfg.peer_key_bytes().map_err(UpstreamError::Config)?,
    ));
    peer.endpoint = Some(cfg.peer.endpoint);
    peer.persistent_keepalive_interval = Some(cfg.peer.persistent_keepalive);
    peer.allowed_ips = vec![IpAddrMask::from_str("0.0.0.0/0").map_err(operation)?];
    Ok(InterfaceConfiguration {
        name: cfg.interface.clone(),
        prvkey: B64.encode(private_key),
        addresses: vec![IpAddrMask::from_str(&cfg.address).map_err(operation)?],
        port: cfg.listen_port,
        peers: vec![peer],
        mtu: Some(cfg.mtu),
        fwmark: Some(0),
    })
}

fn userspace_peer(cfg: &UpstreamConfig) -> Result<UserspacePeer> {
    Ok(UserspacePeer {
        allowed_ips: vec![AllowedIp {
            addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            cidr: 0,
        }],
        replace_allowed_ips: true,
        persistent_keepalive: Some(cfg.peer.persistent_keepalive),
        path: Some(endpoint_path(cfg.peer.endpoint)),
        ..UserspacePeer::new(PublicKey::from(
            cfg.peer_key_bytes().map_err(UpstreamError::Config)?,
        ))
    })
}

struct LinkState {
    kind: String,
    up: bool,
}

async fn ip(args: &[&str]) -> Result<Vec<u8>> {
    let output = tokio::process::Command::new("ip")
        .args(args)
        .output()
        .await
        .map_err(operation)?;
    if !output.status.success() {
        return Err(operation(String::from_utf8_lossy(&output.stderr)));
    }
    Ok(output.stdout)
}

async fn link_state(interface: &str) -> Result<Option<LinkState>> {
    let rows: Vec<serde_json::Value> =
        serde_json::from_slice(&ip(&["-j", "-d", "link", "show"]).await?).map_err(operation)?;
    Ok(rows
        .iter()
        .find(|row| row["ifname"].as_str() == Some(interface))
        .map(|row| LinkState {
            kind: row["linkinfo"]["info_kind"]
                .as_str()
                .unwrap_or("")
                .to_owned(),
            up: row["flags"]
                .as_array()
                .is_some_and(|flags| flags.iter().any(|flag| flag == "UP")),
        }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn healthy_needs_link_up_and_recent_handshake() {
        let status = |up, age: Option<u64>| UpstreamStatus {
            up,
            last_handshake: age.map(Duration::from_secs),
            rx_bytes: 0,
            tx_bytes: 0,
            endpoint: None,
        };
        assert!(status(true, Some(12)).healthy());
        assert!(!status(true, None).healthy());
        assert!(!status(true, Some(180)).healthy());
        assert!(!status(false, Some(12)).healthy());
    }

    #[test]
    fn strict_rp_filter_is_rejected() {
        // The kernel uses max(conf/all, conf/<iface>): 0 off, 1 strict, 2 loose.
        assert!(check_rp_filter("btun0", "0\n", "0\n").is_ok());
        assert!(check_rp_filter("btun0", "2\n", "0\n").is_ok());
        assert!(check_rp_filter("btun0", "0\n", "2\n").is_ok());
        assert!(check_rp_filter("btun0", "1\n", "2\n").is_ok());
        let err = check_rp_filter("btun0", "1\n", "0\n").unwrap_err();
        assert!(err.to_string().contains("rp_filter"), "{err}");
        assert!(check_rp_filter("btun0", "0\n", "1").is_err());
        assert!(check_rp_filter("btun0", "x", "0").is_err());
    }

    fn config() -> UpstreamConfig {
        use base64::Engine as _;
        let mut cfg = UpstreamConfig {
            enabled: true,
            private_key: Some(secrecy::SecretString::from(B64.encode([1u8; 32]))),
            ..UpstreamConfig::default()
        };
        cfg.peer.public_key = B64.encode([2u8; 32]);
        cfg
    }

    #[test]
    fn upstream_builder_leaves_routing_to_split() {
        let cfg = build_interface_config(&config()).unwrap();
        assert_eq!(cfg.addresses[0].to_string(), "23.123.123.2/30");
        assert_eq!(cfg.mtu, Some(1420));
        assert_eq!(cfg.fwmark, Some(0));
        assert_eq!(cfg.peers.len(), 1);
        assert_eq!(cfg.peers[0].allowed_ips[0].to_string(), "0.0.0.0/0");
        assert_eq!(cfg.peers[0].persistent_keepalive_interval, Some(30));
        assert!(!include_str!("upstream.rs").contains(concat!("configure_peer", "_routing(")));
        let peer = userspace_peer(&config()).unwrap();
        assert_eq!(
            peer.allowed_ips,
            vec![AllowedIp {
                addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                cidr: 0
            }]
        );
        assert_eq!(peer.persistent_keepalive, Some(30));
        assert_eq!(peer.path.map(|path| path.addr), cfg.peers[0].endpoint);
    }

    #[test]
    fn upstream_decision_preserves_matching_session() {
        let cfg = build_interface_config(&config()).unwrap();
        let mut live: Host = (&cfg).try_into().unwrap();
        assert_eq!(changes(None, &cfg), Change::Create);
        assert_eq!(changes(Some(&live), &cfg), Change::Nothing);
        live.listen_port += 1;
        assert_eq!(changes(Some(&live), &cfg), Change::Interface);
        live.listen_port = cfg.port;
        live.private_key = Some(Key::new([3; 32]));
        assert_eq!(changes(Some(&live), &cfg), Change::Interface);
        live = (&cfg).try_into().unwrap();
        live.peers.values_mut().next().unwrap().allowed_ips.clear();
        assert_eq!(changes(Some(&live), &cfg), Change::Peer);
        live = (&cfg).try_into().unwrap();
        live.peers.values_mut().next().unwrap().endpoint = None;
        assert_eq!(changes(Some(&live), &cfg), Change::Peer);
        live = (&cfg).try_into().unwrap();
        live.peers
            .values_mut()
            .next()
            .unwrap()
            .persistent_keepalive_interval = Some(0);
        assert_eq!(changes(Some(&live), &cfg), Change::Peer);
        live.peers.clear();
        live.peers
            .insert(Key::new([3; 32]), Peer::new(Key::new([3; 32])));
        assert_eq!(changes(Some(&live), &cfg), Change::Peer);
        live = (&cfg).try_into().unwrap();
        live.peers
            .insert(Key::new([3; 32]), Peer::new(Key::new([3; 32])));
        assert_eq!(changes(Some(&live), &cfg), Change::Peer);
        let mut random = cfg;
        random.port = 0;
        live = (&random).try_into().unwrap();
        live.listen_port = 40000;
        assert_eq!(changes(Some(&live), &random), Change::Nothing);
    }

    #[test]
    fn upstream_decision_accepts_kernel_key_encoding() {
        let cfg = build_interface_config(&config()).unwrap();
        let mut live: Host = (&cfg).try_into().unwrap();
        let mut key = [1u8; 32];
        key[0] &= 248;
        key[31] = (key[31] & 127) | 64;
        live.private_key = Some(Key::new(key));
        assert_eq!(changes(Some(&live), &cfg), Change::Nothing);
    }

    #[tokio::test]
    #[ignore = "requires CAP_NET_ADMIN and /dev/net/tun"]
    async fn upstream_userspace_reuses_device_and_shutdown_removes_link() {
        if !crate::backend::kernel::has_cap_net_admin().unwrap_or(false) {
            return;
        }
        let mut cfg = config();
        cfg.interface = "nspuptest1".into();
        cfg.backend = "userspace".into();
        cfg.listen_port = 0;
        let tunnel = UpstreamTunnel::new(cfg).unwrap();
        assert!(tunnel.ensure().await.unwrap());
        assert!(!tunnel.ensure().await.unwrap());
        assert!(tunnel.status().await.unwrap().up);
        tunnel.shutdown().await.unwrap();
        assert!(link_state("nspuptest1").await.unwrap().is_none());
        assert!(tunnel.ensure().await.is_err());
    }

    /// The userspace upstream reaches a kernel WireGuard server: a device
    /// keeps its socket in the namespace it was created in, so the server's
    /// datagrams stay on this namespace's loopback while its interface
    /// answers from another namespace.
    #[tokio::test]
    #[ignore = "requires CAP_NET_ADMIN, /dev/net/tun and the wireguard kernel module"]
    async fn upstream_userspace_handshakes_with_a_kernel_server() {
        if !crate::backend::kernel::has_cap_net_admin().unwrap_or(false) {
            return;
        }
        let server = StaticSecret::from([5u8; 32]);
        let mut cfg = config();
        cfg.interface = "nspuptest2".into();
        cfg.backend = "userspace".into();
        cfg.listen_port = 0;
        cfg.peer.public_key = B64.encode(PublicKey::from(&server).to_bytes());
        cfg.peer.endpoint = "127.0.0.1:51899".parse().unwrap();
        let client = PublicKey::from(&StaticSecret::from(cfg.private_key_bytes().unwrap()));

        let netns = "nspup2";
        let _ = ip(&["netns", "del", netns]).await;
        ip(&["netns", "add", netns]).await.unwrap();
        let mut peer = Peer::new(Key::new(client.to_bytes()));
        peer.allowed_ips = vec![IpAddrMask::from_str("23.123.123.2/32").unwrap()];
        let mut api = WGApi::<Kernel>::new("wgsup2").unwrap();
        api.create_interface().unwrap();
        api.configure_interface(&InterfaceConfiguration {
            name: "wgsup2".into(),
            prvkey: B64.encode(server.to_bytes()),
            addresses: Vec::new(),
            port: 51899,
            peers: vec![peer],
            mtu: Some(1420),
            fwmark: None,
        })
        .unwrap();
        ip(&["link", "set", "wgsup2", "netns", netns])
            .await
            .unwrap();
        ip(&[
            "-n",
            netns,
            "addr",
            "add",
            "23.123.123.1/30",
            "dev",
            "wgsup2",
        ])
        .await
        .unwrap();
        ip(&["-n", netns, "link", "set", "wgsup2", "up"])
            .await
            .unwrap();

        let tunnel = UpstreamTunnel::new(cfg).unwrap();
        tunnel.ensure().await.unwrap();
        let ping = tokio::process::Command::new("ping")
            .args(["-c", "3", "-w", "10", "23.123.123.1"])
            .status()
            .await
            .unwrap();
        let status = tunnel.status().await.unwrap();
        tunnel.shutdown().await.unwrap();
        let _ = ip(&["netns", "del", netns]).await;

        assert!(ping.success(), "ping over the upstream tunnel failed");
        assert!(status.healthy(), "{status:?}");
        assert!(status.rx_bytes > 0 && status.tx_bytes > 0, "{status:?}");
        assert_eq!(status.endpoint, "127.0.0.1:51899".parse().ok());
    }

    #[tokio::test]
    #[ignore = "requires CAP_NET_ADMIN and the wireguard kernel module"]
    async fn upstream_create_adopt_and_shutdown() {
        if !crate::backend::kernel::has_cap_net_admin().unwrap_or(false) {
            return;
        }
        let mut cfg = config();
        cfg.interface = "nspuptest0".into();
        cfg.backend = "kernel".into();
        cfg.listen_port = 0;
        let tunnel = UpstreamTunnel::new(cfg.clone()).unwrap();
        assert!(tunnel.ensure().await.unwrap());
        assert!(!tunnel.ensure().await.unwrap());
        let restarted = UpstreamTunnel::new(cfg).unwrap();
        assert!(!restarted.ensure().await.unwrap());
        restarted.shutdown().await.unwrap();
        assert!(link_state("nspuptest0").await.unwrap().is_none());
    }
}
