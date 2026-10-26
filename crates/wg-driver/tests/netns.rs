//! Linux network-namespace smoke test for the userspace (nsplane) driver.
//!
//! Runs only with `--features netns` on Linux AND when the calling process
//! has `CAP_NET_ADMIN`. The test is `#[ignore]`d by default and run in CI via
//! `cargo test --features netns -p nsp-wg-driver -- --ignored`.

#![cfg(all(feature = "netns", target_os = "linux"))]

use std::net::{Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::Arc;

use ipnetwork::Ipv4Network;
use nsp_core::crypto::MasterKey;
use nsp_wg_driver::{BackendKind, PeerCreate, WgConfig, WgDriver};
use tempfile::TempDir;

fn has_cap_net_admin() -> bool {
    // Crude detection: either we're euid 0, or CAP_NET_ADMIN is visible in
    // the effective caps. Avoid panicking when `capsh` is absent.
    if nix_style_is_root() {
        return true;
    }
    Command::new("capsh")
        .arg("--has-p=cap_net_admin")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn nix_style_is_root() -> bool {
    // Avoid pulling `nix` as a dep; `id -u` is always present on Linux.
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim() == "0")
        .unwrap_or(false)
}

async fn build_driver(port: u16, subnet: &str) -> (WgDriver, TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("t.db");
    let pool = nsp_db::open(&db_path).await.expect("open db");
    let master_key = Arc::new(MasterKey::generate());
    let subnet: Ipv4Network = subnet.parse().expect("parse subnet");
    let cfg = WgConfig {
        interface: format!("wgtest{}", port),
        listen_port: port,
        subnet: Some(subnet),
        endpoint_host: Some("127.0.0.1".into()),
        wan_interface: None,
        backend: BackendKind::Userspace,
    };
    (WgDriver::new(cfg, pool, master_key, None), dir)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn spawn_real_and_add_peer() {
    if !has_cap_net_admin() {
        eprintln!("skipping netns test: missing CAP_NET_ADMIN");
        return;
    }

    let (driver, _guard) = build_driver(51830, "10.77.77.0/24").await;
    driver
        .spawn_real()
        .await
        .expect("bring up the userspace engine on TUN");

    let req = PeerCreate {
        public_key: None,
        name: Some("ci-smoke".into()),
        ip: None,
        endpoint: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 61000))),
        keepalive: Some(25),
        preshared: false,
    };
    let (view, _secrets) = driver.add_peer(req).await.expect("add peer");
    assert_eq!(view.allowed_ip.octets()[0..3], [10, 77, 77]);

    let peers = driver.list_peers().await.expect("list");
    assert_eq!(peers.len(), 1);

    driver.remove_peer(&view.id).await.expect("remove");
    assert!(driver.list_peers().await.expect("list").is_empty());
}

/// NSP-001 regression: stopping and immediately restarting the
/// userspace driver must succeed: `stop` returns only once the TUN fd
/// and the socket are closed. A TUN slot still held from the previous
/// device fails the next `spawn_real` with EBUSY. Three back-to-back
/// cycles guard against reintroductions that only show up after the
/// first restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn rapid_stop_start_cycle_releases_tun() {
    if !has_cap_net_admin() {
        eprintln!("skipping netns test: missing CAP_NET_ADMIN");
        return;
    }

    let (driver, _guard) = build_driver(51831, "10.77.78.0/24").await;
    for i in 0..3 {
        driver
            .spawn_real()
            .await
            .unwrap_or_else(|e| panic!("spawn_real iteration {i}: {e}"));
        assert!(driver.is_running().await, "iteration {i}: not running");
        driver
            .stop()
            .await
            .unwrap_or_else(|e| panic!("stop iteration {i}: {e}"));
        assert!(!driver.is_running().await, "iteration {i}: still running");
    }
}

fn ip_addresses(interface: &str) -> String {
    let out = Command::new("ip")
        .args(["-4", "-o", "addr", "show", "dev", interface])
        .output()
        .expect("run ip addr show");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The DNS forwarder binds its second address (newv's 22.0.0.2) on the
/// TUN device, as on a kernel WireGuard device.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn secondary_address_on_tun() {
    if !has_cap_net_admin() {
        eprintln!("skipping netns test: missing CAP_NET_ADMIN");
        return;
    }

    let (driver, _guard) = build_driver(51832, "10.77.79.0/24").await;
    driver.spawn_real().await.expect("spawn");
    let secondary = Ipv4Addr::new(10, 77, 79, 2);

    driver
        .reserve_dns_secondary(secondary)
        .await
        .expect("add secondary address");
    assert!(ip_addresses("wgtest51832").contains("10.77.79.2/24"));

    driver
        .restore_dns_secondary(None)
        .await
        .expect("remove secondary address");
    assert!(!ip_addresses("wgtest51832").contains("10.77.79.2/24"));
    driver.stop().await.expect("stop");
}

fn tc_show(args: &[&str]) -> String {
    let out = Command::new("tc").args(args).output().expect("run tc");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Rate caps work on the TUN device as on a kernel WireGuard device: the
/// driver's tc probe passes, and a peer's egress class on the device and
/// ingress class on its ifb (fed by a mirred redirect) install.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn rate_caps_on_tun() {
    use nsp_netctl::{DesiredClass, Direction, FilterSpec, ShellTcManager, TcManager, TcOwner};

    if !has_cap_net_admin() {
        eprintln!("skipping netns test: missing CAP_NET_ADMIN");
        return;
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let pool = nsp_db::open(&dir.path().join("t.db"))
        .await
        .expect("open db");
    // Short name: the driver's ifb is `nsp-ifb-<interface>`, within IFNAMSIZ.
    let cfg = WgConfig {
        interface: "wgt833".into(),
        listen_port: 51833,
        subnet: Some("10.77.80.0/24".parse().expect("subnet")),
        endpoint_host: Some("127.0.0.1".into()),
        wan_interface: None,
        backend: BackendKind::Userspace,
    };
    let tc = Arc::new(ShellTcManager::new(pool.clone()));
    let driver =
        WgDriver::new(cfg, pool, Arc::new(MasterKey::generate()), None).with_tc_manager(tc.clone());
    driver.spawn_real().await.expect("spawn");
    assert!(driver.wg_tc_available().await, "tc probe failed on TUN");

    let class_id = ShellTcManager::owner_ranges(TcOwner::WgDriver).class_min;
    let peer = Ipv4Addr::new(10, 77, 80, 2);
    tc.apply(
        TcOwner::WgDriver,
        vec![
            DesiredClass {
                class_dev: "wgt833".into(),
                redirect_from: None,
                direction: Direction::Egress,
                class_id,
                rate_kbps: 30_000,
                filter: FilterSpec::DstIp(peer),
            },
            DesiredClass {
                class_dev: "nsp-ifb-wgt833".into(),
                redirect_from: Some("wgt833".into()),
                direction: Direction::Ingress,
                class_id,
                rate_kbps: 30_000,
                filter: FilterSpec::SrcIp(peer),
            },
        ],
    )
    .await
    .expect("apply rate classes on TUN");

    let detail = tc_show(&["-d", "class", "show", "dev", "wgt833"]);
    assert!(detail.contains("quantum 1514"), "class quantum: {detail}");
    let egress = tc_show(&["class", "show", "dev", "wgt833"]);
    assert!(
        egress.contains("htb") && egress.contains("30Mbit"),
        "egress: {egress}"
    );
    let ingress = tc_show(&["class", "show", "dev", "nsp-ifb-wgt833"]);
    assert!(
        ingress.contains("htb") && ingress.contains("30Mbit"),
        "ingress: {ingress}"
    );
    let redirect = tc_show(&["filter", "show", "dev", "wgt833", "ingress"]);
    assert!(redirect.contains("nsp-ifb-wgt833"), "redirect: {redirect}");
    for dev in ["wgt833", "nsp-ifb-wgt833"] {
        let leaf = tc_show(&["qdisc", "show", "dev", dev]);
        assert!(
            leaf.contains("fq_codel") && leaf.contains(&format!("parent 1:{class_id:x}")),
            "{dev} leaf: {leaf}"
        );
    }
    // Leaves are read back: a second apply of the same set runs no tc.
    let qdiscs_before = tc_show(&["-s", "qdisc", "show", "dev", "wgt833"]);
    tc.reconcile().await.expect("reconcile");
    let report = tc.reconcile().await.expect("reconcile again");
    assert_eq!(
        report.reinserted, 0,
        "complete rules were reinstalled: {qdiscs_before}"
    );

    // A rule whose filter went missing while its class and leaf stayed is
    // reinstalled over the existing leaf: fq_codel rejects a parameter
    // change, so the leaf must not be re-created in place.
    let deleted = Command::new("tc")
        .args(["filter", "del", "dev", "wgt833", "parent", "1:"])
        .status()
        .expect("run tc filter del");
    assert!(deleted.success());
    let report = tc
        .reconcile()
        .await
        .expect("reconcile over an existing leaf");
    assert_eq!(report.reinserted, 1);
    let filters = tc_show(&["filter", "show", "dev", "wgt833", "parent", "1:"]);
    assert!(filters.contains("flowid"), "filter not back: {filters}");

    tc.remove_owner(TcOwner::WgDriver)
        .await
        .expect("remove classes");
    driver.stop().await.expect("stop");
}

fn run(args: &[&str]) {
    let status = Command::new(args[0])
        .args(&args[1..])
        .status()
        .unwrap_or_else(|e| panic!("run {args:?}: {e}"));
    assert!(status.success(), "{args:?}: {status}");
}

/// A kernel WireGuard peer in another network namespace reaches the
/// userspace interface: its handshake installs it lazily, and pings,
/// including full-size ones, cross the tunnel both ways.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn kernel_peer_reaches_the_userspace_interface() {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    use defguard_wireguard_rs::{
        key::Key, net::IpAddrMask, peer::Peer, InterfaceConfiguration, Kernel, WGApi,
        WireguardInterfaceApi,
    };

    if !has_cap_net_admin() {
        eprintln!("skipping netns test: missing CAP_NET_ADMIN");
        return;
    }

    let (driver, _guard) = build_driver(51834, "10.77.90.0/24").await;
    driver.spawn_real().await.expect("spawn");
    let server_key: [u8; 32] = B64
        .decode(
            driver
                .status_view()
                .await
                .expect("status")
                .server_public_key,
        )
        .expect("server key")
        .try_into()
        .expect("32-byte server key");
    let client = x25519_dalek::StaticSecret::random();
    let client_ip = Ipv4Addr::new(10, 77, 90, 2);
    driver
        .add_peer(PeerCreate {
            public_key: Some(x25519_dalek::PublicKey::from(&client).to_bytes()),
            name: Some("kernel-peer".into()),
            ip: Some(client_ip),
            endpoint: None,
            keepalive: None,
            preshared: false,
        })
        .await
        .expect("add peer");
    // Lazy mode: nothing is installed before the client's handshake.
    assert!(driver
        .list_peers()
        .await
        .expect("list")
        .iter()
        .all(|peer| peer.rx_bytes == 0));

    // A WireGuard device keeps its socket in the namespace it was created
    // in, so after the move its datagrams still reach the userspace port
    // over this namespace's loopback.
    let netns = "nspk834";
    let _ = Command::new("ip").args(["netns", "del", netns]).status();
    run(&["ip", "netns", "add", netns]);
    let mut peer = Peer::new(Key::new(server_key));
    peer.endpoint = Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 51834)));
    peer.allowed_ips = vec!["10.77.90.0/24".parse::<IpAddrMask>().expect("mask")];
    let mut api = WGApi::<Kernel>::new("wgk834").expect("wg api");
    api.create_interface().expect("create kernel peer");
    api.configure_interface(&InterfaceConfiguration {
        name: "wgk834".into(),
        prvkey: B64.encode(client.to_bytes()),
        addresses: Vec::new(),
        port: 0,
        peers: vec![peer],
        mtu: Some(1420),
        fwmark: None,
    })
    .expect("configure kernel peer");
    run(&["ip", "link", "set", "wgk834", "netns", netns]);
    run(&[
        "ip",
        "-n",
        netns,
        "addr",
        "add",
        "10.77.90.2/24",
        "dev",
        "wgk834",
    ]);
    run(&["ip", "-n", netns, "link", "set", "wgk834", "up"]);

    // The first handshake installs the peer and is dropped; the kernel
    // retries it after five seconds.
    let ping = |extra: &[&str]| {
        let mut args = vec!["netns", "exec", netns, "ping", "-c", "3", "-w", "20"];
        args.extend_from_slice(extra);
        args.push("10.77.90.1");
        Command::new("ip").args(&args).status().expect("run ping")
    };
    let reached = ping(&[]);
    // Full-size: 1420 MTU less the 20-byte IP and 8-byte ICMP headers.
    let full_size = ping(&["-s", "1392", "-M", "do"]);
    let stats = driver.list_peers().await.expect("list");
    let _ = Command::new("ip").args(["netns", "del", netns]).status();
    driver.stop().await.expect("stop");

    assert!(reached.success(), "ping over the tunnel failed");
    assert!(full_size.success(), "full-size ping over the tunnel failed");
    let peer = stats
        .iter()
        .find(|peer| peer.allowed_ip == client_ip)
        .expect("peer listed");
    assert!(peer.rx_bytes > 0 && peer.tx_bytes > 0, "{peer:?}");
}
