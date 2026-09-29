use super::*;
use nsp_core::config::{HttpConfig, TlsConfig};
use nsp_core::crypto::MasterKey;
use nsp_wg_driver::WgConfig;

#[tokio::test]
async fn enabling_after_startup_keeps_certificate_pin_in_tunnel_status() -> anyhow::Result<()> {
    let db_path = std::env::temp_dir().join(format!(
        "nsp-enabled-pin-{}-{}.db",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    let pool = nsp_db::open(&db_path).await?;
    let master_key = Arc::new(MasterKey::generate());
    let wg_config = WireguardConfig::default();
    let wg = WgDriver::new_with_max_peers_per_user(
        WgConfig::from_core(&wg_config, Some("localhost".to_owned()))?,
        pool.clone(),
        master_key.clone(),
        wg_config.max_peers_per_user,
        None,
    );
    let tls = crate::tls::build(
        &HttpConfig::default(),
        &TlsConfig {
            enabled: true,
            ..Default::default()
        },
    )
    .await?;
    let expected_pin = tls.pin.clone().expect("self-signed QUIC certificate pin");
    let listen = std::net::UdpSocket::bind("127.0.0.1:0")?.local_addr()?;
    let initial = ObfuscationConfig {
        enabled: false,
        listen,
        ..Default::default()
    };
    let shared = Arc::new(RwLock::new(initial.clone()));
    let (_reap_tx, bridge_reap) = mpsc::channel(8);
    let gateway = ObfuscationGateway {
        config: initial.clone(),
        policy: shared,
        wireguard_port: wg_config.port,
        tls_quic: tls.tls_quic.expect("QUIC TLS configuration"),
        psk_resolver: Arc::new(SqlitePskResolver::new(pool, master_key)),
        bridge_reap,
    };
    let running = spawn_obfuscation_gateway(Some(gateway))
        .await?
        .expect("configured gateway");
    running
        .policy
        .apply(ObfuscationConfig {
            enabled: true,
            ..initial
        })
        .await?;
    let status = wg.tunnel_status().await;
    running.cancel.cancel();
    running.handle.await?;
    assert_eq!(status.pin.as_deref(), Some(expected_pin.as_str()));
    Ok(())
}
