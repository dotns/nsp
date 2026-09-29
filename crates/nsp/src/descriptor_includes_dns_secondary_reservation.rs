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
