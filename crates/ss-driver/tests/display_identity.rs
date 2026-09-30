//! Display names must refresh independently of stable authentication identities.

use std::{net::Ipv4Addr, sync::Arc};

use nsp_core::crypto::MasterKey;
use nsp_db::UsersRepo;
use nsp_ss_driver::{SsDriver, SsDriverConfig};

#[tokio::test]
async fn reconcile_refreshes_display_name_without_changing_credentials() {
    let dir = tempfile::tempdir().expect("temporary database directory");
    let db = nsp_db::open(&dir.path().join("test.db"))
        .await
        .expect("open database");
    let driver = SsDriver::new(
        SsDriverConfig::new(Ipv4Addr::LOCALHOST.into(), 0, "127.0.0.1".into(), 0),
        db.clone(),
        Arc::new(MasterKey::generate()),
    );
    driver.start().await.expect("start driver");
    let alice = driver.add_user("alice", None).await.expect("add user");
    assert_ne!(alice.id, "alice");
    assert_eq!(driver.slots_snapshot().await[0].users, ["alice"]);

    let reload_count = driver.status().await.reload_count;
    assert!(UsersRepo::new(&db)
        .rename(&alice.id, "alicia")
        .await
        .expect("rename user"));
    driver.sync_from_db().await.expect("reconcile renamed user");

    let material = driver
        .user_client_material(&alice.id)
        .await
        .expect("same user's credentials");
    assert_eq!(material.id, alice.id);
    assert_eq!(material.psk_hex, alice.psk_hex);
    assert_eq!(material.server_psk_hex, alice.server_psk_hex);
    assert!(material.url.ends_with("#alicia"));
    assert_eq!(
        driver.status().await.reload_count,
        reload_count,
        "name-only reconciliation must preserve the listener"
    );
    let slots = driver.slots_snapshot().await;
    driver.stop().await.expect("stop driver");
    assert_eq!(slots[0].users, ["alicia"]);
}
