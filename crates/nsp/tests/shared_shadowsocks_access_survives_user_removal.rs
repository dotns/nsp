#[allow(dead_code)]
#[path = "../src/managed_users.rs"]
mod managed_users;

use base64::{engine::general_purpose::STANDARD, Engine};
use managed_users::{ManagedUsers, ResultKind};
use nsp_core::{crypto::MasterKey, managed::RichUser};
use nsp_ss_driver::{SsDriver, SsDriverConfig};
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

#[tokio::test]
async fn shared_shadowsocks_access_survives_another_identity_removal() {
    let dir = tempfile::tempdir().unwrap();
    let pool = nsp_db::open(&dir.path().join("access.sqlite"))
        .await
        .unwrap();
    let key = Arc::new(MasterKey::generate());
    let reserved = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = reserved.local_addr().unwrap().port();
    drop(reserved);
    let ss = SsDriver::new(
        SsDriverConfig::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port, "127.0.0.1".into(), 1),
        pool.clone(),
        key.clone(),
    );
    ss.start().await.unwrap();
    let projector = ManagedUsers::new(
        pool.clone(),
        key.data_key(),
        Some(ss.clone()),
        None,
        None,
        "10.66.66.0/24".into(),
        vec![],
    );
    for (id, byte) in [("alice", 17), ("bob", 23)] {
        let user: RichUser = serde_json::from_value(serde_json::json!({
            "id": id, "name": id, "note": null, "expires_at": null,
            "ss": {"psk": STANDARD.encode([byte; 16])}, "wg_peers": []
        }))
        .unwrap();
        let outcomes = projector.reconcile(id, Some(&user), "installed").await;
        assert!(
            outcomes
                .iter()
                .all(|item| item.result == ResultKind::Completed),
            "{outcomes:?}"
        );
    }
    let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = echo.accept().await.unwrap();
            tokio::spawn(async move {
                let mut bytes = [0; 32];
                while let Ok(n) = stream.read(&mut bytes).await {
                    if n == 0 || stream.write_all(&bytes[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    let mut bob = ss.connect_acceptance_client("bob", target).await.unwrap();
    bob.write_all(b"before").await.unwrap();
    let mut control = [0; 6];
    tokio::time::timeout(Duration::from_secs(2), bob.read_exact(&mut control))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&control, b"before");
    let outcomes = projector.reconcile("alice", None, "removed").await;
    assert!(
        outcomes
            .iter()
            .all(|item| item.result == ResultKind::Completed),
        "{outcomes:?}"
    );
    let continued = tokio::time::timeout(Duration::from_secs(2), async {
        bob.write_all(b"after!").await?;
        bob.read_exact(&mut control).await?;
        Ok::<_, std::io::Error>(control)
    })
    .await;
    ss.stop().await.unwrap();
    echo_task.abort();
    assert!(
        matches!(continued, Ok(Ok(bytes)) if bytes == *b"after!"),
        "removing Alice must preserve Bob's established shared-port SS connection: {continued:?}"
    );
}
