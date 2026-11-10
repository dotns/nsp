use super::{api::*, report::*, sync::*};
use nsp_core::config::NewvOlConfig;
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;

const NOW: i64 = 1_790_000_000;

fn node(group: &str, line: &str, users: serde_json::Value) -> NodeInfo {
    serde_json::from_value(json!({
        "code":200,"msg":"ok","data":{
            "node_info":{"group":group,"linetype":line},"user_info":users
        }
    }))
    .unwrap()
}

#[test]
fn pilot_list_and_grouped_nodes_derive_rates_and_passwords() {
    let cfg = NewvOlConfig {
        mgmt_secret: Some(SecretString::from("test-secret")),
        ..Default::default()
    };
    for (group, line, rate) in [
        ("OLT221", "CN2XX-US", 2),
        ("OLT221", "vip-US", 8),
        ("OLT221", "CN2XX-VIP", 8),
        ("OLT221", "CN2XX-ViP", 8),
        ("EXPIRE_OLT221", "vip-US", 1),
        ("EXPIRE_OLT221", "CN2XX-VIP", 1),
        ("LIMIT_OLT221", "US", 1),
        ("LIMIT_OLT221", "CN2XX-ViP", 1),
        ("OLT221", "xx2cn", 2),
    ] {
        let users = if group.starts_with("OLT") && !line.contains("xx2cn") {
            json!([["test-226802", 14519, 1793429533]])
        } else {
            json!({"GROUP2":[["test-226802",14519,1793429533]]})
        };
        let parsed = node(group, line, users);
        let specs = parsed.specs(&cfg, NOW).unwrap();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].user_id, "newvol-test-226802");
        assert_eq!(specs[0].rate_kbps, rate * 1000, "{group}: {line}");
        let password_group = if group.starts_with("OLT") && !line.contains("xx2cn") {
            group
        } else {
            "GROUP2"
        };
        assert_eq!(
            specs[0].password.expose_secret(),
            &password("test-secret", "test-226802", password_group, 14519)
        );
    }
}

#[test]
fn expired_users_are_not_imported() {
    let cfg = NewvOlConfig {
        mgmt_secret: Some(SecretString::from("test-secret")),
        ..Default::default()
    };
    let parsed = node(
        "OLT221",
        "CN2XX-US",
        json!([["live", 14519, NOW + 1], ["expired", 14520, NOW]]),
    );
    let ids: Vec<_> = parsed
        .specs(&cfg, NOW)
        .unwrap()
        .into_iter()
        .map(|spec| spec.user_id)
        .collect();
    assert_eq!(ids, ["newvol-live"]);
}

#[test]
fn password_matches_python_hashlib() {
    // Python: hashlib.md5(b"test-secretaliceOLT22114519").hexdigest()
    assert_eq!(
        password("test-secret", "alice", "OLT221", 14519),
        "a17f6db703b12c9061079c5b7e74a105"
    );
}

#[test]
fn traffic_baseline_increments_resets_and_direction() {
    let mut traffic = Traffic::default();
    let first = std::collections::BTreeMap::from([("alice".into(), (100, 300))]);
    assert!(traffic.deltas(&first).is_empty());
    traffic.commit(first);
    let next = std::collections::BTreeMap::from([("alice".into(), (150, 600))]);
    let delta = traffic.deltas(&next);
    assert_eq!(delta["alice"].receive, 50);
    assert_eq!(delta["alice"].transmit, 300);
    traffic.commit(next);
    let reset = std::collections::BTreeMap::from([("alice".into(), (10, 20))]);
    let delta = traffic.deltas(&reset);
    assert_eq!(delta["alice"].receive, 10);
    assert_eq!(delta["alice"].transmit, 20);
    traffic.commit(reset.clone());
    assert!(traffic.deltas(&reset).is_empty());
}

#[tokio::test]
async fn sync_create_update_unchanged_move_keep_and_expire() {
    use nsp_db::{SsRepo, UsersRepo};
    let (_dir, pool, driver) = sync_fixture().await;
    let cfg = NewvOlConfig {
        mgmt_secret: Some("test-secret".into()),
        ..Default::default()
    };
    let specs = node("OLT221", "US", json!([["alice", 14519, 2000]]))
        .specs(&cfg, 0)
        .unwrap();
    let plan = plan_sync(&pool, &driver, specs.clone()).await.unwrap();
    assert_eq!(plan.apply.len(), 1);
    apply_plan(&pool, &driver, plan).await.unwrap();
    assert!(plan_sync(&pool, &driver, specs.clone())
        .await
        .unwrap()
        .apply
        .is_empty());
    let mut update = specs.clone();
    update[0].expires_at = Some(3000);
    update[0].rate_kbps = 8000;
    update[0].password = "updated-password".into();
    let plan = plan_sync(&pool, &driver, update.clone()).await.unwrap();
    assert_eq!(plan.apply.len(), 1);
    apply_plan(&pool, &driver, plan).await.unwrap();
    assert!(plan_sync(&pool, &driver, update)
        .await
        .unwrap()
        .apply
        .is_empty());
    assert_eq!(
        driver
            .user_client_material("newvol-alice")
            .await
            .unwrap()
            .psk_hex,
        hex::encode("updated-password")
    );
    let missing = plan_sync(&pool, &driver, vec![]).await.unwrap();
    assert!(missing.remove.is_empty());
    apply_plan(&pool, &driver, missing).await.unwrap();
    assert_eq!(
        UsersRepo::new(&pool)
            .get("newvol-alice")
            .await
            .unwrap()
            .unwrap()
            .expires_at,
        Some(3000)
    );
    // The global expiry sweep disables users but retains the dedicated port claim.
    sqlx::query("UPDATE users SET ss_enabled=0 WHERE id='newvol-alice'")
        .execute(&pool)
        .await
        .unwrap();
    let moved = node("OLT221", "US", json!([["bob", 14519, 2000]]))
        .specs(&cfg, 0)
        .unwrap();
    let plan = plan_sync(&pool, &driver, moved).await.unwrap();
    assert_eq!(plan.remove, vec!["newvol-alice"]);
    apply_plan(&pool, &driver, plan).await.unwrap();
    assert!(UsersRepo::new(&pool)
        .get("newvol-alice")
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        SsRepo::new(&pool).get_port("newvol-bob").await.unwrap(),
        Some(14519)
    );
    sweep_expired(&pool, &driver, 2000).await.unwrap();
    assert!(!SsRepo::new(&pool).port_in_use(14519).await.unwrap());
}

#[tokio::test]
async fn backend_requests_match_outline_contract() {
    use axum::{
        body::Bytes,
        extract::State,
        http::{HeaderMap, Method, Uri},
        routing::any,
        Json, Router,
    };
    use std::sync::{Arc, Mutex};
    type Seen = Arc<Mutex<Vec<(Method, Uri, HeaderMap, Bytes)>>>;
    async fn record(
        State(seen): State<Seen>,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
        body: Bytes,
    ) -> Json<serde_json::Value> {
        seen.lock().unwrap().push((method, uri, headers, body));
        Json(
            json!({"code":200,"msg":"ok","data":{"node_info":{"group":"OLT221","linetype":"CN2XX-US"},"user_info":[["test-226802",14519,1793429533]]}}),
        )
    }
    crate::tls::install_default_crypto_provider();
    let seen: Seen = Default::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().fallback(any(record)).with_state(seen.clone());
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let api = Api::new(base, "test-key".into(), "192.0.2.1:10001".into()).unwrap();
    api.node_info().await.unwrap();
    api.line(&crate::newv::common::LineStatus {
        endpoint: "192.0.2.1:10001".into(),
        check_status: 4,
        now_num: 2,
        bandwidth: 1.5,
        load: 0.25,
    })
    .await
    .unwrap();
    api.traffic(&std::collections::BTreeMap::from([(
        "alice".into(),
        Delta {
            transmit: 20,
            receive: 10,
        },
    )]))
    .await
    .unwrap();
    api.online(&[("alice".into(), "198.51.100.1".parse().unwrap(), 14519)])
        .await
        .unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 4);
    for (_, _, headers, _) in seen.iter() {
        assert_eq!(headers["APIKEY"], "test-key");
    }
    assert_eq!(seen[0].0, Method::GET);
    assert_eq!(seen[0].1.to_string(), "/v3/api/ol/node_info?host=192.0.2.1");
    for (i, method, path, body) in [
        (
            1,
            Method::PUT,
            "line_info",
            json!({"endpoint":"192.0.2.1:10001","check_status":4,"now_num":2,"bandwidth":1.5,"load":0.25}),
        ),
        (
            2,
            Method::POST,
            "traffic_info",
            json!({"endpoint":"192.0.2.1:10001","count":1,"data":{"alice":{"transmit":20,"receive":10}}}),
        ),
        (
            3,
            Method::POST,
            "online_client_ip",
            json!({"node":"192.0.2.1","data":[["alice","198.51.100.1",14519]]}),
        ),
    ] {
        assert_eq!(seen[i].0, method);
        assert_eq!(seen[i].1.path(), format!("/v3/api/ol/{path}"));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&seen[i].3).unwrap(),
            body
        );
    }
    task.abort();
}

async fn sync_fixture() -> (tempfile::TempDir, nsp_db::Pool, nsp_ss_driver::SsDriver) {
    use nsp_core::{config::PortRange, crypto::MasterKey};
    use nsp_ss_driver::{SsDriver, SsDriverConfig};
    let dir = tempfile::tempdir().unwrap();
    let pool = nsp_db::open(&dir.path().join("ol.db")).await.unwrap();
    let driver = SsDriver::new(
        SsDriverConfig::new("127.0.0.1".parse().unwrap(), 14000, "localhost".into(), 0)
            .with_port_range(PortRange {
                low: 14000,
                high: 19999,
            }),
        pool.clone(),
        std::sync::Arc::new(MasterKey::generate()),
    );
    (dir, pool, driver)
}

#[tokio::test]
async fn invalid_batch_preserves_existing_port_holder() {
    use nsp_db::{SsRepo, UsersRepo};
    let (_dir, pool, driver) = sync_fixture().await;
    let cfg = NewvOlConfig {
        mgmt_secret: Some("test-secret".into()),
        ..Default::default()
    };
    let original = node("OLT221", "US", json!([["alice", 14519, 2000]]))
        .specs(&cfg, 0)
        .unwrap();
    driver.apply_legacy_users(&original).await.unwrap();
    for invalid in ["name", "method", "port", "rate"] {
        let mut specs = node(
            "OLT221",
            "US",
            json!([["bob", 14519, 2000], ["carol", 14520, 2000]]),
        )
        .specs(&cfg, 0)
        .unwrap();
        match invalid {
            "name" => specs[1].name = "bad name".into(),
            "method" => specs[1].method = "invalid".into(),
            "port" => specs[1].port = 13000,
            "rate" => specs[1].rate_kbps = 1_000_001,
            _ => unreachable!(),
        }
        // Check the apply boundary too: a malformed plan must never delete first.
        let result = apply_plan(
            &pool,
            &driver,
            Plan {
                apply: specs,
                remove: vec!["newvol-alice".into()],
            },
        )
        .await;
        assert!(result.is_err(), "{invalid}");
        assert!(
            UsersRepo::new(&pool)
                .get("newvol-alice")
                .await
                .unwrap()
                .is_some(),
            "{invalid} deleted holder"
        );
        assert_eq!(
            SsRepo::new(&pool).get_port("newvol-alice").await.unwrap(),
            Some(14519)
        );
        assert!(UsersRepo::new(&pool)
            .get("newvol-bob")
            .await
            .unwrap()
            .is_none());
    }
}

#[tokio::test]
async fn sync_skips_non_ol_and_out_of_range_ports() {
    let (_dir, pool, driver) = sync_fixture().await;
    let cfg = NewvOlConfig {
        mgmt_secret: Some("test-secret".into()),
        ..Default::default()
    };
    let mut local = node("OLT221", "US", json!([["local", 14519, 2000]]))
        .specs(&cfg, 0)
        .unwrap();
    local[0].user_id = "local".into();
    driver.apply_legacy_users(&local).await.unwrap();
    let incoming = node(
        "OLT221",
        "US",
        json!([
            ["bob", 14519, 2000],
            ["carol", 13000, 2000],
            ["dave", 14000, 2000]
        ]),
    )
    .specs(&cfg, 0)
    .unwrap();
    let plan = plan_sync(&pool, &driver, incoming).await.unwrap();
    assert!(plan.apply.is_empty() && plan.remove.is_empty());
    apply_plan(&pool, &driver, plan).await.unwrap();
    assert_eq!(
        nsp_db::SsRepo::new(&pool).get_port("local").await.unwrap(),
        Some(14519)
    );
}
