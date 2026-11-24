use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use nsp_db::UsersRepo;
use secrecy::SecretString;
use tempfile::TempDir;
use tower::ServiceExt;

use super::*;
use crate::newv::test_support::{self, RecordingBackend};

const KEY: &str = "shared-key";
const BACKEND: [u8; 4] = [43, 239, 85, 16];

struct Fixture {
    app: Router,
    wg: nsp_wg_driver::WgDriver,
    pool: nsp_db::Pool,
    backend: Arc<RecordingBackend>,
    _dir: TempDir,
}

async fn fixture(allow_from: Vec<ipnetwork::IpNetwork>) -> Fixture {
    fixture_with_rate(allow_from, 0).await
}

async fn fixture_with_rate(allow_from: Vec<ipnetwork::IpNetwork>, peer_rate_kbps: u32) -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let pool = nsp_db::open(&dir.path().join("t.db")).await.expect("db");
    let (wg, backend) = test_support::driver(&pool, "22.0.0.0/8").await;
    let state = Arc::new(PushState::new(
        pool.clone(),
        wg.clone(),
        SecretString::from(KEY),
        allow_from,
        peer_rate_kbps,
        None,
    ));
    Fixture {
        app: router(state),
        wg,
        pool,
        backend,
        _dir: dir,
    }
}

fn b64(key: [u8; 32]) -> String {
    base64::engine::general_purpose::STANDARD.encode(key)
}

fn future() -> i64 {
    chrono::Utc::now().timestamp() + 3600
}

async fn call(
    app: &Router,
    path: &str,
    auth: Option<&str>,
    from: [u8; 4],
    body: &str,
) -> (StatusCode, serde_json::Value) {
    let mut request = Request::post(path).header("content-type", "application/json; charset=utf-8");
    if let Some(auth) = auth {
        request = request.header("authorization", auth);
    }
    let mut request = request.body(Body::from(body.to_owned())).unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((from, 50000))));
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 16).await.unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

async fn add(f: &Fixture, key: [u8; 32], ip: &str, expire: i64) -> serde_json::Value {
    let body = serde_json::json!({ "public_key": b64(key), "allow_ip": ip, "expire_time": expire });
    call(
        &f.app,
        "/api/add_peer",
        Some(KEY),
        BACKEND,
        &body.to_string(),
    )
    .await
    .1
}

fn code(answer: &serde_json::Value) -> i64 {
    answer["code"].as_i64().unwrap()
}

async fn live_ip(f: &Fixture, key: [u8; 32]) -> Option<Ipv4Addr> {
    f.backend.peers.lock().await.get(&key).map(|p| p.allowed_ip)
}

#[tokio::test]
async fn add_peer_creates_a_user_with_one_peer_without_a_preshared_key() {
    let f = fixture(Vec::new()).await;
    let expire = future();

    let answer = add(&f, [1; 32], "22.65.229.155/32", expire).await;

    assert_eq!(
        answer,
        serde_json::json!({ "code": 200, "msg": "", "data": {} })
    );
    let user = UsersRepo::new(&f.pool)
        .get(&user_id(&[1; 32]))
        .await
        .unwrap()
        .expect("user");
    assert_eq!(user.expires_at, Some(expire));
    let live = f.backend.peers.lock().await.get(&[1; 32]).cloned().unwrap();
    assert_eq!(
        live.allowed_ip,
        "22.65.229.155".parse::<Ipv4Addr>().unwrap()
    );
    assert_eq!(live.preshared_key, None);
}

#[tokio::test]
async fn add_peer_renews_and_moves_without_duplicating() {
    let f = fixture(Vec::new()).await;
    add(&f, [1; 32], "22.0.0.10/32", future()).await;
    let later = future() + 100;

    assert_eq!(code(&add(&f, [1; 32], "22.0.0.10/32", later).await), 200);
    assert_eq!(code(&add(&f, [1; 32], "22.0.0.11/32", later).await), 200);

    let user = UsersRepo::new(&f.pool)
        .get(&user_id(&[1; 32]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(user.expires_at, Some(later));
    assert_eq!(nsp_db::WgRepo::new(&f.pool).list().await.unwrap().len(), 1);
    assert_eq!(
        live_ip(&f, [1; 32]).await,
        Some("22.0.0.11".parse().unwrap())
    );
}

#[tokio::test]
async fn add_peer_takes_an_address_over_from_another_pushed_key() {
    let f = fixture(Vec::new()).await;
    add(&f, [1; 32], "22.0.0.10/32", future()).await;

    assert_eq!(code(&add(&f, [2; 32], "22.0.0.10/32", future()).await), 200);

    assert_eq!(
        live_ip(&f, [2; 32]).await,
        Some("22.0.0.10".parse().unwrap())
    );
    assert_eq!(live_ip(&f, [1; 32]).await, None);
    assert!(UsersRepo::new(&f.pool)
        .get(&user_id(&[1; 32]))
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn add_peer_answers_newv_error_codes_and_changes_nothing() {
    let f = fixture(Vec::new()).await;
    let good = |key: &str, ip: &str, expire: i64| {
        serde_json::json!({ "public_key": key, "allow_ip": ip, "expire_time": expire }).to_string()
    };
    let key = b64([1; 32]);
    let cases = [
        (None, good(&key, "22.0.0.10/32", future()), 1003),
        (Some("wrong"), good(&key, "22.0.0.10/32", future()), 1003),
        (Some(KEY), "{".to_owned(), 1001),
        (Some(KEY), "{}".to_owned(), 1001),
        (Some(KEY), good(&key, "nope", future()), 1001),
        (Some(KEY), good(&key, "22.0.0.10", future()), 1001),
        (Some(KEY), good(&key, "22.0.0.0/24", future()), 1001),
        (Some(KEY), good("x", "22.0.0.10/32", future()), 1001),
        (Some(KEY), good(&key, "10.0.0.10/32", future()), 1001),
        (Some(KEY), good(&key, "22.0.0.10/32", 1), 1004),
    ];
    for (auth, body, expected) in cases {
        let (status, answer) = call(&f.app, "/api/add_peer", auth, BACKEND, &body).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(code(&answer), expected, "{body}: {answer}");
    }
    let (_, answer) = call(&f.app, "/api/add_peer", None, BACKEND, "{}").await;
    assert_eq!(answer["msg"], "字段无效");
    let (_, answer) = call(
        &f.app,
        "/api/add_peer",
        Some(KEY),
        BACKEND,
        &good(&key, "22.0.0.10/32", 1),
    )
    .await;
    assert_eq!(answer["msg"], "时间已失效");

    assert!(UsersRepo::new(&f.pool).list(None).await.unwrap().is_empty());
    assert!(f.backend.peers.lock().await.is_empty());
}

#[tokio::test]
async fn del_peer_removes_the_user_and_accepts_unknown_keys() {
    let f = fixture(Vec::new()).await;
    add(&f, [1; 32], "22.0.0.10/32", future()).await;
    let body = |key: [u8; 32]| serde_json::json!({ "public_key": b64(key) }).to_string();

    let (_, answer) = call(&f.app, "/api/del_peer", Some(KEY), BACKEND, &body([1; 32])).await;
    assert_eq!(code(&answer), 200);
    assert_eq!(live_ip(&f, [1; 32]).await, None);
    assert!(UsersRepo::new(&f.pool)
        .get(&user_id(&[1; 32]))
        .await
        .unwrap()
        .is_none());

    let (_, answer) = call(&f.app, "/api/del_peer", Some(KEY), BACKEND, &body([9; 32])).await;
    assert_eq!(code(&answer), 200);
    let (_, answer) = call(&f.app, "/api/del_peer", Some(KEY), BACKEND, "{}").await;
    assert_eq!(code(&answer), 1001);
    let (_, answer) = call(
        &f.app,
        "/api/del_peer",
        Some("wrong"),
        BACKEND,
        &body([9; 32]),
    )
    .await;
    assert_eq!(code(&answer), 1003);
}

#[tokio::test]
async fn sources_outside_the_allowlist_are_refused() {
    let f = fixture(vec!["43.239.85.16/32".parse().unwrap()]).await;
    let body = serde_json::json!({
        "public_key": b64([1; 32]), "allow_ip": "22.0.0.10/32", "expire_time": future()
    })
    .to_string();

    let (status, _) = call(&f.app, "/api/add_peer", Some(KEY), [198, 51, 100, 7], &body).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (_, answer) = call(&f.app, "/api/add_peer", Some(KEY), BACKEND, &body).await;
    assert_eq!(code(&answer), 200);
}

#[tokio::test]
async fn other_paths_are_not_served() {
    let f = fixture(Vec::new()).await;

    let (status, _) = call(&f.app, "/api/verify_peer", Some(KEY), BACKEND, "{}").await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn sweep_deletes_only_expired_module_users() {
    let f = fixture(Vec::new()).await;
    let users = UsersRepo::new(&f.pool);
    let now = chrono::Utc::now().timestamp();
    users
        .create("newv-old", "old", None, Some(now - 10))
        .await
        .unwrap();
    users
        .create("newv-live", "live", None, Some(now + 100))
        .await
        .unwrap();
    users
        .create("local-old", "local", None, Some(now - 10))
        .await
        .unwrap();

    assert_eq!(sweep_expired(&f.pool, now).await.unwrap(), 1);

    assert!(users.get("newv-old").await.unwrap().is_none());
    assert!(users.get("newv-live").await.unwrap().is_some());
    assert!(users.get("local-old").await.unwrap().is_some());
}

#[tokio::test]
async fn an_empty_key_admits_nobody() {
    let dir = tempfile::tempdir().unwrap();
    let pool = nsp_db::open(&dir.path().join("t.db")).await.unwrap();
    let (wg, _backend) = test_support::driver(&pool, "22.0.0.0/8").await;
    let app = router(Arc::new(PushState::new(
        pool,
        wg,
        SecretString::from(""),
        Vec::new(),
        0,
        None,
    )));
    let body = serde_json::json!({ "public_key": b64([1; 32]) }).to_string();

    for auth in [None, Some("")] {
        let (_, answer) = call(&app, "/api/del_peer", auth, BACKEND, &body).await;
        assert_eq!(code(&answer), 1003, "{auth:?}");
    }
}

#[tokio::test]
async fn answers_keep_the_newv_field_order() {
    let f = fixture(Vec::new()).await;
    let mut request = Request::post("/api/del_peer")
        .header("authorization", "wrong")
        .body(Body::from("{}"))
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((BACKEND, 50000))));

    let response = f.app.clone().oneshot(request).await.unwrap();
    let bytes = to_bytes(response.into_body(), 1 << 16).await.unwrap();

    assert_eq!(
        std::str::from_utf8(&bytes).unwrap(),
        r#"{"code":1003,"msg":"字段无效","data":{}}"#
    );
}

async fn peer_rate(f: &Fixture, key: [u8; 32]) -> u32 {
    let peers = nsp_db::WgRepo::new(&f.pool).list().await.unwrap();
    let peer = peers
        .iter()
        .find(|p| p.user_id.as_deref() == Some(user_id(&key).as_str()))
        .expect("peer");
    nsp_db::WgRepo::new(&f.pool)
        .get_rate(&peer.id)
        .await
        .unwrap()
}

#[tokio::test]
async fn pushed_peers_get_the_configured_rate() {
    let f = fixture_with_rate(Vec::new(), 30_000).await;

    assert_eq!(code(&add(&f, [1; 32], "22.0.0.10/32", future()).await), 200);
    assert_eq!(peer_rate(&f, [1; 32]).await, 30_000);

    // A repeat and a move keep it.
    assert_eq!(code(&add(&f, [1; 32], "22.0.0.10/32", future()).await), 200);
    assert_eq!(code(&add(&f, [1; 32], "22.0.0.11/32", future()).await), 200);
    assert_eq!(peer_rate(&f, [1; 32]).await, 30_000);
}

#[tokio::test]
async fn a_zero_rate_leaves_pushed_peers_unlimited() {
    let f = fixture(Vec::new()).await;

    add(&f, [1; 32], "22.0.0.10/32", future()).await;

    assert_eq!(peer_rate(&f, [1; 32]).await, 0);
}

#[tokio::test]
async fn start_up_aligns_existing_module_peers_to_the_rate() {
    let f = fixture(Vec::new()).await;
    add(&f, [1; 32], "22.0.0.10/32", future()).await;
    UsersRepo::new(&f.pool)
        .create("local", "local", None, None)
        .await
        .unwrap();
    let wg = f.wg.clone();
    let (local_peer, _) = wg
        .add_user_peer("local", nsp_wg_driver::UserPeerCreate::default())
        .await
        .unwrap();

    assert_eq!(align_rates(&f.pool, &wg, 30_000).await.unwrap(), 1);

    assert_eq!(peer_rate(&f, [1; 32]).await, 30_000);
    assert_eq!(
        nsp_db::WgRepo::new(&f.pool)
            .get_rate(&local_peer.id)
            .await
            .unwrap(),
        0,
        "users the module does not own keep their rate"
    );
    assert_eq!(align_rates(&f.pool, &wg, 30_000).await.unwrap(), 0);
}

async fn expire_now(pool: &nsp_db::Pool, key: [u8; 32]) {
    UsersRepo::new(pool)
        .update_expires_at(&user_id(&key), Some(chrono::Utc::now().timestamp() - 5))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_renewal_after_expiry_gets_its_address_back_before_any_reconcile() {
    let f = fixture(Vec::new()).await;
    let key = [1u8; 32];
    assert_eq!(code(&add(&f, key, "22.0.0.10/32", future()).await), OK);
    expire_now(&f.pool, key).await;
    // The expiry drops the peer row; the driver learns of it on the next
    // reconcile, which has not run yet.
    crate::expiry::run_once(&f.pool, None).await.unwrap();

    assert_eq!(code(&add(&f, key, "22.0.0.10/32", future()).await), OK);
    assert_eq!(live_ip(&f, key).await, Some(Ipv4Addr::new(22, 0, 0, 10)));
}

#[tokio::test]
async fn a_new_key_takes_an_expired_address_before_any_reconcile() {
    let f = fixture(Vec::new()).await;
    let (old, new) = ([1u8; 32], [2u8; 32]);
    assert_eq!(code(&add(&f, old, "22.0.0.10/32", future()).await), OK);
    expire_now(&f.pool, old).await;
    sweep_expired(&f.pool, chrono::Utc::now().timestamp())
        .await
        .unwrap();

    assert_eq!(code(&add(&f, new, "22.0.0.10/32", future()).await), OK);
    assert_eq!(live_ip(&f, new).await, Some(Ipv4Addr::new(22, 0, 0, 10)));
    assert_eq!(live_ip(&f, old).await, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renewals_racing_the_expiry_sweep_keep_their_users_and_peers() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let f = fixture(Vec::new()).await;
    let keys: Vec<[u8; 32]> = (1..=60u8).map(|i| [i; 32]).collect();
    for (i, key) in keys.iter().enumerate() {
        let ip = format!("22.0.1.{}/32", 10 + i);
        assert_eq!(code(&add(&f, *key, &ip, future()).await), OK);
        expire_now(&f.pool, *key).await;
    }

    // newv pushes the renewals right at the expiry, while both expiry jobs
    // run.
    let stop = Arc::new(AtomicBool::new(false));
    let sweeper = tokio::spawn({
        let (pool, stop) = (f.pool.clone(), stop.clone());
        async move {
            while !stop.load(Ordering::Relaxed) {
                sweep_expired(&pool, chrono::Utc::now().timestamp())
                    .await
                    .unwrap();
                crate::expiry::run_once(&pool, None).await.unwrap();
            }
        }
    });
    let mut answers = Vec::new();
    for (i, key) in keys.iter().enumerate() {
        let ip = format!("22.0.1.{}/32", 10 + i);
        answers.push(add(&f, *key, &ip, future()).await);
    }
    stop.store(true, Ordering::Relaxed);
    sweeper.await.unwrap();

    for (i, (key, answer)) in keys.iter().zip(&answers).enumerate() {
        assert_eq!(code(answer), OK, "renewal {i}: {answer}");
        let id = user_id(key);
        assert!(
            UsersRepo::new(&f.pool).get(&id).await.unwrap().is_some(),
            "renewal {i}: the sweep deleted the renewed user"
        );
        assert_eq!(
            f.wg.list_user_peers(&id).await.unwrap().len(),
            1,
            "renewal {i}: no peer"
        );
    }
}

/// Push latency with production-sized data (3000 users with a peer and
/// traffic totals, as on hk-4) while the runtime is busy, as the
/// userspace WireGuard workers keep it. Run with
/// `cargo test -p nsp --bin nsp push_latency -- --ignored --nocapture`.
#[ignore = "measurement"]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_latency_with_thousands_of_peers_on_a_busy_runtime() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    let f = fixture(Vec::new()).await;
    let mut tx = f.pool.begin().await.unwrap();
    for i in 0..3000u32 {
        let id = format!("newv-seed-{i}");
        let peer = format!("seed-peer-{i}");
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(&i.to_be_bytes());
        key[31] = 0xee;
        let ip = format!("22.1.{}.{}", i / 250, i % 250 + 1);
        sqlx::query("INSERT INTO users(id, name, created_at, wg_enabled, source, expires_at) VALUES (?, ?, 0, 1, 'newv', ?)")
            .bind(&id).bind(&id).bind(future()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO wg_peers(id, user_id, name, public_key, allowed_ip, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 0, 0)")
            .bind(&peer).bind(&id).bind(&id).bind(&key[..]).bind(&ip).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO wg_peer_traffic(peer_id, total_rx_bytes, total_tx_bytes, updated_at) VALUES (?, 1, 1, 0)")
            .bind(&peer).execute(&mut *tx).await.unwrap();
    }
    tx.commit().await.unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let busy: Vec<_> = (0..4)
        .map(|_| {
            let stop = stop.clone();
            tokio::spawn(async move {
                while !stop.load(Ordering::Relaxed) {
                    let t = Instant::now();
                    while t.elapsed() < Duration::from_micros(200) {
                        std::hint::spin_loop();
                    }
                    tokio::task::yield_now().await;
                }
            })
        })
        .collect();

    let mut took = Vec::new();
    for i in 0..20u8 {
        let mut key = [0x55u8; 32];
        key[0] = i;
        let t = Instant::now();
        let answer = add(&f, key, &format!("22.200.0.{}/32", 10 + i), future()).await;
        took.push(t.elapsed());
        assert_eq!(code(&answer), OK, "{answer}");
    }
    stop.store(true, Ordering::Relaxed);
    for task in busy {
        task.await.unwrap();
    }
    let avg = took.iter().sum::<Duration>() / took.len() as u32;
    let max = took.iter().max().unwrap();
    println!("PUSH LATENCY avg={avg:?} max={max:?}");
}

#[tokio::test]
async fn an_address_held_by_a_peer_without_a_user_is_refused() {
    let f = fixture(Vec::new()).await;
    sqlx::query(
        "INSERT INTO wg_peers(id, user_id, public_key, allowed_ip, created_at, updated_at)
         VALUES ('ownerless', NULL, ?, '22.0.0.30', 0, 0)",
    )
    .bind(&[9u8; 32][..])
    .execute(&f.pool)
    .await
    .unwrap();

    let answer = add(&f, [3; 32], "22.0.0.30/32", future()).await;

    assert_eq!(code(&answer), BAD_DATA, "{answer}");
    assert!(
        answer["msg"].as_str().unwrap().contains("does not own"),
        "{answer}"
    );
    let holder = WgRepo::new(&f.pool).get("ownerless").await.unwrap();
    assert_eq!(holder.unwrap().allowed_ip, "22.0.0.30");
}

#[tokio::test]
async fn an_address_held_by_another_modules_user_is_refused() {
    let f = fixture(Vec::new()).await;
    let ip = Ipv4Addr::new(22, 0, 0, 31);
    UsersRepo::new(&f.pool)
        .create("local-u", "local", None, None)
        .await
        .unwrap();
    let (local, _) =
        f.wg.add_user_peer(
            "local-u",
            UserPeerCreate {
                allowed_ip: Some(ip),
                ..UserPeerCreate::default()
            },
        )
        .await
        .unwrap();

    let answer = add(&f, [4; 32], "22.0.0.31/32", future()).await;

    assert_eq!(code(&answer), BAD_DATA, "{answer}");
    assert!(
        answer["msg"].as_str().unwrap().contains("does not own"),
        "{answer}"
    );
    assert_eq!(f.wg.get_peer(&local.id).await.unwrap().allowed_ip, ip);
}
