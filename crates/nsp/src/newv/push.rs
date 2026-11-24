//! The backend's peer pushes, `POST /api/add_peer` and `POST /api/del_peer`,
//! answered like the newv `httpService`: always HTTP 200 with
//! `{"code", "msg", "data": {}}`.
//!
//! Each pushed public key becomes one local user, `newv-<hex key>`, holding
//! one WireGuard peer at the pushed address, without a pre-shared key, and
//! expiring at the pushed time.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::{
    body::Bytes,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use base64::Engine as _;
use ipnetwork::{IpNetwork, Ipv4Network};
use nsp_core::ReconcilerHandle;
use nsp_db::{Pool, UsersRepo, WgRepo};
use nsp_wg_driver::{UserPeerCreate, WgDriver};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;

#[cfg(test)]
mod tests;

/// Id prefix of the users this module owns.
pub(crate) const USER_PREFIX: &str = "newv-";

const OK: i64 = 200;
const BAD_DATA: i64 = 1001;
const BAD_AUTH: i64 = 1003;
const EXPIRED: i64 = 1004;

pub(crate) struct PushState {
    pool: Pool,
    wg: WgDriver,
    verify_key: SecretString,
    allow_from: Vec<IpNetwork>,
    /// Rate limit of every pushed peer in kbit/s; 0 is unlimited.
    peer_rate_kbps: u32,
    reconciler: Option<ReconcilerHandle>,
    /// Serializes pushes, so a push is applied as a whole before the next.
    lock: Mutex<()>,
}

impl PushState {
    pub(crate) fn new(
        pool: Pool,
        wg: WgDriver,
        verify_key: SecretString,
        allow_from: Vec<IpNetwork>,
        peer_rate_kbps: u32,
        reconciler: Option<ReconcilerHandle>,
    ) -> Self {
        Self {
            pool,
            wg,
            verify_key,
            allow_from,
            peer_rate_kbps,
            reconciler,
            lock: Mutex::new(()),
        }
    }
}

pub(crate) fn router(state: Arc<PushState>) -> Router {
    Router::new()
        .route("/api/add_peer", post(add_peer))
        .route("/api/del_peer", post(del_peer))
        .with_state(state)
}

pub(crate) fn user_id(public_key: &[u8; 32]) -> String {
    format!("{USER_PREFIX}{}", hex::encode(public_key))
}

/// True when `allow` is empty or one of its networks holds `ip`.
pub(crate) fn source_allowed(allow: &[IpNetwork], ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    allow.is_empty() || allow.iter().any(|net| net.contains(ip))
}

/// The newv answer, with its fields in newv's order.
#[derive(Serialize)]
struct Answer {
    code: i64,
    msg: String,
    data: serde_json::Map<String, serde_json::Value>,
}

fn answer(code: i64, msg: impl Into<String>) -> Response {
    Json(Answer {
        code,
        msg: msg.into(),
        data: serde_json::Map::new(),
    })
    .into_response()
}

/// Source and `Authorization` checks shared by both routes; `Some` is the
/// rejection to send.
fn reject(state: &PushState, from: SocketAddr, headers: &HeaderMap) -> Option<Response> {
    if !source_allowed(&state.allow_from, from.ip()) {
        return Some(StatusCode::FORBIDDEN.into_response());
    }
    let given = headers
        .get(axum::http::header::AUTHORIZATION)
        .map(|value| value.as_bytes())
        .unwrap_or_default();
    let expected = state.verify_key.expose_secret().as_bytes();
    // An empty key would admit requests without the header; fail closed.
    if expected.is_empty() || !bool::from(given.ct_eq(expected)) {
        return Some(answer(BAD_AUTH, "字段无效"));
    }
    None
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AddPeer {
    public_key: String,
    allow_ip: String,
    expire_time: i64,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct DelPeer {
    public_key: String,
}

fn parse_key(encoded: &str) -> Result<[u8; 32], String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|err| err.to_string())?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| format!("public key must be 32 bytes, got {}", bytes.len()))
}

fn parse_address(cidr: &str) -> Result<Ipv4Addr, String> {
    let net: Ipv4Network = cidr
        .parse()
        .map_err(|_| format!("invalid CIDR address: {cidr}"))?;
    if net.prefix() != 32 || !cidr.contains('/') {
        return Err(format!("allow_ip must be a single /32 address: {cidr}"));
    }
    Ok(net.ip())
}

async fn add_peer(
    State(state): State<Arc<PushState>>,
    ConnectInfo(from): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(response) = reject(&state, from, &headers) {
        return response;
    }
    let push: AddPeer = match serde_json::from_slice(&body) {
        Ok(push) => push,
        Err(err) => return answer(BAD_DATA, err.to_string()),
    };
    let address = match parse_address(&push.allow_ip) {
        Ok(address) => address,
        Err(msg) => return answer(BAD_DATA, msg),
    };
    let key = match parse_key(&push.public_key) {
        Ok(key) => key,
        Err(msg) => return answer(BAD_DATA, msg),
    };
    if push.expire_time <= chrono::Utc::now().timestamp() {
        return answer(EXPIRED, "时间已失效");
    }
    let _guard = state.lock.lock().await;
    match apply_add(&state, key, address, push.expire_time).await {
        Ok(()) => answer(OK, ""),
        Err(msg) => {
            tracing::warn!(%address, error = %msg, "newv: add_peer failed");
            answer(BAD_DATA, msg)
        }
    }
}

async fn apply_add(
    state: &PushState,
    key: [u8; 32],
    address: Ipv4Addr,
    expire_time: i64,
) -> Result<(), String> {
    let id = user_id(&key);
    let users = UsersRepo::new(&state.pool);
    // Renew before reading the user's peers. An expiry job that runs after
    // this keeps the user and its peer; one that ran before deleted the user
    // (then it is created here) or its peer (then the peer is added again).
    let created = !users
        .update_expires_at(&id, Some(expire_time))
        .await
        .map_err(|err| err.to_string())?;

    // Read only this user's peers and the address's holder: newv pushes in
    // bursts, and reading every peer per push made pushes queue past newv's
    // timeout on nodes with thousands of users.
    let peers = WgRepo::new(&state.pool);
    let current = peers
        .list_by_user(&id)
        .await
        .map_err(|err| err.to_string())?;
    let holder = peers
        .get_by_allowed_ip(&address.to_string())
        .await
        .map_err(|err| err.to_string())?;
    if let Some(holder) = holder {
        // A peer without a user belongs to no module: treat it as foreign.
        let owner = holder.user_id.unwrap_or_default();
        if owner != id {
            // WireGuard gives an address to the last peer configured with
            // it; newv relied on that when the backend reassigned one.
            if !owner.starts_with(USER_PREFIX) {
                return Err(format!(
                    "{address} is held by a peer this module does not own"
                ));
            }
            remove_user(state, &owner).await?;
        }
    }
    if let [peer] = current.as_slice() {
        if peer.public_key == key && peer.allowed_ip == address.to_string() {
            return apply_rate(state, &peer.id).await;
        }
    }

    if created {
        let name = base64::engine::general_purpose::STANDARD.encode(key);
        users
            .create(&id, &name, Some("newv"), Some(expire_time))
            .await
            .map_err(|err| err.to_string())?;
    }
    for peer in current {
        state
            .wg
            .delete_user_peer(&id, &peer.id)
            .await
            .map_err(|err| err.to_string())?;
    }
    let added = state
        .wg
        .add_user_peer(
            &id,
            UserPeerCreate {
                public_key: Some(key),
                allowed_ip: Some(address),
                without_preshared_key: true,
                ..UserPeerCreate::default()
            },
        )
        .await;
    let peer = match added {
        Ok((peer, _)) => peer,
        Err(err) => {
            if created {
                let _ = users.delete(&id).await;
            }
            return Err(err.to_string());
        }
    };
    apply_rate(state, &peer.id).await
}

/// Give a pushed peer the configured rate when it has another one, and
/// apply the stored rates to tc.
async fn apply_rate(state: &PushState, peer_id: &str) -> Result<(), String> {
    let repo = WgRepo::new(&state.pool);
    let current = repo
        .get_rate(peer_id)
        .await
        .map_err(|err| err.to_string())?;
    if current == state.peer_rate_kbps {
        return Ok(());
    }
    repo.set_rate(peer_id, state.peer_rate_kbps)
        .await
        .map_err(|err| err.to_string())?;
    state
        .wg
        .apply_rate_caps()
        .await
        .map_err(|err| err.to_string())
}

async fn del_peer(
    State(state): State<Arc<PushState>>,
    ConnectInfo(from): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(response) = reject(&state, from, &headers) {
        return response;
    }
    let push: DelPeer = match serde_json::from_slice(&body) {
        Ok(push) => push,
        Err(err) => return answer(BAD_DATA, err.to_string()),
    };
    let key = match parse_key(&push.public_key) {
        Ok(key) => key,
        Err(msg) => return answer(BAD_DATA, msg),
    };
    let _guard = state.lock.lock().await;
    match remove_user(&state, &user_id(&key)).await {
        Ok(()) => answer(OK, ""),
        Err(msg) => {
            tracing::warn!(error = %msg, "newv: del_peer failed");
            answer(BAD_DATA, msg)
        }
    }
}

/// Remove a module user's peers from the data plane, then the user.
async fn remove_user(state: &PushState, id: &str) -> Result<(), String> {
    let peers = WgRepo::new(&state.pool)
        .list_by_user(id)
        .await
        .map_err(|err| err.to_string())?;
    for peer in peers {
        state
            .wg
            .delete_user_peer(id, &peer.id)
            .await
            .map_err(|err| err.to_string())?;
    }
    UsersRepo::new(&state.pool)
        .delete(id)
        .await
        .map_err(|err| err.to_string())?;
    if let Some(reconciler) = &state.reconciler {
        reconciler.notify();
    }
    Ok(())
}

/// Give every peer of the module's users the configured rate, for a rate
/// changed since they were pushed. Returns the number of peers changed.
pub(crate) async fn align_rates(
    pool: &Pool,
    wg: &WgDriver,
    rate_kbps: u32,
) -> Result<usize, String> {
    let repo = WgRepo::new(pool);
    let mut changed = 0;
    for peer in repo.list().await.map_err(|err| err.to_string())? {
        let owned = peer
            .user_id
            .as_deref()
            .is_some_and(|id| id.starts_with(USER_PREFIX));
        if owned && peer.rate_kbps != rate_kbps {
            repo.set_rate(&peer.id, rate_kbps)
                .await
                .map_err(|err| err.to_string())?;
            changed += 1;
        }
    }
    if changed > 0 {
        wg.apply_rate_caps().await.map_err(|err| err.to_string())?;
    }
    Ok(changed)
}

/// Delete the module's users whose expiry has passed at `now`. Their peers
/// go with them (foreign key cascade); the reconciler removes any still
/// live. Returns the number deleted.
pub(crate) async fn sweep_expired(pool: &Pool, now: i64) -> nsp_db::Result<usize> {
    let users = UsersRepo::new(pool);
    let mut deleted = 0;
    for user in users.list(None).await? {
        let expired = user.expires_at.is_some_and(|at| at <= now);
        if expired
            && user.id.starts_with(USER_PREFIX)
            && users.delete_expired(&user.id, now).await?
        {
            deleted += 1;
        }
    }
    Ok(deleted)
}
