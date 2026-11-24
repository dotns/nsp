//! Repository stubs. Each struct wraps a `&Pool` borrow for per-request use.

use crate::Pool;
use nsp_core::crypto::DataKey;
use rand::RngCore as _;
use sha2::{Digest, Sha256};

pub struct UsersRepo<'a> {
    pub pool: &'a Pool,
}

pub struct SsRepo<'a> {
    pub pool: &'a Pool,
}

pub struct WgRepo<'a> {
    pub pool: &'a Pool,
    data_key: Option<DataKey>,
}

pub struct ProxyRepo<'a> {
    pub pool: &'a Pool,
}

pub struct ServerConfigRepo<'a> {
    pub pool: &'a Pool,
}

pub struct AuditRepo<'a> {
    pub pool: &'a Pool,
}

/// Raw row as persisted in `tc_rules`.
#[derive(Debug, Clone)]
pub struct TcRuleRow {
    pub id: String,
    pub owner: String,
    pub class_dev: String,
    pub redirect_from: Option<String>,
    pub parent: String,
    pub direction: String,
    pub class_id: i64,
    pub rate_kbps: i64,
    pub filter_kind: String,
    pub filter_protocol: String,
    pub filter_prio: i64,
    pub filter_handle: i64,
    pub filter_spec: String,
    pub comment_tag: String,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Input row for replacing an owner's desired traffic-control state.
#[derive(Debug, Clone)]
pub struct TcRuleInsert {
    pub id: String,
    pub owner: String,
    pub class_dev: String,
    pub redirect_from: Option<String>,
    pub parent: String,
    pub direction: String,
    pub class_id: i64,
    pub rate_kbps: i64,
    pub filter_kind: String,
    pub filter_protocol: String,
    pub filter_prio: i64,
    pub filter_handle: i64,
    pub filter_spec: String,
    pub comment_tag: String,
}

type TcRuleTuple = (
    String,
    String,
    String,
    Option<String>,
    String,
    String,
    i64,
    i64,
    String,
    String,
    i64,
    i64,
    String,
    String,
    i64,
    i64,
);

/// Whether two rows hold the same rule, ignoring timestamps.
fn same_tc_rule(a: &TcRuleRow, b: &TcRuleRow) -> bool {
    a.id == b.id
        && a.owner == b.owner
        && a.class_dev == b.class_dev
        && a.redirect_from == b.redirect_from
        && a.parent == b.parent
        && a.direction == b.direction
        && a.class_id == b.class_id
        && a.rate_kbps == b.rate_kbps
        && a.filter_kind == b.filter_kind
        && a.filter_protocol == b.filter_protocol
        && a.filter_prio == b.filter_prio
        && a.filter_handle == b.filter_handle
        && a.filter_spec == b.filter_spec
        && a.comment_tag == b.comment_tag
}

fn tc_rule_row_from_tuple(t: TcRuleTuple) -> TcRuleRow {
    let (
        id,
        owner,
        class_dev,
        redirect_from,
        parent,
        direction,
        class_id,
        rate_kbps,
        filter_kind,
        filter_protocol,
        filter_prio,
        filter_handle,
        filter_spec,
        comment_tag,
        created_at,
        updated_at,
    ) = t;
    TcRuleRow {
        id,
        owner,
        class_dev,
        redirect_from,
        parent,
        direction,
        class_id,
        rate_kbps,
        filter_kind,
        filter_protocol,
        filter_prio,
        filter_handle,
        filter_spec,
        comment_tag,
        created_at,
        updated_at,
    }
}

pub struct TcRulesRepo<'a> {
    pub pool: &'a Pool,
}

impl<'a> TcRulesRepo<'a> {
    pub fn new(pool: &'a Pool) -> Self {
        Self { pool }
    }

    /// Replace one owner's rows in a single transaction. Other owners are
    /// intentionally untouched. Rows already stored as given are left as
    /// they are, so a call that changes one rule writes one row.
    pub async fn replace_owner(
        &self,
        owner: &str,
        inserts: Vec<TcRuleInsert>,
    ) -> crate::Result<Vec<TcRuleRow>> {
        let now = chrono::Utc::now().timestamp();
        // Take the write lock up front: this transaction reads the rows it
        // then rewrites, and a deferred one fails with SQLITE_BUSY_SNAPSHOT
        // when another writer commits in between.
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        let existing: Vec<TcRuleTuple> = sqlx::query_as(
            "SELECT id, owner, class_dev, redirect_from, parent, direction, class_id, rate_kbps,
                    filter_kind, filter_protocol, filter_prio, filter_handle, filter_spec,
                    comment_tag, created_at, updated_at
               FROM tc_rules
              WHERE owner = ?",
        )
        .bind(owner)
        .fetch_all(&mut *tx)
        .await?;
        let existing: std::collections::HashMap<String, TcRuleRow> = existing
            .into_iter()
            .map(tc_rule_row_from_tuple)
            .map(|row| (row.id.clone(), row))
            .collect();
        let wanted: std::collections::HashSet<&str> =
            inserts.iter().map(|insert| insert.id.as_str()).collect();

        for id in existing.keys().filter(|id| !wanted.contains(id.as_str())) {
            sqlx::query("DELETE FROM tc_rules WHERE id = ?")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }

        let mut out = Vec::with_capacity(inserts.len());
        for insert in inserts {
            let stored = existing.get(&insert.id);
            let row = TcRuleRow {
                id: insert.id,
                owner: insert.owner,
                class_dev: insert.class_dev,
                redirect_from: insert.redirect_from,
                parent: insert.parent,
                direction: insert.direction,
                class_id: insert.class_id,
                rate_kbps: insert.rate_kbps,
                filter_kind: insert.filter_kind,
                filter_protocol: insert.filter_protocol,
                filter_prio: insert.filter_prio,
                filter_handle: insert.filter_handle,
                filter_spec: insert.filter_spec,
                comment_tag: insert.comment_tag,
                created_at: stored.map_or(now, |s| s.created_at),
                updated_at: stored.map_or(now, |s| s.updated_at),
            };
            match stored {
                Some(stored) if same_tc_rule(stored, &row) => {}
                Some(_) => {
                    sqlx::query(
                        "UPDATE tc_rules
                            SET owner = ?, class_dev = ?, redirect_from = ?, parent = ?, direction = ?,
                                class_id = ?, rate_kbps = ?, filter_kind = ?, filter_protocol = ?,
                                filter_prio = ?, filter_handle = ?, filter_spec = ?, comment_tag = ?,
                                updated_at = ?
                          WHERE id = ?",
                    )
                    .bind(&row.owner)
                    .bind(&row.class_dev)
                    .bind(row.redirect_from.as_deref())
                    .bind(&row.parent)
                    .bind(&row.direction)
                    .bind(row.class_id)
                    .bind(row.rate_kbps)
                    .bind(&row.filter_kind)
                    .bind(&row.filter_protocol)
                    .bind(row.filter_prio)
                    .bind(row.filter_handle)
                    .bind(&row.filter_spec)
                    .bind(&row.comment_tag)
                    .bind(now)
                    .bind(&row.id)
                    .execute(&mut *tx)
                    .await?;
                    out.push(TcRuleRow {
                        updated_at: now,
                        ..row
                    });
                    continue;
                }
                None => {
                    sqlx::query(
                        "INSERT INTO tc_rules(
                            id, owner, class_dev, redirect_from, parent, direction, class_id, rate_kbps,
                            filter_kind, filter_protocol, filter_prio, filter_handle, filter_spec,
                            comment_tag, created_at, updated_at
                         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    )
                    .bind(&row.id)
                    .bind(&row.owner)
                    .bind(&row.class_dev)
                    .bind(row.redirect_from.as_deref())
                    .bind(&row.parent)
                    .bind(&row.direction)
                    .bind(row.class_id)
                    .bind(row.rate_kbps)
                    .bind(&row.filter_kind)
                    .bind(&row.filter_protocol)
                    .bind(row.filter_prio)
                    .bind(row.filter_handle)
                    .bind(&row.filter_spec)
                    .bind(&row.comment_tag)
                    .bind(now)
                    .bind(now)
                    .execute(&mut *tx)
                    .await?;
                }
            }
            out.push(row);
        }

        tx.commit().await?;
        Ok(out)
    }

    pub async fn list(&self, owner: Option<&str>) -> crate::Result<Vec<TcRuleRow>> {
        let rows: Vec<TcRuleTuple> = if let Some(owner) = owner {
            sqlx::query_as(
                "SELECT id, owner, class_dev, redirect_from, parent, direction, class_id, rate_kbps,
                        filter_kind, filter_protocol, filter_prio, filter_handle, filter_spec,
                        comment_tag, created_at, updated_at
                   FROM tc_rules
                  WHERE owner = ?
                  ORDER BY owner ASC, class_dev ASC, parent ASC, filter_prio ASC, filter_handle ASC",
            )
            .bind(owner)
            .fetch_all(self.pool)
            .await?
        } else {
            sqlx::query_as(
                "SELECT id, owner, class_dev, redirect_from, parent, direction, class_id, rate_kbps,
                        filter_kind, filter_protocol, filter_prio, filter_handle, filter_spec,
                        comment_tag, created_at, updated_at
                   FROM tc_rules
                  ORDER BY owner ASC, class_dev ASC, parent ASC, filter_prio ASC, filter_handle ASC",
            )
            .fetch_all(self.pool)
            .await?
        };
        Ok(rows.into_iter().map(tc_rule_row_from_tuple).collect())
    }

    pub async fn delete_owner(&self, owner: &str) -> crate::Result<u64> {
        let result = sqlx::query("DELETE FROM tc_rules WHERE owner = ?")
            .bind(owner)
            .execute(self.pool)
            .await?;
        Ok(result.rows_affected())
    }
}

impl<'a> ServerConfigRepo<'a> {
    pub fn new(pool: &'a Pool) -> Self {
        Self { pool }
    }

    /// Fetch a config value by key. Returns `None` when absent.
    pub async fn get(&self, key: &str) -> crate::Result<Option<Vec<u8>>> {
        let row: Option<(Vec<u8>,)> =
            sqlx::query_as("SELECT value FROM server_config WHERE key = ?")
                .bind(key)
                .fetch_optional(self.pool)
                .await?;
        Ok(row.map(|(v,)| v))
    }

    /// Upsert a config value.
    pub async fn set(&self, key: &str, value: &[u8]) -> crate::Result<()> {
        sqlx::query(
            "INSERT INTO server_config(key, value) VALUES (?, ?)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )
        .bind(key)
        .bind(value)
        .execute(self.pool)
        .await?;
        Ok(())
    }

    pub async fn tunnel_lookup_pepper_or_init(&self) -> crate::Result<[u8; 32]> {
        const KEY: &str = "tunnel.lookup_pepper";
        if let Some(value) = self.get(KEY).await? {
            return fixed_32(value, KEY);
        }

        let mut pepper = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut pepper);
        sqlx::query("INSERT OR IGNORE INTO server_config(key, value) VALUES (?, ?)")
            .bind(KEY)
            .bind(pepper.as_slice())
            .execute(self.pool)
            .await?;

        let value = self.get(KEY).await?.ok_or_else(|| {
            crate::DbError::Invalid("tunnel.lookup_pepper init failed".to_owned())
        })?;
        fixed_32(value, KEY)
    }
}

/// Origin of a user row. Used as a structural ownership boundary so
/// the local admin API and the reverse-API control reconciler stay
/// in their own lanes — see migration `0003_users_source.sql`.
#[derive(
    Debug, Clone, Copy, Default, Eq, PartialEq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum UserSource {
    /// Created by an admin via `/api/users`. The control reconciler
    /// must never touch these rows.
    #[default]
    Local,
    /// Created/maintained by the reverse-API control center. Local
    /// PATCH/DELETE handlers refuse to touch these rows.
    Control,
}

impl UserSource {
    #[must_use]
    pub fn as_tag(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Control => "control",
        }
    }

    #[must_use]
    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "local" => Some(Self::Local),
            "control" => Some(Self::Control),
            _ => None,
        }
    }
}

/// A user row decoupled from any protocol enablement. Consumers join
/// with `ss_credentials` / `wg_peers` separately via the per-protocol
/// repos when they need the encrypted key material.
#[derive(Debug, Clone)]
pub struct UserRow {
    pub id: String,
    pub name: String,
    pub created_at: i64,
    pub ss_enabled: bool,
    pub wg_enabled: bool,
    pub proxy_enabled: bool,
    pub note: Option<String>,
    pub source: UserSource,
    /// Soft-expiry deadline as epoch seconds, or `None` for "never
    /// expires". When the periodic expiry tick (see
    /// `crates/nsp/src/expiry.rs`) observes a row whose `expires_at`
    /// has passed, it clears every protocol enable flag in a single
    /// UPDATE and writes one audit row per affected user.
    pub expires_at: Option<i64>,
}

type UserTuple = (
    String,
    String,
    i64,
    i64,
    i64,
    i64,
    Option<String>,
    String,
    Option<i64>,
);

/// Result of one tick of [`UsersRepo::expire_due`]. The repo handles
/// every mutation against `users`, `wg_peers`, and `proxy_credentials`
/// itself; callers emit exactly one `user.expired` audit row per id in
/// `changed_user_ids`. Rows whose state was already fully clean are
/// filtered out here, not by the caller.
#[derive(Debug, Default, Clone)]
pub struct ExpireSweep {
    pub changed_user_ids: Vec<String>,
}

fn user_row_from_tuple(t: UserTuple) -> UserRow {
    let (id, name, created_at, ss_enabled, wg_enabled, proxy_enabled, note, source, expires_at) = t;
    UserRow {
        id,
        name,
        created_at,
        ss_enabled: ss_enabled != 0,
        wg_enabled: wg_enabled != 0,
        proxy_enabled: proxy_enabled != 0,
        note,
        // Unknown tags shouldn't exist in production, but if they do
        // we treat them as Local to avoid the control reconciler
        // accidentally adopting and deleting them.
        source: UserSource::from_tag(&source).unwrap_or(UserSource::Local),
        expires_at,
    }
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Database(db_err) => {
            let code = db_err.code();
            matches!(code.as_deref(), Some("2067" | "1555" | "23000"))
        }
        _ => false,
    }
}

fn is_ss_port_invariant_violation(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Database(db_err) => db_err.message().contains("ss_port_invariant"),
        _ => false,
    }
}

fn managed_constraint(error: sqlx::Error) -> crate::DbError {
    if is_unique_violation(&error) || is_ss_port_invariant_violation(&error) {
        crate::DbError::Invalid("invalid managed user".into())
    } else {
        crate::DbError::Sqlx(error)
    }
}

fn managed_key(value: &str, expected: usize) -> crate::Result<Vec<u8>> {
    // The pure wire contract has already validated canonical base64; decode without issuance.
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut decoded = Vec::with_capacity(expected);
    let mut bits = 0u32;
    let mut count = 0;
    for byte in value.bytes().take_while(|byte| *byte != b'=') {
        let index = ALPHABET
            .iter()
            .position(|candidate| *candidate == byte)
            .ok_or_else(|| crate::DbError::Invalid("invalid supplied key".into()))?;
        bits = (bits << 6) | index as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            decoded.push((bits >> count) as u8);
        }
    }
    if decoded.len() != expected {
        return Err(crate::DbError::Invalid(
            "invalid supplied key length".into(),
        ));
    }
    Ok(decoded)
}

fn managed_key32(value: &str) -> crate::Result<[u8; 32]> {
    fixed_32(managed_key(value, 32)?, "supplied key")
}

impl<'a> UsersRepo<'a> {
    #[cfg(debug_assertions)]
    pub fn standalone_issuance_count(&self, increment: bool) -> usize {
        use std::{
            collections::HashMap,
            path::PathBuf,
            sync::{Mutex, OnceLock},
        };
        static COUNTS: OnceLock<Mutex<HashMap<PathBuf, usize>>> = OnceLock::new();
        let mut counts = COUNTS
            .get_or_init(Mutex::default)
            .lock()
            .expect("issuance counters");
        let count = counts
            .entry(self.pool.connect_options().get_filename().to_owned())
            .or_default();
        if increment {
            *count += 1;
        }
        *count
    }

    /// Database identity also keys the shared mutation guards across pool clones.
    pub fn mutation_mutex(&self, user_id: Option<&str>) -> std::sync::Arc<tokio::sync::Mutex<()>> {
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex, OnceLock, Weak};
        type Locks = HashMap<(std::path::PathBuf, Option<String>), Weak<tokio::sync::Mutex<()>>>;
        static LOCKS: OnceLock<Mutex<Locks>> = OnceLock::new();
        let mut locks = LOCKS
            .get_or_init(Mutex::default)
            .lock()
            .expect("mutation locks");
        locks.retain(|_, lock| lock.strong_count() > 0);
        let identity = (
            self.pool.connect_options().get_filename().to_owned(),
            user_id.map(str::to_owned),
        );
        if let Some(lock) = locks.get(&identity).and_then(Weak::upgrade) {
            return lock;
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(identity, Arc::downgrade(&lock));
        lock
    }

    /// Persist supplied grants, desired intent and pending runtime removals together.
    /// The caller holds the node guard, user guard and driver mutation guards.
    pub async fn project_managed_user(
        &self,
        key: &DataKey,
        user_id: &str,
        desired: Option<&nsp_core::managed::RichUser>,
        addresses: (&str, &[std::net::Ipv4Addr]),
        now: i64,
        preserve_intent: bool,
    ) -> crate::Result<bool> {
        use std::collections::BTreeSet;
        use std::net::Ipv4Addr;
        let invalid = || crate::DbError::Invalid("invalid managed user".into());
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        // Acquire SQLite's write reservation before validating node-wide uniqueness.
        sqlx::query("UPDATE managed_control_state SET outcome_sequence = outcome_sequence WHERE singleton = 1")
            .execute(&mut *tx).await?;
        let source: Option<(String,)> = sqlx::query_as("SELECT source FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
        if source.as_ref().is_some_and(|(source,)| source != "control") {
            return Err(invalid());
        }
        let content = desired
            .map(serde_json::to_value)
            .transpose()
            .map_err(|_| invalid())?;
        let digest = content
            .as_ref()
            .map(|content| {
                nsp_core::managed::hash_users(&serde_json::Value::Array(vec![content.clone()]))
            })
            .transpose()
            .map_err(|_| invalid())?;
        let expiry_key = format!("managed.expired.{user_id}");
        let expired: Option<(Vec<u8>,)> =
            sqlx::query_as("SELECT value FROM server_config WHERE key = ?")
                .bind(&expiry_key)
                .fetch_optional(&mut *tx)
                .await?;
        let latched = expired
            .map(|(value,)| serde_json::from_slice::<u64>(&value).map_err(|_| invalid()))
            .transpose()?;
        let expiry = desired.and_then(|user| *user.expires_at());
        let extended = latched.is_some_and(|old| expiry.is_none_or(|new| new > old));
        let active = desired.is_some()
            && expiry.is_none_or(|expires| expires > now.max(0) as u64)
            && (latched.is_none() || extended);
        let mut peer_keys = Vec::new();
        if let Some(user) = desired {
            if user.id() != user_id || expiry.is_some_and(|expiry| expiry > i64::MAX as u64) {
                return Err(invalid());
            }
            let mut ips = BTreeSet::new();
            let mut peer_ids = BTreeSet::new();
            let mut public_keys = BTreeSet::new();
            let (subnet, reserved) = addresses;
            let network = if user.wg_peers().is_empty() {
                None
            } else {
                let (ip, prefix) = subnet.split_once('/').ok_or_else(invalid)?;
                let ip: Ipv4Addr = ip.parse().map_err(|_| invalid())?;
                let prefix: u32 = prefix.parse().map_err(|_| invalid())?;
                if prefix > 32 {
                    return Err(invalid());
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                Some((u32::from(ip) & mask, mask))
            };
            let occupied: Vec<(String,)> = sqlx::query_as(
                "SELECT allowed_ip FROM wg_peers WHERE user_id IS NULL OR user_id != ?",
            )
            .bind(user_id)
            .fetch_all(&mut *tx)
            .await?;
            let mut occupied: BTreeSet<Ipv4Addr> = occupied
                .into_iter()
                .filter_map(|(ip,)| ip.strip_suffix("/32").unwrap_or(&ip).parse().ok())
                .collect();
            // Expiry removes usable rows, while authoritative intent retains its address claims.
            let intents: Vec<(Vec<u8>,)> = sqlx::query_as(
                "SELECT sealed_content FROM managed_desired_users WHERE user_id != ?",
            )
            .bind(user_id)
            .fetch_all(&mut *tx)
            .await?;
            for (sealed,) in intents {
                let plaintext = key.open(&sealed).map_err(|_| invalid())?;
                let intent: nsp_core::managed::RichUser =
                    serde_json::from_slice(&plaintext).map_err(|_| invalid())?;
                for peer in intent.wg_peers() {
                    occupied.insert(peer.allowed_ip().parse().map_err(|_| invalid())?);
                }
            }
            for peer in user.wg_peers() {
                let ip: Ipv4Addr = peer.allowed_ip().parse().map_err(|_| invalid())?;
                let (network, mask) = network.ok_or_else(invalid)?;
                if u32::from(ip) & mask != network
                    || reserved.contains(&ip)
                    || occupied.contains(&ip)
                    || !ips.insert(ip)
                    || !peer_ids.insert(peer.id())
                    || *peer.rate_kbps() > 1_000_000
                {
                    return Err(invalid());
                }
                let public_key = managed_key32(peer.public_key())?;
                if !public_keys.insert(public_key) {
                    return Err(invalid());
                }
                let owner: Option<(Option<String>,)> =
                    sqlx::query_as("SELECT user_id FROM wg_peers WHERE id = ? OR public_key = ?")
                        .bind(peer.id())
                        .bind(public_key.as_slice())
                        .fetch_optional(&mut *tx)
                        .await?;
                if owner.is_some_and(|(owner,)| owner.as_deref() != Some(user_id)) {
                    return Err(invalid());
                }
                peer_keys.push((peer, public_key));
            }
            if let Some(ss) = user.ss() {
                let plain = managed_key(ss.psk().expose(), 16)?;
                let credentials: Vec<(Vec<u8>,)> =
                    sqlx::query_as("SELECT psk_enc FROM ss_credentials WHERE user_id != ?")
                        .bind(user_id)
                        .fetch_all(&mut *tx)
                        .await?;
                for (sealed,) in credentials {
                    if key.open(&sealed).map_err(|_| invalid())? == plain {
                        return Err(invalid());
                    }
                }
                let identity: Option<(Vec<u8>,)> =
                    sqlx::query_as("SELECT value FROM server_config WHERE key = 'ss_server_psk'")
                        .fetch_optional(&mut *tx)
                        .await?;
                if let Some((sealed,)) = identity {
                    if key.open(&sealed).map_err(|_| invalid())? == plain {
                        return Err(invalid());
                    }
                }
                // Desired grants retain credential ownership while expiry removes live rows.
                let intents: Vec<(Vec<u8>,)> = sqlx::query_as(
                    "SELECT sealed_content FROM managed_desired_users WHERE user_id != ?",
                )
                .bind(user_id)
                .fetch_all(&mut *tx)
                .await?;
                for (sealed,) in intents {
                    let plaintext = key.open(&sealed).map_err(|_| invalid())?;
                    let intent: nsp_core::managed::RichUser =
                        serde_json::from_slice(&plaintext).map_err(|_| invalid())?;
                    if let Some(grant) = intent.ss() {
                        if managed_key(grant.psk().expose(), 16)? == plain {
                            return Err(invalid());
                        }
                    }
                }
                if plain.len() != 16
                    || ss.rate_kbps().unwrap_or(0) > 1_000_000
                    || (ss.rate_kbps().unwrap_or(0) > 0 && ss.port().is_none())
                {
                    return Err(invalid());
                }
            }
        }
        let old_digest: Option<(String,)> =
            sqlx::query_as("SELECT semantic_digest FROM managed_desired_users WHERE user_id = ?")
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await?;
        let flags: Option<(i64, i64, i64, i64, i64, i64)> = sqlx::query_as(
            "SELECT ss_enabled, proxy_enabled, wg_enabled, (SELECT COUNT(*) FROM ss_credentials WHERE user_id=users.id), (SELECT COUNT(*) FROM proxy_credentials WHERE user_id=users.id), (SELECT COUNT(*) FROM wg_peers WHERE user_id=users.id) FROM users WHERE id=?")
            .bind(user_id).fetch_optional(&mut *tx).await?;
        let ss_on = active && desired.is_some_and(|user| user.ss().is_some());
        let proxy_on = active && desired.is_some_and(|user| user.proxy().is_some());
        let count = if active { peer_keys.len() as i64 } else { 0 };
        let same = desired.is_some()
            && old_digest.as_ref().map(|(value,)| value) == digest.as_ref()
            && flags
                == Some((
                    i64::from(ss_on),
                    i64::from(proxy_on),
                    i64::from(count > 0),
                    i64::from(ss_on),
                    i64::from(proxy_on),
                    count,
                ));
        if same {
            tx.commit().await?;
            return Ok(false);
        }
        // Keep a recovery marker even for peers without a tunnel or another grant.
        if count > 0 || flags.is_some_and(|(_, _, _, _, _, peers)| peers > 0) {
            sqlx::query("INSERT INTO server_config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
                .bind(format!("managed.wg_apply.{user_id}")).bind(b"1".as_slice()).execute(&mut *tx).await?;
        }
        let reap_key = format!("managed.reaps.{user_id}");
        let old_pending: Option<(Vec<u8>,)> =
            sqlx::query_as("SELECT value FROM server_config WHERE key=?")
                .bind(&reap_key)
                .fetch_optional(&mut *tx)
                .await?;
        let mut reaps: BTreeSet<[u8; 32]> = old_pending
            .map(|(value,)| serde_json::from_slice(&value).map_err(|_| invalid()))
            .transpose()?
            .unwrap_or_default();
        let old_tunnels: Vec<(String, Vec<u8>)> = sqlx::query_as("SELECT id,tunnel_psk_lookup_hash FROM wg_peers WHERE user_id=? AND tunnel_enabled=1 AND tunnel_psk_lookup_hash IS NOT NULL")
            .bind(user_id).fetch_all(&mut *tx).await?;
        // The lookup pepper is host security state, not an issued grant secret.
        let pepper: Option<(Vec<u8>,)> =
            sqlx::query_as("SELECT value FROM server_config WHERE key='tunnel.lookup_pepper'")
                .fetch_optional(&mut *tx)
                .await?;
        let pepper = match pepper {
            Some((pepper,)) => fixed_32(pepper, "tunnel lookup pepper")?,
            None if peer_keys.iter().any(|(peer, _)| peer.tunnel().is_some()) => {
                let mut pepper = [0; 32];
                rand::thread_rng().fill_bytes(&mut pepper);
                sqlx::query(
                    "INSERT INTO server_config(key,value) VALUES('tunnel.lookup_pepper',?)",
                )
                .bind(pepper.as_slice())
                .execute(&mut *tx)
                .await?;
                pepper
            }
            None => [0; 32],
        };
        let mut tunnel_values = Vec::new();
        for (peer, _) in &peer_keys {
            let supplied = peer
                .tunnel()
                .as_ref()
                .map(|grant| managed_key32(grant.psk().expose()))
                .transpose()?;
            tunnel_values.push((
                peer.id().as_str(),
                supplied.map(|psk| (psk, tunnel_psk_lookup_hash(&pepper, &psk))),
            ));
        }
        for (id, old_hash) in old_tunnels {
            let old_hash = fixed_32(old_hash, "tunnel lookup hash")?;
            if !active
                || !tunnel_values.iter().any(|(peer_id, value)| {
                    *peer_id == id && value.as_ref().is_some_and(|(_, hash)| *hash == old_hash)
                })
            {
                reaps.insert(old_hash);
            }
        }
        let old_ss: Option<(Vec<u8>,)> =
            sqlx::query_as("SELECT psk_enc FROM ss_credentials WHERE user_id=?")
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await?;
        let ss_changed = if let Some((sealed,)) = old_ss {
            !ss_on
                || desired
                    .and_then(|user| user.ss().as_ref())
                    .is_none_or(|ss| {
                        let supplied = managed_key(ss.psk().expose(), 16).ok();
                        key.open(&sealed).ok() != supplied
                    })
        } else {
            false
        };
        if ss_changed {
            sqlx::query("INSERT INTO server_config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
                .bind(format!("managed.ss_revoke.{user_id}")).bind(b"1".as_slice()).execute(&mut *tx).await?;
        }
        let old_proxy: Option<(String, Vec<u8>)> =
            sqlx::query_as("SELECT username,password_enc FROM proxy_credentials WHERE user_id=?")
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await?;
        let proxy_changed = if let Some((username, sealed)) = old_proxy {
            !proxy_on
                || desired
                    .and_then(|user| user.proxy().as_ref())
                    .is_none_or(|proxy| {
                        proxy.username() != &username
                            || key.open(&sealed).ok().as_deref()
                                != Some(proxy.password().expose().as_bytes())
                    })
        } else {
            false
        };
        if proxy_changed {
            sqlx::query("INSERT INTO server_config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
                .bind(format!("managed.proxy_revoke.{user_id}")).bind(b"1".as_slice()).execute(&mut *tx).await?;
        }
        if !reaps.is_empty() {
            sqlx::query("INSERT INTO server_config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
                .bind(&reap_key).bind(serde_json::to_vec(&reaps).map_err(|_| invalid())?).execute(&mut *tx).await?;
        }
        if let Some(user) = desired {
            sqlx::query("INSERT INTO users(id,name,note,source,expires_at,ss_enabled,proxy_enabled,wg_enabled,created_at) VALUES(?,?,?,'control',?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,note=excluded.note,expires_at=excluded.expires_at,ss_enabled=excluded.ss_enabled,proxy_enabled=excluded.proxy_enabled,wg_enabled=excluded.wg_enabled")
                .bind(user_id).bind(user.name()).bind(user.note()).bind(expiry.map(|expiry| expiry as i64))
                .bind(ss_on).bind(proxy_on).bind(count>0).bind(now).execute(&mut *tx).await.map_err(managed_constraint)?;
            for table in ["ss_credentials", "proxy_credentials", "wg_peers"] {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "DELETE FROM {table} WHERE user_id=?"
                )))
                .bind(user_id)
                .execute(&mut *tx)
                .await?;
            }
            if ss_on {
                let ss = user.ss().as_ref().ok_or_else(invalid)?;
                let plain = managed_key(ss.psk().expose(), 16)?;
                sqlx::query("INSERT INTO ss_credentials(user_id,psk_enc,port,rate_kbps,updated_at) VALUES(?,?,?,?,?)")
                    .bind(user_id).bind(key.seal(&plain).map_err(|_| invalid())?).bind(*ss.port()).bind(ss.rate_kbps().unwrap_or(0) as i64).bind(now)
                    .execute(&mut *tx).await.map_err(managed_constraint)?;
            }
            if proxy_on {
                let proxy = user.proxy().as_ref().ok_or_else(invalid)?;
                sqlx::query("INSERT INTO proxy_credentials(user_id,username,password_enc,created_at,updated_at) VALUES(?,?,?,?,?)")
                    .bind(user_id).bind(proxy.username()).bind(key.seal(proxy.password().expose().as_bytes()).map_err(|_| invalid())?).bind(now).bind(now)
                    .execute(&mut *tx).await.map_err(managed_constraint)?;
            }
            if active {
                for (peer, public_key) in peer_keys {
                    let psk = peer
                        .psk()
                        .as_ref()
                        .map(|secret| managed_key32(secret.expose()))
                        .transpose()?;
                    let sealed = psk
                        .map(|psk| key.seal(&psk))
                        .transpose()
                        .map_err(|_| invalid())?;
                    let tunnel = tunnel_values
                        .iter()
                        .find(|(id, _)| *id == peer.id())
                        .and_then(|(_, value)| value.as_ref());
                    let tunnel_enc = tunnel
                        .map(|(psk, _)| key.seal(psk))
                        .transpose()
                        .map_err(|_| invalid())?;
                    sqlx::query("INSERT INTO wg_peers(id,user_id,label,public_key,preshared_key_enc,allowed_ip,rate_kbps,created_at,updated_at,tunnel_enabled,tunnel_psk_enc,tunnel_psk_lookup_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)")
                        .bind(peer.id()).bind(user_id).bind(peer.label()).bind(public_key.as_slice()).bind(sealed).bind(peer.allowed_ip())
                        .bind(*peer.rate_kbps() as i64).bind(now).bind(now).bind(tunnel.is_some()).bind(tunnel_enc).bind(tunnel.map(|(_, hash)| hash.as_slice()))
                        .execute(&mut *tx).await.map_err(managed_constraint)?;
                }
            }
            if !preserve_intent {
                sqlx::query("INSERT INTO managed_desired_users(user_id,sealed_content,semantic_digest) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET sealed_content=excluded.sealed_content,semantic_digest=excluded.semantic_digest")
                    .bind(user_id).bind(key.seal(&serde_json::to_vec(&content).map_err(|_| invalid())?).map_err(|_| invalid())?).bind(digest).execute(&mut *tx).await?;
            }
            if !active && expiry.is_some() {
                sqlx::query("INSERT INTO server_config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
                    .bind(&expiry_key).bind(serde_json::to_vec(&latched.unwrap_or(0).max(expiry.unwrap_or(0))).map_err(|_| invalid())?).execute(&mut *tx).await?;
            } else if extended {
                sqlx::query("DELETE FROM server_config WHERE key=?")
                    .bind(&expiry_key)
                    .execute(&mut *tx)
                    .await?;
            }
        } else {
            sqlx::query("DELETE FROM users WHERE id=?")
                .bind(user_id)
                .execute(&mut *tx)
                .await?;
            if !preserve_intent {
                sqlx::query("DELETE FROM managed_desired_users WHERE user_id=?")
                    .bind(user_id)
                    .execute(&mut *tx)
                    .await?;
            }
            sqlx::query("DELETE FROM server_config WHERE key=?")
                .bind(&expiry_key)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    pub async fn pending_managed_removals(
        &self,
        user_id: &str,
    ) -> crate::Result<(bool, bool, Vec<[u8; 32]>)> {
        let proxy = ServerConfigRepo::new(self.pool)
            .get(&format!("managed.proxy_revoke.{user_id}"))
            .await?
            .is_some();
        let reaps = ServerConfigRepo::new(self.pool)
            .get(&format!("managed.reaps.{user_id}"))
            .await?
            .map(|bytes| {
                serde_json::from_slice(&bytes)
                    .map_err(|_| crate::DbError::Invalid("invalid pending removals".into()))
            })
            .transpose()?
            .unwrap_or_default();
        let ss = ServerConfigRepo::new(self.pool)
            .get(&format!("managed.ss_revoke.{user_id}"))
            .await?
            .is_some();
        Ok((ss, proxy, reaps))
    }

    pub async fn finish_managed_removals(&self, user_id: &str) -> crate::Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        for key in [
            format!("managed.proxy_revoke.{user_id}"),
            format!("managed.ss_revoke.{user_id}"),
            format!("managed.reaps.{user_id}"),
            format!("managed.wg_apply.{user_id}"),
        ] {
            sqlx::query("DELETE FROM server_config WHERE key=?")
                .bind(key)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub fn new(pool: &'a Pool) -> Self {
        Self { pool }
    }

    pub async fn count(&self) -> crate::Result<i64> {
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
            .fetch_one(self.pool)
            .await?;
        Ok(n)
    }

    /// Insert a naked Local user (all protocol flags 0). Returns
    /// `Err(DbError::Invalid)` when `name` conflicts with an existing
    /// row. Convenience wrapper for the admin API path.
    pub async fn create(
        &self,
        id: &str,
        name: &str,
        note: Option<&str>,
        expires_at: Option<i64>,
    ) -> crate::Result<()> {
        self.create_with_source(id, name, UserSource::Local, note, expires_at)
            .await
    }

    /// Insert a naked user with an explicit source tag. The control
    /// reconciler uses this with `UserSource::Control`; the admin API
    /// uses [`Self::create`] (Local).
    pub async fn create_with_source(
        &self,
        id: &str,
        name: &str,
        source: UserSource,
        note: Option<&str>,
        expires_at: Option<i64>,
    ) -> crate::Result<()> {
        let now = chrono::Utc::now().timestamp();
        sqlx::query(
            "INSERT INTO users(id, name, created_at, ss_enabled, wg_enabled, proxy_enabled, note, source, expires_at)
             VALUES (?, ?, ?, 0, 0, 0, ?, ?, ?)",
        )
        .bind(id)
        .bind(name)
        .bind(now)
        .bind(note)
        .bind(source.as_tag())
        .bind(expires_at)
        .execute(self.pool)
        .await
        .map_err(|e| {
            if is_unique_violation(&e) {
                crate::DbError::Invalid(format!("user name already exists: {name}"))
            } else {
                crate::DbError::Sqlx(e)
            }
        })?;
        Ok(())
    }

    /// Fetch a single user row by id.
    pub async fn get(&self, id: &str) -> crate::Result<Option<UserRow>> {
        let row: Option<UserTuple> = sqlx::query_as(
            "SELECT id, name, created_at, ss_enabled, wg_enabled, proxy_enabled, note, source, expires_at
               FROM users WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(self.pool)
        .await?;
        Ok(row.map(user_row_from_tuple))
    }

    /// List every user in creation order, optionally restricted to
    /// rows owned by a single source. The control reconciler scans
    /// only its own slice when computing the prune set.
    pub async fn list(&self, source: Option<UserSource>) -> crate::Result<Vec<UserRow>> {
        let rows: Vec<UserTuple> = if let Some(s) = source {
            sqlx::query_as(
                "SELECT id, name, created_at, ss_enabled, wg_enabled, proxy_enabled, note, source, expires_at
                   FROM users
                  WHERE source = ?
                  ORDER BY created_at ASC, id ASC",
            )
            .bind(s.as_tag())
            .fetch_all(self.pool)
            .await?
        } else {
            sqlx::query_as(
                "SELECT id, name, created_at, ss_enabled, wg_enabled, proxy_enabled, note, source, expires_at
                   FROM users
                  ORDER BY created_at ASC, id ASC",
            )
            .fetch_all(self.pool)
            .await?
        };
        Ok(rows.into_iter().map(user_row_from_tuple).collect())
    }

    /// Set the `proxy_enabled` flag on a user row. Returns `true` when
    /// the row existed and was updated. Used by `ProxyRepo::enable_user`
    /// / `disable_user` internally, but exposed here for completeness and
    /// for callers that need to flip the flag without touching the
    /// credential blob.
    pub async fn set_proxy_enabled(&self, id: &str, enabled: bool) -> crate::Result<bool> {
        let value = i64::from(enabled);
        let result = sqlx::query("UPDATE users SET proxy_enabled = ? WHERE id = ?")
            .bind(value)
            .bind(id)
            .execute(self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Rename a user. Returns `true` when a row was updated.
    /// `Err(DbError::Invalid)` on name collisions.
    pub async fn rename(&self, id: &str, new_name: &str) -> crate::Result<bool> {
        let result = sqlx::query("UPDATE users SET name = ? WHERE id = ?")
            .bind(new_name)
            .bind(id)
            .execute(self.pool)
            .await
            .map_err(|e| {
                if is_unique_violation(&e) {
                    crate::DbError::Invalid(format!("user name already exists: {new_name}"))
                } else {
                    crate::DbError::Sqlx(e)
                }
            })?;
        Ok(result.rows_affected() > 0)
    }

    /// Replace the free-form note on a user row.
    pub async fn update_note(&self, id: &str, note: Option<&str>) -> crate::Result<bool> {
        let result = sqlx::query("UPDATE users SET note = ? WHERE id = ?")
            .bind(note)
            .bind(id)
            .execute(self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Replace the soft-expiry deadline. `None` clears the deadline
    /// (the row becomes "never expires"); `Some(ts)` sets a new epoch
    /// second cutoff. Returns `true` when a row was updated.
    pub async fn update_expires_at(
        &self,
        id: &str,
        expires_at: Option<i64>,
    ) -> crate::Result<bool> {
        let result = sqlx::query("UPDATE users SET expires_at = ? WHERE id = ?")
            .bind(expires_at)
            .bind(id)
            .execute(self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Clear every protocol enable flag on rows whose `expires_at` has
    /// elapsed at `now`, and drop the per-row WG peer and proxy
    /// credential blobs so the drivers — which scan
    /// `wg_peers` / `proxy_credentials` directly without joining
    /// `users.*_enabled` — actually cut the user off. SS reads its
    /// active set via a join on `users.ss_enabled`, so flipping the
    /// flag alone is enough there and the `ss_credentials` row is left
    /// intact (re-enabling rotates the PSK in place via
    /// `INSERT … ON CONFLICT DO UPDATE`).
    ///
    /// The candidate SELECT also reaches users whose enable flags are
    /// already all zero but who still have leftover `wg_peers` or
    /// `proxy_credentials` rows. That branch is the self-heal for
    /// USR-001's pre-NSP-005 deployments: that revision flipped the
    /// flags but never dropped the per-protocol rows, leaving the WG
    /// and proxy data planes serving traffic until process restart.
    /// On the next sweep tick those orphan rows are reachable again
    /// without a migration.
    ///
    /// Mutations are split into per-chunk transactions to keep the
    /// `IN (?, ?, …)` placeholder list well below SQLite's
    /// `SQLITE_MAX_VARIABLE_NUMBER` (default 999 on older builds) and
    /// to bound transaction duration on large batches. Each chunk
    /// re-applies the expiry predicate (`expires_at IS NOT NULL AND
    /// expires_at <= ?`) inside its own transaction so a user whose
    /// deadline was extended (or who was deleted entirely) between
    /// the candidate scan and the chunk's UPDATE/DELETE drops out:
    /// no flag flip, no row deletion, no audit row.
    /// Without that gate the sweeper would happily wipe a user whose
    /// operator just bumped their deadline a second earlier.
    ///
    /// `on_chunk` is awaited after each chunk's transaction commits
    /// with that chunk's [`ExpireSweep`]. Per-chunk emission (rather
    /// than aggregated-at-the-end) is the partial-failure contract:
    /// if chunk K+1 errors out, chunks 1..K have already had their
    /// audit rows handed off via `on_chunk`, so the persistent state
    /// in `users` / `wg_peers` / `proxy_credentials` and the audit
    /// trail agree at every commit boundary. The returned `usize` is
    /// the total number of user ids whose state actually changed
    /// across the chunks that committed before any error.
    ///
    /// Each chunk's [`ExpireSweep`] carries the user ids whose state
    /// actually changed (any flag was 1 OR a `wg_peers` row existed
    /// OR a `proxy_credentials` row existed at the start of the
    /// chunk transaction, AND the user was still due at chunk-tx time).
    /// Truly clean rows (flags=0 and no peer/credential), renewed rows,
    /// and deleted rows all produce no audit entry.
    pub async fn expire_due<F, Fut>(&self, now: i64, on_chunk: F) -> crate::Result<usize>
    where
        F: FnMut(ExpireSweep) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        const CHUNK: usize = 500;
        self.expire_due_chunked(now, CHUNK, on_chunk).await
    }

    /// Same as [`Self::expire_due`] but with an explicit chunk size.
    /// Internal — exposed `pub(crate)` so unit tests can force a small
    /// chunk size to exercise the multi-chunk paths (predicate re-check
    /// across the boundary, partial-failure emission) without seeding
    /// hundreds of users.
    pub(crate) async fn expire_due_chunked<F, Fut>(
        &self,
        now: i64,
        chunk_size: usize,
        mut on_chunk: F,
    ) -> crate::Result<usize>
    where
        F: FnMut(ExpireSweep) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let chunk_size = chunk_size.max(1);

        // The candidate scan runs outside a transaction. The per-chunk
        // statements below all re-apply the expiry predicate, so any
        // races between this scan and a chunk-tx are self-correcting:
        // renewed/deleted ids drop out cleanly.
        let candidates: Vec<(String,)> = sqlx::query_as(
            "SELECT id FROM users
              WHERE NOT EXISTS (SELECT 1 FROM managed_desired_users m WHERE m.user_id = users.id)
                AND expires_at IS NOT NULL
                AND expires_at <= ?
                AND ( ss_enabled = 1
                   OR wg_enabled = 1
                   OR proxy_enabled = 1
                   OR EXISTS (SELECT 1 FROM wg_peers          wp WHERE wp.user_id = users.id)
                   OR EXISTS (SELECT 1 FROM proxy_credentials pc WHERE pc.user_id = users.id))",
        )
        .bind(now)
        .fetch_all(self.pool)
        .await?;
        if candidates.is_empty() {
            return Ok(0);
        }
        let ids: Vec<String> = candidates.into_iter().map(|(id,)| id).collect();

        let mut total_changed = 0usize;
        for chunk in ids.chunks(chunk_size) {
            let placeholders = std::iter::repeat_n("?", chunk.len())
                .collect::<Vec<_>>()
                .join(",");

            let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

            // Pre-state is read inside the same transaction as the
            // UPDATE/DELETEs and under the same expiry predicate. A
            // renewed/deleted user filtered out here has no flags
            // cleared, no peer/credential row deleted, and no audit id
            // emitted.
            let pre_sql = format!(
                "SELECT u.id, u.ss_enabled, u.wg_enabled, u.proxy_enabled,
                        (SELECT COUNT(*) FROM wg_peers wp WHERE wp.user_id = u.id) AS has_wg,
                        (SELECT COUNT(*) FROM proxy_credentials pc WHERE pc.user_id = u.id) AS has_proxy
                   FROM users u
                  WHERE u.id IN ({placeholders})
                    AND u.expires_at IS NOT NULL
                    AND u.expires_at <= ?"
            );
            let mut q = sqlx::query_as::<_, (String, i64, i64, i64, i64, i64)>(
                sqlx::AssertSqlSafe(pre_sql),
            );
            for id in chunk {
                q = q.bind(id);
            }
            q = q.bind(now);
            let pre = q.fetch_all(&mut *tx).await?;

            let update_sql = format!(
                "UPDATE users
                    SET ss_enabled = 0, wg_enabled = 0, proxy_enabled = 0
                  WHERE id IN ({placeholders})
                    AND expires_at IS NOT NULL
                    AND expires_at <= ?"
            );
            let mut q = sqlx::query(sqlx::AssertSqlSafe(update_sql));
            for id in chunk {
                q = q.bind(id);
            }
            q = q.bind(now);
            q.execute(&mut *tx).await?;

            let del_wg_sql = format!(
                "DELETE FROM wg_peers
                  WHERE user_id IN ({placeholders})
                    AND user_id IN (
                      SELECT id FROM users
                       WHERE expires_at IS NOT NULL
                         AND expires_at <= ?
                    )"
            );
            let mut q = sqlx::query(sqlx::AssertSqlSafe(del_wg_sql));
            for id in chunk {
                q = q.bind(id);
            }
            q = q.bind(now);
            q.execute(&mut *tx).await?;

            let del_proxy_sql = format!(
                "DELETE FROM proxy_credentials
                  WHERE user_id IN ({placeholders})
                    AND user_id IN (
                      SELECT id FROM users
                       WHERE expires_at IS NOT NULL
                         AND expires_at <= ?
                    )"
            );
            let mut q = sqlx::query(sqlx::AssertSqlSafe(del_proxy_sql));
            for id in chunk {
                q = q.bind(id);
            }
            q = q.bind(now);
            q.execute(&mut *tx).await?;

            tx.commit().await?;

            let mut chunk_sweep = ExpireSweep {
                changed_user_ids: Vec::with_capacity(pre.len()),
            };
            for (id, ss, wg, pr, has_wg, has_proxy) in pre {
                if ss != 0 || wg != 0 || pr != 0 || has_wg != 0 || has_proxy != 0 {
                    chunk_sweep.changed_user_ids.push(id);
                }
            }
            total_changed += chunk_sweep.changed_user_ids.len();
            on_chunk(chunk_sweep).await;
        }
        Ok(total_changed)
    }

    /// Delete a user. Cascades to `ss_credentials` and `wg_peers` via
    /// the `ON DELETE CASCADE` foreign keys declared in the schema.
    pub async fn delete(&self, id: &str) -> crate::Result<bool> {
        let result = sqlx::query("DELETE FROM users WHERE id = ?")
            .bind(id)
            .execute(self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Delete a user only while its `expires_at` has elapsed at `now`, so
    /// a renewal written after the caller found it expired keeps it.
    pub async fn delete_expired(&self, id: &str, now: i64) -> crate::Result<bool> {
        let result = sqlx::query(
            "DELETE FROM users WHERE id = ? AND expires_at IS NOT NULL AND expires_at <= ?",
        )
        .bind(id)
        .bind(now)
        .execute(self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }
}

impl<'a> AuditRepo<'a> {
    pub fn new(pool: &'a Pool) -> Self {
        Self { pool }
    }

    pub async fn list(&self, limit: i64) -> crate::Result<Vec<AuditLogRow>> {
        let limit = limit.clamp(1, 500);
        let rows: Vec<AuditLogTuple> = sqlx::query_as(
            "SELECT id, ts, actor, action, target, detail
               FROM audit_log
              ORDER BY ts DESC, id DESC
              LIMIT ?",
        )
        .bind(limit)
        .fetch_all(self.pool)
        .await?;
        Ok(rows.into_iter().map(audit_row_from_tuple).collect())
    }

    pub async fn append(
        &self,
        actor: &str,
        action: &str,
        target: Option<&str>,
        detail: Option<&str>,
    ) -> crate::Result<()> {
        let ts = chrono::Utc::now().timestamp();
        sqlx::query(
            "INSERT INTO audit_log(ts, actor, action, target, detail) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(ts)
        .bind(actor)
        .bind(action)
        .bind(target)
        .bind(detail)
        .execute(self.pool)
        .await?;
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct AuditLogRow {
    pub id: i64,
    pub ts: i64,
    pub actor: String,
    pub action: String,
    pub target: Option<String>,
    pub detail: Option<String>,
}

type AuditLogTuple = (i64, i64, String, String, Option<String>, Option<String>);

fn audit_row_from_tuple(t: AuditLogTuple) -> AuditLogRow {
    AuditLogRow {
        id: t.0,
        ts: t.1,
        actor: t.2,
        action: t.3,
        target: t.4,
        detail: t.5,
    }
}

impl<'a> SsRepo<'a> {
    const MAX_RATE_KBPS: u32 = 1_000_000;

    pub fn new(pool: &'a Pool) -> Self {
        Self { pool }
    }

    /// Create a user with an SS credential in a single transaction. Returns
    /// `Err(DbError::Invalid)` if `name` already exists. The user is
    /// inserted with `source = local` because the only callers are
    /// admin-driven (the API never creates SS users from the control
    /// reconciler — control just toggles `ss_enabled` on existing rows).
    pub async fn create_user(
        &self,
        id: &str,
        name: &str,
        psk_enc: &[u8],
        note: Option<&str>,
    ) -> crate::Result<()> {
        let now = chrono::Utc::now().timestamp();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "INSERT INTO users(id, name, created_at, ss_enabled, wg_enabled, proxy_enabled, note, source)
             VALUES (?, ?, ?, 1, 0, 0, ?, 'local')",
        )
        .bind(id)
        .bind(name)
        .bind(now)
        .bind(note)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO ss_credentials(user_id, psk_enc, updated_at, port, rate_kbps)
             VALUES (?, ?, ?, NULL, 0)",
        )
        .bind(id)
        .bind(psk_enc)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Delete a user and the associated SS credential.
    pub async fn delete_user(&self, id: &str) -> crate::Result<bool> {
        let result = sqlx::query("DELETE FROM users WHERE id = ? AND ss_enabled = 1")
            .bind(id)
            .execute(self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Replace the stored PSK for an existing user.
    pub async fn update_psk(&self, id: &str, psk_enc: &[u8]) -> crate::Result<bool> {
        let now = chrono::Utc::now().timestamp();
        let result =
            sqlx::query("UPDATE ss_credentials SET psk_enc = ?, updated_at = ? WHERE user_id = ?")
                .bind(psk_enc)
                .bind(now)
                .bind(id)
                .execute(self.pool)
                .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Fetch a single user row joined with its SS credential.
    pub async fn get_user(&self, id: &str) -> crate::Result<Option<SsUserRow>> {
        let row: Option<SsUserTuple> = sqlx::query_as(
            "SELECT u.id, u.name, c.psk_enc, u.created_at, u.note, c.port, c.rate_kbps, c.method
             FROM users u
             INNER JOIN ss_credentials c ON c.user_id = u.id
             WHERE u.id = ? AND u.ss_enabled = 1
               AND NOT EXISTS (SELECT 1 FROM managed_desired_users m WHERE m.user_id=u.id
                   AND u.expires_at IS NOT NULL AND u.expires_at <= unixepoch())",
        )
        .bind(id)
        .fetch_optional(self.pool)
        .await?;
        row.map(ss_user_row_from_tuple).transpose()
    }

    /// List every SS-enabled user in creation order.
    pub async fn list_users(&self) -> crate::Result<Vec<SsUserRow>> {
        self.list_with_ports().await
    }

    /// List every SS-enabled user in creation order, including each
    /// per-user port override. `port = None` means the server default
    /// listener is still in use.
    pub async fn list_with_ports(&self) -> crate::Result<Vec<SsUserRow>> {
        let rows: Vec<SsUserTuple> = sqlx::query_as(
            "SELECT u.id, u.name, c.psk_enc, u.created_at, u.note, c.port, c.rate_kbps, c.method
             FROM users u
             INNER JOIN ss_credentials c ON c.user_id = u.id
             WHERE u.ss_enabled = 1
               AND NOT EXISTS (SELECT 1 FROM managed_desired_users m WHERE m.user_id=u.id
                   AND u.expires_at IS NOT NULL AND u.expires_at <= unixepoch())
             ORDER BY u.created_at ASC, u.id ASC",
        )
        .fetch_all(self.pool)
        .await?;
        rows.into_iter().map(ss_user_row_from_tuple).collect()
    }

    /// Enable SS for an existing user: upsert the credential row and
    /// flip `users.ss_enabled = 1` atomically. Requires that `user_id`
    /// already exists in `users`.
    pub async fn enable_user(&self, user_id: &str, psk_enc: &[u8]) -> crate::Result<()> {
        let now = chrono::Utc::now().timestamp();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let exists: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
        if exists.is_none() {
            return Err(crate::DbError::NotFound);
        }
        sqlx::query(
            "INSERT INTO ss_credentials(user_id, psk_enc, updated_at, port, rate_kbps) VALUES (?, ?, ?, NULL, 0)
             ON CONFLICT(user_id) DO UPDATE SET
                psk_enc = excluded.psk_enc,
                updated_at = excluded.updated_at,
                method = excluded.method",
        )
        .bind(user_id)
        .bind(psk_enc)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE users SET ss_enabled = 1 WHERE id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Store an imported legacy password and enable SS atomically.
    pub async fn upsert_legacy(
        &self,
        user_id: &str,
        method: &str,
        psk_enc: &[u8],
        port: u16,
        rate_kbps: u32,
    ) -> crate::Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        Self::upsert_legacy_in(&mut tx, user_id, method, psk_enc, port, rate_kbps).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Join a caller-owned import transaction; plaintext passwords never enter the repository.
    pub async fn upsert_legacy_in(
        conn: &mut sqlx::SqliteConnection,
        user_id: &str,
        method: &str,
        psk_enc: &[u8],
        port: u16,
        rate_kbps: u32,
    ) -> crate::Result<()> {
        if !matches!(
            method,
            "chacha20-ietf-poly1305" | "aes-128-gcm" | "aes-256-gcm"
        ) {
            return Err(crate::DbError::Invalid(
                "unsupported legacy SS method".into(),
            ));
        }
        let port = ss_port_to_db(port)?;
        let rate = ss_rate_to_db(rate_kbps)?;
        let result = sqlx::query("UPDATE users SET ss_enabled = 1 WHERE id = ?")
            .bind(user_id)
            .execute(&mut *conn)
            .await?;
        if result.rows_affected() == 0 {
            return Err(crate::DbError::NotFound);
        }
        sqlx::query(
            "INSERT INTO ss_credentials(user_id, method, psk_enc, port, rate_kbps, updated_at)
             VALUES (?, ?, ?, ?, ?, unixepoch())
             ON CONFLICT(user_id) DO UPDATE SET method=excluded.method,
                 psk_enc=excluded.psk_enc, port=excluded.port, rate_kbps=excluded.rate_kbps,
                 updated_at=excluded.updated_at
             WHERE method != excluded.method OR psk_enc != excluded.psk_enc
                 OR port IS NOT excluded.port OR rate_kbps != excluded.rate_kbps",
        )
        .bind(user_id)
        .bind(method)
        .bind(psk_enc)
        .bind(port)
        .bind(rate)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// Disable SS for a user: delete the credential row and clear the
    /// `users.ss_enabled` flag. Returns `true` when the user existed
    /// and was updated.
    pub async fn disable_user(&self, user_id: &str) -> crate::Result<bool> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query("DELETE FROM ss_credentials WHERE user_id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        let result = sqlx::query("UPDATE users SET ss_enabled = 0 WHERE id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(result.rows_affected() > 0)
    }

    /// Fetch the explicit port override for an SS credential. Returns
    /// `None` both when the credential does not exist and when it uses the
    /// default server listener; callers that need to distinguish those cases
    /// should load the user row first.
    pub async fn get_port(&self, user_id: &str) -> crate::Result<Option<u16>> {
        let row: Option<(Option<i64>,)> =
            sqlx::query_as("SELECT port FROM ss_credentials WHERE user_id = ?")
                .bind(user_id)
                .fetch_optional(self.pool)
                .await?;
        row.and_then(|(port,)| port).map(db_port_to_u16).transpose()
    }

    /// Set or clear the explicit SS port override. Returns `false` when the
    /// credential row does not exist.
    pub async fn set_port(&self, user_id: &str, port: Option<u16>) -> crate::Result<bool> {
        let db_port = port.map(ss_port_to_db).transpose()?;
        let result =
            sqlx::query("UPDATE ss_credentials SET port = ?, updated_at = ? WHERE user_id = ?")
                .bind(db_port)
                .bind(chrono::Utc::now().timestamp())
                .bind(user_id)
                .execute(self.pool)
                .await
                .map_err(|e| {
                    if is_unique_violation(&e) {
                        match port {
                            Some(port) => {
                                crate::DbError::Invalid(format!("ss port already in use: {port}"))
                            }
                            None => crate::DbError::Sqlx(e),
                        }
                    } else if is_ss_port_invariant_violation(&e) {
                        crate::DbError::Invalid(
                            "ss port conflicts with current default listener".into(),
                        )
                    } else {
                        crate::DbError::Sqlx(e)
                    }
                })?;
        Ok(result.rows_affected() > 0)
    }

    /// Check whether an explicit per-user SS port override is already
    /// claimed by any credential row.
    pub async fn port_in_use(&self, port: u16) -> crate::Result<bool> {
        let port = ss_port_to_db(port)?;
        let row: Option<(i64,)> =
            sqlx::query_as("SELECT 1 FROM ss_credentials WHERE port = ? LIMIT 1")
                .bind(port)
                .fetch_optional(self.pool)
                .await?;
        Ok(row.is_some())
    }

    /// Fetch the configured per-user SS rate limit in Kbit/s. `0` means
    /// unlimited and is returned as `Some(0)` when the credential exists.
    pub async fn get_rate(&self, user_id: &str) -> crate::Result<Option<u32>> {
        let row: Option<(i64,)> =
            sqlx::query_as("SELECT rate_kbps FROM ss_credentials WHERE user_id = ?")
                .bind(user_id)
                .fetch_optional(self.pool)
                .await?;
        row.map(|(rate,)| db_rate_to_u32(rate)).transpose()
    }

    /// Set the configured per-user SS rate limit in Kbit/s. `0` means
    /// unlimited. Returns `false` when the credential row does not exist.
    pub async fn set_rate(&self, user_id: &str, rate_kbps: u32) -> crate::Result<bool> {
        let rate_kbps = ss_rate_to_db(rate_kbps)?;
        let result = sqlx::query(
            "UPDATE ss_credentials SET rate_kbps = ?, updated_at = ? WHERE user_id = ?",
        )
        .bind(rate_kbps)
        .bind(chrono::Utc::now().timestamp())
        .bind(user_id)
        .execute(self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }
}

type SsUserTuple = (
    String,
    String,
    Vec<u8>,
    i64,
    Option<String>,
    Option<i64>,
    i64,
    String,
);

fn ss_user_row_from_tuple(t: SsUserTuple) -> crate::Result<SsUserRow> {
    let (id, name, psk_enc, created_at, note, port, rate_kbps, method) = t;
    Ok(SsUserRow {
        method,
        id,
        name,
        psk_enc,
        created_at,
        note,
        port: port.map(db_port_to_u16).transpose()?,
        rate_kbps: db_rate_to_u32(rate_kbps)?,
    })
}

fn db_port_to_u16(port: i64) -> crate::Result<u16> {
    let port_u16 = u16::try_from(port)
        .map_err(|_| crate::DbError::Invalid(format!("invalid ss port: {port}")))?;
    if port_u16 == 0 {
        return Err(crate::DbError::Invalid(
            "ss port must be non-zero".to_owned(),
        ));
    }
    Ok(port_u16)
}

fn ss_port_to_db(port: u16) -> crate::Result<i64> {
    if port == 0 {
        return Err(crate::DbError::Invalid(
            "ss port must be non-zero".to_owned(),
        ));
    }
    Ok(i64::from(port))
}

fn db_rate_to_u32(rate_kbps: i64) -> crate::Result<u32> {
    let rate_kbps = u32::try_from(rate_kbps)
        .map_err(|_| crate::DbError::Invalid(format!("invalid ss rate_kbps: {rate_kbps}")))?;
    ss_rate_to_db(rate_kbps).map(|_| rate_kbps)
}

fn ss_rate_to_db(rate_kbps: u32) -> crate::Result<i64> {
    if rate_kbps > SsRepo::MAX_RATE_KBPS {
        return Err(crate::DbError::Invalid(format!(
            "ss rate_kbps must be between 0 and {}",
            SsRepo::MAX_RATE_KBPS
        )));
    }
    Ok(i64::from(rate_kbps))
}

/// A single SS-enabled user joined with its encrypted PSK blob. Consumers
/// decrypt the blob at the edge so the DB layer never sees plaintext keys.
#[derive(Debug, Clone)]
pub struct SsUserRow {
    pub method: String,
    pub id: String,
    pub name: String,
    pub psk_enc: Vec<u8>,
    pub created_at: i64,
    pub note: Option<String>,
    /// Explicit per-user listener port. `None` means the server-wide
    /// default Shadowsocks port is used.
    pub port: Option<u16>,
    /// Per-user rate limit in Kbit/s. `0` means unlimited.
    pub rate_kbps: u32,
}

/// Persisted WireGuard peer row. The client-side private key is never
/// persisted — it is returned once on enable/rotate and then discarded.
#[derive(Debug, Clone)]
pub struct WgPeerRow {
    pub id: String,
    pub user_id: Option<String>,
    pub name: Option<String>,
    pub label: Option<String>,
    pub public_key: [u8; 32],
    pub preshared_key_enc: Option<Vec<u8>>,
    pub allowed_ip: String,
    pub endpoint: Option<String>,
    pub keepalive: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
    pub rate_kbps: u32,
}

/// Input for an insert / rotate. The PSK blob, when present, is the
/// encrypted form produced by `core::crypto::DataKey::seal`.
#[derive(Debug, Clone)]
pub struct WgPeerInsert {
    pub id: String,
    pub user_id: Option<String>,
    pub name: Option<String>,
    pub label: Option<String>,
    pub public_key: [u8; 32],
    pub preshared_key_enc: Option<Vec<u8>>,
    pub allowed_ip: String,
    pub endpoint: Option<String>,
    pub keepalive: Option<i64>,
}

/// Raw tuple shape returned by the `wg_peers` select queries. Kept as a
/// named alias to keep the generic bounds on `sqlx::query_as` tolerable and
/// to satisfy `clippy::type_complexity`.
type WgPeerTuple = (
    String,          // id
    Option<String>,  // user_id
    Option<String>,  // name
    Option<String>,  // label
    Vec<u8>,         // public_key
    Option<Vec<u8>>, // preshared_key_enc
    String,          // allowed_ip
    Option<String>,  // endpoint
    Option<i64>,     // keepalive
    i64,             // created_at
    i64,             // updated_at
    i64,             // rate_kbps
);

impl<'a> WgRepo<'a> {
    const MAX_RATE_KBPS: u32 = 1_000_000;

    pub fn new(pool: &'a Pool) -> Self {
        Self {
            pool,
            data_key: None,
        }
    }

    pub fn with_data_key(pool: &'a Pool, data_key: DataKey) -> Self {
        Self {
            pool,
            data_key: Some(data_key),
        }
    }

    fn data_key(&self) -> crate::Result<&DataKey> {
        self.data_key.as_ref().ok_or_else(|| {
            crate::DbError::Invalid(
                "WgRepo tunnel PSK writes require WgRepo::with_data_key".to_owned(),
            )
        })
    }

    /// List every persisted peer in creation order.
    pub async fn list(&self) -> crate::Result<Vec<WgPeerRow>> {
        let rows = sqlx::query_as::<_, WgPeerTuple>(
            "SELECT id, user_id, name, label, public_key,
                    preshared_key_enc, allowed_ip, endpoint, keepalive,
                    created_at, updated_at, rate_kbps
               FROM wg_peers
              WHERE NOT EXISTS (SELECT 1 FROM users u JOIN managed_desired_users m ON m.user_id=u.id
                   WHERE u.id=wg_peers.user_id AND u.expires_at IS NOT NULL AND u.expires_at <= unixepoch())
              ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(self.pool)
        .await?;

        rows.into_iter().map(row_into_peer).collect()
    }

    /// Load a peer by its id.
    pub async fn get(&self, id: &str) -> crate::Result<Option<WgPeerRow>> {
        let row = sqlx::query_as::<_, WgPeerTuple>(
            "SELECT id, user_id, name, label, public_key,
                    preshared_key_enc, allowed_ip, endpoint, keepalive,
                    created_at, updated_at, rate_kbps
               FROM wg_peers
              WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(self.pool)
        .await?;

        row.map(row_into_peer).transpose()
    }

    /// Load a peer by its WireGuard public key. Used by the userspace
    /// backend's lazy-peer flow to resolve the sender of an inbound
    /// handshake init.
    pub async fn find_by_public_key(
        &self,
        public_key: &[u8; 32],
    ) -> crate::Result<Option<WgPeerRow>> {
        let row = sqlx::query_as::<_, WgPeerTuple>(
            "SELECT id, user_id, name, label, public_key,
                    preshared_key_enc, allowed_ip, endpoint, keepalive,
                    created_at, updated_at, rate_kbps
               FROM wg_peers
              WHERE public_key = ?
                AND NOT EXISTS (SELECT 1 FROM users u JOIN managed_desired_users m ON m.user_id=u.id
                   WHERE u.id=wg_peers.user_id AND u.expires_at IS NOT NULL AND u.expires_at <= unixepoch())",
        )
        .bind(public_key.as_slice())
        .fetch_optional(self.pool)
        .await?;

        row.map(row_into_peer).transpose()
    }

    /// Insert a new peer. Returns the stored row (with timestamps populated).
    pub async fn insert(&self, peer: WgPeerInsert) -> crate::Result<WgPeerRow> {
        let now = chrono::Utc::now().timestamp();
        sqlx::query(
            "INSERT INTO wg_peers(
                id, user_id, name, label, public_key,
                preshared_key_enc, allowed_ip, endpoint, keepalive,
                created_at, updated_at, rate_kbps
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)",
        )
        .bind(&peer.id)
        .bind(peer.user_id.as_deref())
        .bind(peer.name.as_deref())
        .bind(peer.label.as_deref())
        .bind(peer.public_key.as_slice())
        .bind(peer.preshared_key_enc.as_deref())
        .bind(&peer.allowed_ip)
        .bind(peer.endpoint.as_deref())
        .bind(peer.keepalive)
        .bind(now)
        .bind(now)
        .execute(self.pool)
        .await?;

        Ok(WgPeerRow {
            id: peer.id,
            user_id: peer.user_id,
            name: peer.name,
            label: peer.label,
            public_key: peer.public_key,
            preshared_key_enc: peer.preshared_key_enc,
            allowed_ip: peer.allowed_ip,
            endpoint: peer.endpoint,
            keepalive: peer.keepalive,
            created_at: now,
            updated_at: now,
            rate_kbps: 0,
        })
    }

    /// Replace the keypair of an existing peer (used for rotation). Returns
    /// the new row or `None` when `id` is unknown. Client private keys are
    /// never persisted, so rotation only updates the stored public half.
    pub async fn rotate_keys(
        &self,
        id: &str,
        new_public_key: [u8; 32],
        new_preshared_key_enc: Option<Vec<u8>>,
    ) -> crate::Result<Option<WgPeerRow>> {
        let now = chrono::Utc::now().timestamp();
        let result = sqlx::query(
            "UPDATE wg_peers
                SET public_key = ?,
                    preshared_key_enc = ?,
                    updated_at = ?
              WHERE id = ?",
        )
        .bind(new_public_key.as_slice())
        .bind(new_preshared_key_enc.as_deref())
        .bind(now)
        .bind(id)
        .execute(self.pool)
        .await?;

        if result.rows_affected() == 0 {
            return Ok(None);
        }
        self.get(id).await
    }

    /// Delete a peer by id. Returns `true` if a row was removed.
    pub async fn delete(&self, id: &str) -> crate::Result<bool> {
        let result = sqlx::query("DELETE FROM wg_peers WHERE id = ?")
            .bind(id)
            .execute(self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Fetch the first peer row attached to `user_id`, if any.
    pub async fn get_by_user(&self, user_id: &str) -> crate::Result<Option<WgPeerRow>> {
        let row = sqlx::query_as::<_, WgPeerTuple>(
            "SELECT id, user_id, name, label, public_key,
                    preshared_key_enc, allowed_ip, endpoint, keepalive,
                    created_at, updated_at, rate_kbps
               FROM wg_peers
              WHERE user_id = ?
              ORDER BY created_at ASC, id ASC
              LIMIT 1",
        )
        .bind(user_id)
        .fetch_optional(self.pool)
        .await?;

        row.map(row_into_peer).transpose()
    }

    /// Fetch the peer holding `allowed_ip`, if any.
    pub async fn get_by_allowed_ip(&self, allowed_ip: &str) -> crate::Result<Option<WgPeerRow>> {
        let row = sqlx::query_as::<_, WgPeerTuple>(
            "SELECT id, user_id, name, label, public_key,
                    preshared_key_enc, allowed_ip, endpoint, keepalive,
                    created_at, updated_at, rate_kbps
               FROM wg_peers
              WHERE allowed_ip = ?",
        )
        .bind(allowed_ip)
        .fetch_optional(self.pool)
        .await?;

        row.map(row_into_peer).transpose()
    }

    /// List the peers with a rate limit.
    pub async fn list_rated(&self) -> crate::Result<Vec<WgPeerRow>> {
        let rows = sqlx::query_as::<_, WgPeerTuple>(
            "SELECT id, user_id, name, label, public_key,
                    preshared_key_enc, allowed_ip, endpoint, keepalive,
                    created_at, updated_at, rate_kbps
               FROM wg_peers
              WHERE rate_kbps > 0
              ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(self.pool)
        .await?;

        rows.into_iter().map(row_into_peer).collect()
    }

    /// List every peer attached to `user_id` in creation order.
    pub async fn list_by_user(&self, user_id: &str) -> crate::Result<Vec<WgPeerRow>> {
        let rows = sqlx::query_as::<_, WgPeerTuple>(
            "SELECT id, user_id, name, label, public_key,
                    preshared_key_enc, allowed_ip, endpoint, keepalive,
                    created_at, updated_at, rate_kbps
               FROM wg_peers
              WHERE user_id = ?
              ORDER BY created_at ASC, id ASC",
        )
        .bind(user_id)
        .fetch_all(self.pool)
        .await?;

        rows.into_iter().map(row_into_peer).collect()
    }

    /// Count peers attached to `user_id`.
    pub async fn count_by_user(&self, user_id: &str) -> crate::Result<i64> {
        let (count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM wg_peers WHERE user_id = ?")
            .bind(user_id)
            .fetch_one(self.pool)
            .await?;
        Ok(count)
    }

    /// Add a peer for `user_id` by inserting the given peer row and
    /// flipping `users.wg_enabled = 1` atomically. `insert.user_id`
    /// must equal `user_id`.
    pub async fn add_peer_for_user(
        &self,
        user_id: &str,
        insert: WgPeerInsert,
    ) -> crate::Result<WgPeerRow> {
        if insert.user_id.as_deref() != Some(user_id) {
            return Err(crate::DbError::Invalid(
                "WgPeerInsert.user_id must match enable_user user_id".into(),
            ));
        }
        let now = chrono::Utc::now().timestamp();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let exists: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
        if exists.is_none() {
            return Err(crate::DbError::NotFound);
        }
        sqlx::query(
            "INSERT INTO wg_peers(
                id, user_id, name, label, public_key,
                preshared_key_enc, allowed_ip, endpoint, keepalive,
                created_at, updated_at, rate_kbps
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)",
        )
        .bind(&insert.id)
        .bind(insert.user_id.as_deref())
        .bind(insert.name.as_deref())
        .bind(insert.label.as_deref())
        .bind(insert.public_key.as_slice())
        .bind(insert.preshared_key_enc.as_deref())
        .bind(&insert.allowed_ip)
        .bind(insert.endpoint.as_deref())
        .bind(insert.keepalive)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            if is_unique_violation(&e) {
                crate::DbError::Invalid("wg peer conflict (public_key or allowed_ip)".into())
            } else {
                crate::DbError::Sqlx(e)
            }
        })?;
        sqlx::query("UPDATE users SET wg_enabled = 1 WHERE id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(WgPeerRow {
            id: insert.id,
            user_id: insert.user_id,
            name: insert.name,
            label: insert.label,
            public_key: insert.public_key,
            preshared_key_enc: insert.preshared_key_enc,
            allowed_ip: insert.allowed_ip,
            endpoint: insert.endpoint,
            keepalive: insert.keepalive,
            created_at: now,
            updated_at: now,
            rate_kbps: 0,
        })
    }

    /// Backwards-compatible wrapper for the original user-enable helper.
    pub async fn enable_user(
        &self,
        user_id: &str,
        insert: WgPeerInsert,
    ) -> crate::Result<WgPeerRow> {
        self.add_peer_for_user(user_id, insert).await
    }

    /// Delete one peer under `user_id`, clearing `users.wg_enabled` in
    /// the same transaction when it was the last peer.
    pub async fn delete_for_user(&self, user_id: &str, peer_id: &str) -> crate::Result<bool> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let result = sqlx::query("DELETE FROM wg_peers WHERE id = ? AND user_id = ?")
            .bind(peer_id)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        if result.rows_affected() == 0 {
            tx.commit().await?;
            return Ok(false);
        }

        let (remaining,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM wg_peers WHERE user_id = ?")
                .bind(user_id)
                .fetch_one(&mut *tx)
                .await?;
        if remaining == 0 {
            sqlx::query("UPDATE users SET wg_enabled = 0 WHERE id = ?")
                .bind(user_id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    /// Update a peer's admin label. Returns `true` if the peer existed.
    pub async fn update_label(&self, peer_id: &str, label: Option<&str>) -> crate::Result<bool> {
        let result = sqlx::query("UPDATE wg_peers SET label = ?, updated_at = ? WHERE id = ?")
            .bind(label)
            .bind(chrono::Utc::now().timestamp())
            .bind(peer_id)
            .execute(self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Disable WG for `user_id`: drop the peer row (if any) and clear
    /// `users.wg_enabled`. Returns `true` when the user existed.
    pub async fn disable_user(&self, user_id: &str) -> crate::Result<bool> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query("DELETE FROM wg_peers WHERE user_id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        let result = sqlx::query("UPDATE users SET wg_enabled = 0 WHERE id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(result.rows_affected() > 0)
    }

    /// Fetch the configured per-peer WG rate limit in Kbit/s. `0` means
    /// unlimited and is also returned when the peer row does not exist.
    pub async fn get_rate(&self, peer_id: &str) -> crate::Result<u32> {
        let row: Option<(i64,)> = sqlx::query_as("SELECT rate_kbps FROM wg_peers WHERE id = ?")
            .bind(peer_id)
            .fetch_optional(self.pool)
            .await?;
        row.map(|(rate,)| db_wg_rate_to_u32(rate))
            .transpose()
            .map(|rate| rate.unwrap_or(0))
    }

    /// Set the configured per-peer WG rate limit in Kbit/s. `0` means
    /// unlimited. Missing peer rows are ignored.
    pub async fn set_rate(&self, peer_id: &str, rate_kbps: u32) -> crate::Result<()> {
        let rate_kbps = wg_rate_to_db(rate_kbps)?;
        sqlx::query("UPDATE wg_peers SET rate_kbps = ?, updated_at = ? WHERE id = ?")
            .bind(rate_kbps)
            .bind(chrono::Utc::now().timestamp())
            .bind(peer_id)
            .execute(self.pool)
            .await?;
        Ok(())
    }

    pub async fn enable_tunnel(
        &self,
        peer_id: &str,
        psk: &[u8; 32],
    ) -> crate::Result<Option<[u8; 32]>> {
        let key = self.data_key()?;
        let pepper = ServerConfigRepo::new(self.pool)
            .tunnel_lookup_pepper_or_init()
            .await?;
        let sealed = key
            .seal(psk)
            .map_err(|e| crate::DbError::Invalid(format!("seal tunnel PSK: {e}")))?;
        let hash = tunnel_psk_lookup_hash(&pepper, psk);
        self.write_tunnel_psk(peer_id, &sealed, &hash).await
    }

    pub async fn disable_tunnel(&self, peer_id: &str) -> crate::Result<()> {
        let now = chrono::Utc::now().timestamp();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let result = sqlx::query(
            "UPDATE wg_peers
                SET tunnel_psk_enc = NULL,
                    tunnel_psk_lookup_hash = NULL,
                    tunnel_enabled = 0,
                    updated_at = ?
              WHERE id = ?",
        )
        .bind(now)
        .bind(peer_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        if result.rows_affected() == 0 {
            return Err(crate::DbError::NotFound);
        }
        Ok(())
    }

    pub async fn rotate_tunnel_psk(&self, peer_id: &str) -> crate::Result<[u8; 32]> {
        let mut psk = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut psk);
        let _ = self.enable_tunnel(peer_id, &psk).await?;
        Ok(psk)
    }

    pub async fn lookup_peer_by_tunnel_psk_hash(
        &self,
        hash: &[u8; 32],
    ) -> crate::Result<Option<TunnelLookup>> {
        let row: Option<(String, Vec<u8>, Vec<u8>)> = sqlx::query_as(
            "SELECT id, tunnel_psk_enc, tunnel_psk_lookup_hash
               FROM wg_peers
              WHERE tunnel_enabled = 1
                AND tunnel_psk_lookup_hash = ?
                AND tunnel_psk_enc IS NOT NULL
                AND NOT EXISTS (SELECT 1 FROM users u JOIN managed_desired_users m ON m.user_id=u.id
                   WHERE u.id=wg_peers.user_id AND u.expires_at IS NOT NULL AND u.expires_at <= unixepoch())
              LIMIT 1",
        )
        .bind(hash.as_slice())
        .fetch_optional(self.pool)
        .await?;

        row.map(|(peer_id, tunnel_psk_enc, raw_hash)| {
            let tunnel_psk_lookup_hash =
                <[u8; 32]>::try_from(raw_hash.as_slice()).map_err(|_| {
                    crate::DbError::Invalid("wg_peers.tunnel_psk_lookup_hash length".into())
                })?;
            Ok(TunnelLookup {
                peer_id,
                tunnel_psk_enc,
                tunnel_psk_lookup_hash,
            })
        })
        .transpose()
    }

    pub async fn tunnel_lookup_hash_for_peer(
        &self,
        peer_id: &str,
    ) -> crate::Result<Option<[u8; 32]>> {
        let row: Option<(Option<Vec<u8>>,)> =
            sqlx::query_as("SELECT tunnel_psk_lookup_hash FROM wg_peers WHERE id = ?")
                .bind(peer_id)
                .fetch_optional(self.pool)
                .await?;
        let Some((Some(hash),)) = row else {
            return Ok(None);
        };
        fixed_32(hash, "wg_peers.tunnel_psk_lookup_hash").map(Some)
    }

    pub async fn count_tunnel_enabled(&self) -> crate::Result<i64> {
        let (count,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM wg_peers WHERE tunnel_enabled = 1")
                .fetch_one(self.pool)
                .await?;
        Ok(count)
    }

    async fn write_tunnel_psk(
        &self,
        peer_id: &str,
        sealed: &[u8],
        hash: &[u8; 32],
    ) -> crate::Result<Option<[u8; 32]>> {
        let now = chrono::Utc::now().timestamp();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let prior_hash: Option<(Vec<u8>,)> = sqlx::query_as(
            "SELECT tunnel_psk_lookup_hash
               FROM wg_peers
              WHERE id = ?
                AND tunnel_enabled = 1
                AND tunnel_psk_lookup_hash IS NOT NULL",
        )
        .bind(peer_id)
        .fetch_optional(&mut *tx)
        .await?;
        let prior_hash = prior_hash
            .map(|(hash,)| fixed_32(hash, "wg_peers.tunnel_psk_lookup_hash"))
            .transpose()?;
        let result = sqlx::query(
            "UPDATE wg_peers
                SET tunnel_psk_enc = ?,
                    tunnel_psk_lookup_hash = ?,
                    tunnel_enabled = 1,
                    updated_at = ?
              WHERE id = ?",
        )
        .bind(sealed)
        .bind(hash.as_slice())
        .bind(now)
        .bind(peer_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            if is_unique_violation(&e) {
                crate::DbError::Invalid("wg peer tunnel PSK lookup conflict".into())
            } else {
                crate::DbError::Sqlx(e)
            }
        })?;
        tx.commit().await?;
        if result.rows_affected() == 0 {
            return Err(crate::DbError::NotFound);
        }
        Ok(prior_hash)
    }
}

#[derive(Debug, Clone)]
pub struct TunnelLookup {
    pub peer_id: String,
    pub tunnel_psk_enc: Vec<u8>,
    pub tunnel_psk_lookup_hash: [u8; 32],
}

fn row_into_peer(row: WgPeerTuple) -> crate::Result<WgPeerRow> {
    let (
        id,
        user_id,
        name,
        label,
        public_key,
        preshared_key_enc,
        allowed_ip,
        endpoint,
        keepalive,
        created_at,
        updated_at,
        rate_kbps,
    ) = row;
    let public_key = <[u8; 32]>::try_from(public_key.as_slice())
        .map_err(|_| crate::DbError::Invalid("wg_peers.public_key length".into()))?;
    Ok(WgPeerRow {
        id,
        user_id,
        name,
        label,
        public_key,
        preshared_key_enc,
        allowed_ip,
        endpoint,
        keepalive,
        created_at,
        updated_at,
        rate_kbps: db_wg_rate_to_u32(rate_kbps)?,
    })
}

pub fn tunnel_psk_lookup_hash(pepper: &[u8; 32], psk: &[u8; 32]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    key_block[..pepper.len()].copy_from_slice(pepper);

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for (dst, key) in ipad.iter_mut().zip(key_block) {
        *dst ^= key;
    }
    for (dst, key) in opad.iter_mut().zip(key_block) {
        *dst ^= key;
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(psk);
    let inner = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner);
    outer.finalize().into()
}

fn fixed_32(value: Vec<u8>, name: &str) -> crate::Result<[u8; 32]> {
    <[u8; 32]>::try_from(value.as_slice())
        .map_err(|_| crate::DbError::Invalid(format!("{name} must be exactly 32 bytes")))
}

fn db_wg_rate_to_u32(rate_kbps: i64) -> crate::Result<u32> {
    let rate_kbps = u32::try_from(rate_kbps)
        .map_err(|_| crate::DbError::Invalid(format!("invalid wg rate_kbps: {rate_kbps}")))?;
    wg_rate_to_db(rate_kbps).map(|_| rate_kbps)
}

fn wg_rate_to_db(rate_kbps: u32) -> crate::Result<i64> {
    if rate_kbps > WgRepo::MAX_RATE_KBPS {
        return Err(crate::DbError::Invalid(format!(
            "wg rate_kbps must be between 0 and {}",
            WgRepo::MAX_RATE_KBPS
        )));
    }
    Ok(i64::from(rate_kbps))
}

/// A single proxy-enabled user joined with the encrypted password blob.
/// Consumers decrypt the blob at the edge so the DB layer never sees
/// plaintext credentials.
#[derive(Debug, Clone)]
pub struct ProxyCredentialRow {
    pub user_id: String,
    pub username: String,
    pub password_enc: Vec<u8>,
    pub created_at: i64,
    pub updated_at: i64,
}

type ProxyTuple = (String, String, Vec<u8>, i64, i64);

fn proxy_row_from_tuple(t: ProxyTuple) -> ProxyCredentialRow {
    let (user_id, username, password_enc, created_at, updated_at) = t;
    ProxyCredentialRow {
        user_id,
        username,
        password_enc,
        created_at,
        updated_at,
    }
}

impl<'a> ProxyRepo<'a> {
    pub fn new(pool: &'a Pool) -> Self {
        Self { pool }
    }

    /// Enable the proxy for an existing user: upsert the credential row
    /// and flip `users.proxy_enabled = 1` atomically. Requires that
    /// `user_id` already exists in `users`. Returns
    /// `Err(DbError::Invalid)` when `username` conflicts with another
    /// user's credential row.
    pub async fn enable_user(
        &self,
        user_id: &str,
        username: &str,
        password_enc: &[u8],
    ) -> crate::Result<()> {
        let now = chrono::Utc::now().timestamp();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let exists: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
        if exists.is_none() {
            return Err(crate::DbError::NotFound);
        }
        // Upsert: the user may have an existing row with a different
        // username; we replace both the username and the password blob.
        // The UNIQUE index on `username` rejects rows where the new value
        // is already claimed by a different user.
        sqlx::query(
            "INSERT INTO proxy_credentials(user_id, username, password_enc, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(user_id) DO UPDATE SET
                username = excluded.username,
                password_enc = excluded.password_enc,
                updated_at = excluded.updated_at",
        )
        .bind(user_id)
        .bind(username)
        .bind(password_enc)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            if is_unique_violation(&e) {
                crate::DbError::Invalid(format!("proxy username already exists: {username}"))
            } else {
                crate::DbError::Sqlx(e)
            }
        })?;
        sqlx::query("UPDATE users SET proxy_enabled = 1 WHERE id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Disable the proxy for `user_id`: delete the credential row and
    /// clear `users.proxy_enabled`. Returns `true` when the user
    /// existed (regardless of whether a credential row was present).
    pub async fn disable_user(&self, user_id: &str) -> crate::Result<bool> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query("DELETE FROM proxy_credentials WHERE user_id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        let result = sqlx::query("UPDATE users SET proxy_enabled = 0 WHERE id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(result.rows_affected() > 0)
    }

    /// Fetch the credential row attached to `user_id`, if any.
    pub async fn get_by_user(&self, user_id: &str) -> crate::Result<Option<ProxyCredentialRow>> {
        let row: Option<ProxyTuple> = sqlx::query_as(
            "SELECT user_id, username, password_enc, created_at, updated_at
               FROM proxy_credentials WHERE user_id = ?",
        )
        .bind(user_id)
        .fetch_optional(self.pool)
        .await?;
        Ok(row.map(proxy_row_from_tuple))
    }

    /// Fetch the credential row matching `username`. The username is the
    /// public identifier used by SOCKS5 / HTTP CONNECT clients.
    pub async fn get_by_username(
        &self,
        username: &str,
    ) -> crate::Result<Option<ProxyCredentialRow>> {
        let row: Option<ProxyTuple> = sqlx::query_as(
            "SELECT user_id, username, password_enc, created_at, updated_at
               FROM proxy_credentials WHERE username = ?",
        )
        .bind(username)
        .fetch_optional(self.pool)
        .await?;
        Ok(row.map(proxy_row_from_tuple))
    }

    /// Replace only the password blob for an existing user. Returns
    /// `true` when a credential row was updated; `false` when the user
    /// has no credential row (caller should fall back to `enable_user`).
    pub async fn update_password(
        &self,
        user_id: &str,
        new_password_enc: &[u8],
    ) -> crate::Result<bool> {
        let now = chrono::Utc::now().timestamp();
        let result = sqlx::query(
            "UPDATE proxy_credentials
                SET password_enc = ?, updated_at = ?
              WHERE user_id = ?",
        )
        .bind(new_password_enc)
        .bind(now)
        .bind(user_id)
        .execute(self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// List every proxy-enabled user credential in creation order.
    pub async fn list(&self) -> crate::Result<Vec<ProxyCredentialRow>> {
        let rows: Vec<ProxyTuple> = sqlx::query_as(
            "SELECT user_id, username, password_enc, created_at, updated_at
               FROM proxy_credentials
              WHERE NOT EXISTS (SELECT 1 FROM users u JOIN managed_desired_users m ON m.user_id=u.id
                   WHERE u.id=proxy_credentials.user_id AND u.expires_at IS NOT NULL AND u.expires_at <= unixepoch())
              ORDER BY created_at ASC, user_id ASC",
        )
        .fetch_all(self.pool)
        .await?;
        Ok(rows.into_iter().map(proxy_row_from_tuple).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::{
        SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous,
    };

    fn tc_insert(id: &str, rate_kbps: i64) -> TcRuleInsert {
        let n = 0x2000 + i64::from(id.as_bytes()[0]);
        TcRuleInsert {
            id: id.to_owned(),
            owner: "wg".to_owned(),
            class_dev: "wg0".to_owned(),
            redirect_from: None,
            parent: "1:".to_owned(),
            direction: "egress".to_owned(),
            class_id: n,
            rate_kbps,
            filter_kind: "u32".to_owned(),
            filter_protocol: "ip".to_owned(),
            filter_prio: 10,
            filter_handle: n,
            filter_spec: format!("dst {id}"),
            comment_tag: format!("tag-{id}"),
        }
    }

    #[tokio::test]
    async fn replace_owner_rewrites_only_what_changed() {
        let (_dir, pool) = pool().await;
        let repo = TcRulesRepo::new(&pool);
        repo.replace_owner(
            "wg",
            vec![
                tc_insert("a", 100),
                tc_insert("b", 100),
                tc_insert("c", 100),
            ],
        )
        .await
        .unwrap();
        repo.replace_owner(
            "ss",
            vec![TcRuleInsert {
                owner: "ss".into(),
                ..tc_insert("s", 5)
            }],
        )
        .await
        .unwrap();
        // Mark the stored rows so a rewrite shows.
        sqlx::query("UPDATE tc_rules SET created_at = 1, updated_at = 1")
            .execute(&pool)
            .await
            .unwrap();

        // a unchanged, b new rate, c removed, d added.
        let out = repo
            .replace_owner(
                "wg",
                vec![
                    tc_insert("a", 100),
                    tc_insert("b", 200),
                    tc_insert("d", 100),
                ],
            )
            .await
            .unwrap();
        assert_eq!(
            out.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            vec!["a", "b", "d"]
        );

        let rows = repo.list(Some("wg")).await.unwrap();
        let by_id: std::collections::HashMap<_, _> =
            rows.iter().map(|r| (r.id.as_str(), r)).collect();
        assert_eq!(by_id.len(), 3);
        assert_eq!(
            (by_id["a"].created_at, by_id["a"].updated_at),
            (1, 1),
            "unchanged row kept"
        );
        assert_eq!(by_id["b"].rate_kbps, 200);
        assert_eq!(by_id["b"].created_at, 1);
        assert!(by_id["b"].updated_at > 1, "changed row updated");
        assert!(by_id["d"].created_at > 1, "new row inserted");
        assert!(!by_id.contains_key("c"), "removed row deleted");
        assert_eq!(
            repo.list(Some("ss")).await.unwrap().len(),
            1,
            "other owners untouched"
        );
    }

    async fn pool() -> (tempfile::TempDir, crate::Pool) {
        let dir = tempfile::Builder::new()
            .prefix("nsp-db-repo-test-")
            .tempdir()
            .expect("temp dir");
        let pool = crate::open(&dir.path().join("t.db"))
            .await
            .expect("open db");
        (dir, pool)
    }

    async fn raw_pool() -> (tempfile::TempDir, crate::Pool) {
        let dir = tempfile::Builder::new()
            .prefix("nsp-db-repo-raw-test-")
            .tempdir()
            .expect("temp dir");
        let opts = SqliteConnectOptions::new()
            .filename(dir.path().join("t.db"))
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .expect("open raw db");
        (dir, pool)
    }

    async fn run_raw_sql(pool: &crate::Pool, sql: &str) {
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned()))
            .execute(pool)
            .await
            .expect("run sql");
    }

    fn wg_peer(id: &str, key_byte: u8, allowed_ip: &str) -> WgPeerInsert {
        WgPeerInsert {
            id: id.to_owned(),
            user_id: None,
            name: None,
            label: None,
            public_key: [key_byte; 32],
            preshared_key_enc: None,
            allowed_ip: allowed_ip.to_owned(),
            endpoint: None,
            keepalive: None,
        }
    }

    /// Test helper: drain `expire_due` into a single concatenated
    /// `ExpireSweep` so the existing assertion shapes (single-user
    /// vectors, totals) keep working with the per-chunk callback API.
    async fn collect_sweep(repo: &UsersRepo<'_>, now: i64) -> crate::Result<ExpireSweep> {
        let mut acc = ExpireSweep::default();
        repo.expire_due(now, |chunk| {
            acc.changed_user_ids.extend(chunk.changed_user_ids);
            async {}
        })
        .await?;
        Ok(acc)
    }

    #[tokio::test]
    async fn ss_legacy_method_constraints_and_reset() {
        let (_dir, pool) = pool().await;
        let ss = SsRepo::new(&pool);
        UsersRepo::new(&pool)
            .create("legacy", "legacy", None, None)
            .await
            .unwrap();
        ss.enable_user("legacy", b"sealed").await.unwrap();
        let method: String = sqlx::query_scalar("SELECT method FROM ss_credentials")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(method, "2022-blake3-aes-128-gcm");
        for (method, port, error) in [
            ("aes-192-gcm", Some(11001), "CHECK"),
            ("chacha20-ietf-poly1305", None, "legacy"),
        ] {
            let err = sqlx::query("UPDATE ss_credentials SET method = ?, port = ?")
                .bind(method)
                .bind(port)
                .execute(&pool)
                .await
                .unwrap_err();
            assert!(err.to_string().contains(error), "{err}");
        }
        sqlx::query("DELETE FROM ss_credentials")
            .execute(&pool)
            .await
            .unwrap();
        let err = sqlx::query("INSERT INTO ss_credentials(user_id,psk_enc,updated_at,method) VALUES('legacy',X'00',0,'aes-128-gcm')")
            .execute(&pool).await.unwrap_err();
        assert!(err.to_string().contains("legacy"), "{err}");
        ss.upsert_legacy("legacy", "aes-256-gcm", b"sealed", 11001, 512)
            .await
            .unwrap();
        let row = ss.get_user("legacy").await.unwrap().unwrap();
        assert_eq!(row.method, "aes-256-gcm");
        assert_eq!(row.rate_kbps, 512);
        assert!(ss.set_port("legacy", None).await.is_err());
        ss.enable_user("legacy", b"new-sealed").await.unwrap();
        assert_eq!(
            ss.get_user("legacy").await.unwrap().unwrap().method,
            "2022-blake3-aes-128-gcm"
        );
    }

    #[tokio::test]
    async fn ss_credentials_db_rejects_nonzero_rate_with_null_port() {
        let (_dir, pool) = pool().await;
        let users = UsersRepo::new(&pool);
        let ss = SsRepo::new(&pool);

        users
            .create("ss-check", "alice-ss-check", None, None)
            .await
            .unwrap();
        ss.enable_user("ss-check", b"sealed-check").await.unwrap();
        assert!(ss.set_port("ss-check", Some(4501)).await.unwrap());
        assert!(ss.set_rate("ss-check", 512).await.unwrap());

        let err = sqlx::query("UPDATE ss_credentials SET port = NULL WHERE user_id = ?")
            .bind("ss-check")
            .execute(&pool)
            .await
            .expect_err("CHECK constraint should reject clearing a rated port");
        assert!(
            err.to_string().contains("CHECK constraint failed"),
            "got: {err}"
        );
        assert_eq!(ss.get_port("ss-check").await.unwrap(), Some(4501));
        assert_eq!(ss.get_rate("ss-check").await.unwrap(), Some(512));
    }

    #[tokio::test]
    async fn ss_credentials_migration_clamps_nonzero_rate_with_null_port_to_zero() {
        let (_dir, pool) = raw_pool().await;
        run_raw_sql(
            &pool,
            r"
            CREATE TABLE users (
              id TEXT PRIMARY KEY
            );
            CREATE TABLE ss_credentials (
              user_id    TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
              psk_enc    BLOB NOT NULL,
              updated_at INTEGER NOT NULL,
              port       INTEGER NULL CHECK (port IS NULL OR (port BETWEEN 1 AND 65535)),
              rate_kbps  INTEGER NOT NULL DEFAULT 0 CHECK (rate_kbps BETWEEN 0 AND 1000000)
            );
            CREATE UNIQUE INDEX idx_ss_credentials_port
              ON ss_credentials(port)
              WHERE port IS NOT NULL;
            INSERT INTO users(id) VALUES ('ss-migrate');
            INSERT INTO ss_credentials(user_id, psk_enc, updated_at, port, rate_kbps)
              VALUES ('ss-migrate', x'01020304', 123, NULL, 768);
            ",
        )
        .await;

        run_raw_sql(
            &pool,
            include_str!("../../../migrations/0014_ss_rate_requires_port.sql"),
        )
        .await;

        let row: (Option<i64>, i64) =
            sqlx::query_as("SELECT port, rate_kbps FROM ss_credentials WHERE user_id = ?")
                .bind("ss-migrate")
                .fetch_one(&pool)
                .await
                .expect("load migrated credential");
        assert_eq!(row, (None, 0));
    }

    #[tokio::test]
    async fn ss_repo_port_overrides_round_trip() {
        let (_dir, pool) = pool().await;
        let users = UsersRepo::new(&pool);
        let ss = SsRepo::new(&pool);

        users
            .create("ss-a", "alice-ss-port", None, None)
            .await
            .unwrap();
        ss.enable_user("ss-a", b"sealed-a").await.unwrap();

        assert_eq!(ss.get_port("ss-a").await.unwrap(), None);
        assert!(!ss.port_in_use(4434).await.unwrap());

        assert!(ss.set_port("ss-a", Some(4434)).await.unwrap());
        assert_eq!(ss.get_port("ss-a").await.unwrap(), Some(4434));
        assert!(ss.port_in_use(4434).await.unwrap());

        let row = ss.get_user("ss-a").await.unwrap().unwrap();
        assert_eq!(row.port, Some(4434));

        let rows = ss.list_with_ports().await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, "ss-a");
        assert_eq!(rows[0].port, Some(4434));

        assert!(ss.set_port("ss-a", None).await.unwrap());
        assert_eq!(ss.get_port("ss-a").await.unwrap(), None);
        assert!(!ss.port_in_use(4434).await.unwrap());

        assert!(!ss.set_port("missing", Some(4435)).await.unwrap());
    }

    #[tokio::test]
    async fn ss_repo_rejects_duplicate_and_zero_ports() {
        let (_dir, pool) = pool().await;
        let users = UsersRepo::new(&pool);
        let ss = SsRepo::new(&pool);

        users
            .create("ss-a", "alice-ss-dup", None, None)
            .await
            .unwrap();
        users
            .create("ss-b", "bob-ss-dup", None, None)
            .await
            .unwrap();
        ss.enable_user("ss-a", b"sealed-a").await.unwrap();
        ss.enable_user("ss-b", b"sealed-b").await.unwrap();

        assert!(ss.set_port("ss-a", Some(4434)).await.unwrap());

        let err = ss.set_port("ss-b", Some(4434)).await.unwrap_err();
        assert!(
            matches!(err, crate::DbError::Invalid(msg) if msg == "ss port already in use: 4434")
        );

        let err = ss.set_port("ss-b", Some(0)).await.unwrap_err();
        assert!(matches!(err, crate::DbError::Invalid(msg) if msg == "ss port must be non-zero"));
    }

    #[tokio::test]
    async fn ss_repo_port_in_use_concurrent_enable() {
        let (_dir, pool) = pool().await;
        let users = UsersRepo::new(&pool);
        let ss = SsRepo::new(&pool);
        let ids = [
            "ss-race-0",
            "ss-race-1",
            "ss-race-2",
            "ss-race-3",
            "ss-race-4",
            "ss-race-5",
            "ss-race-6",
            "ss-race-7",
            "ss-race-8",
            "ss-race-9",
        ];
        for (idx, id) in ids.iter().enumerate() {
            users
                .create(id, &format!("ss-race-user-{idx}"), None, None)
                .await
                .unwrap();
            ss.enable_user(id, format!("sealed-{idx}").as_bytes())
                .await
                .unwrap();
        }

        let (r0, r1, r2, r3, r4, r5, r6, r7, r8, r9) = tokio::join!(
            ss.set_port(ids[0], Some(4500)),
            ss.set_port(ids[1], Some(4500)),
            ss.set_port(ids[2], Some(4500)),
            ss.set_port(ids[3], Some(4500)),
            ss.set_port(ids[4], Some(4500)),
            ss.set_port(ids[5], Some(4500)),
            ss.set_port(ids[6], Some(4500)),
            ss.set_port(ids[7], Some(4500)),
            ss.set_port(ids[8], Some(4500)),
            ss.set_port(ids[9], Some(4500)),
        );

        let mut winners = 0;
        let mut conflicts = 0;
        let results: [_; 10] = (r0, r1, r2, r3, r4, r5, r6, r7, r8, r9).into();
        for result in results {
            match result {
                Ok(true) => winners += 1,
                Err(crate::DbError::Invalid(msg)) if msg == "ss port already in use: 4500" => {
                    conflicts += 1;
                }
                other => panic!("unexpected set_port result: {other:?}"),
            }
        }
        assert_eq!(winners, 1);
        assert_eq!(conflicts, 9);
    }

    #[tokio::test]
    async fn ss_repo_rate_round_trip() {
        let (_dir, pool) = pool().await;
        let users = UsersRepo::new(&pool);
        let ss = SsRepo::new(&pool);

        users
            .create("ss-rate", "alice-ss-rate", None, None)
            .await
            .unwrap();
        ss.enable_user("ss-rate", b"sealed-rate").await.unwrap();

        assert_eq!(ss.get_rate("ss-rate").await.unwrap(), Some(0));
        let row = ss.get_user("ss-rate").await.unwrap().unwrap();
        assert_eq!(row.rate_kbps, 0);

        assert!(ss.set_port("ss-rate", Some(4502)).await.unwrap());
        assert!(ss.set_rate("ss-rate", 500).await.unwrap());
        assert_eq!(ss.get_rate("ss-rate").await.unwrap(), Some(500));
        let row = ss.get_user("ss-rate").await.unwrap().unwrap();
        assert_eq!(row.rate_kbps, 500);
    }

    #[tokio::test]
    async fn wg_repo_get_rate_returns_zero_when_no_row() {
        let (_dir, pool) = pool().await;
        let wg = WgRepo::new(&pool);

        assert_eq!(wg.get_rate("missing-peer").await.unwrap(), 0);
    }

    #[tokio::test]
    async fn wg_repo_set_rate_persists() {
        let (_dir, pool) = pool().await;
        let wg = WgRepo::new(&pool);
        let inserted = wg
            .insert(wg_peer("wg-rate", 10, "10.0.0.10"))
            .await
            .unwrap();
        assert_eq!(inserted.rate_kbps, 0);

        wg.set_rate("wg-rate", 500).await.unwrap();

        assert_eq!(wg.get_rate("wg-rate").await.unwrap(), 500);
        let row = wg.get("wg-rate").await.unwrap().unwrap();
        assert_eq!(row.rate_kbps, 500);
    }

    #[tokio::test]
    async fn ss_repo_set_rate_rejects_above_cap() {
        let (_dir, pool) = pool().await;
        let users = UsersRepo::new(&pool);
        let ss = SsRepo::new(&pool);

        users
            .create("ss-rate-cap", "alice-ss-rate-cap", None, None)
            .await
            .unwrap();
        ss.enable_user("ss-rate-cap", b"sealed-rate-cap")
            .await
            .unwrap();

        let err = ss.set_rate("ss-rate-cap", 1_000_001).await.unwrap_err();
        assert!(
            matches!(err, crate::DbError::Invalid(msg) if msg == "ss rate_kbps must be between 0 and 1000000")
        );
    }

    #[tokio::test]
    async fn wg_repo_set_rate_rejects_over_1_000_000() {
        let (_dir, pool) = pool().await;
        let wg = WgRepo::new(&pool);

        let err = wg.set_rate("wg-rate-cap", 1_000_001).await.unwrap_err();
        assert!(
            matches!(err, crate::DbError::Invalid(msg) if msg == "wg rate_kbps must be between 0 and 1000000")
        );
    }

    #[tokio::test]
    async fn ss_repo_get_rate_on_missing_user() {
        let (_dir, pool) = pool().await;
        let ss = SsRepo::new(&pool);

        assert_eq!(ss.get_rate("nonexistent").await.unwrap(), None);
    }

    #[tokio::test]
    async fn wg_repo_set_rate_zero_clears() {
        let (_dir, pool) = pool().await;
        let wg = WgRepo::new(&pool);
        wg.insert(wg_peer("wg-clear", 11, "10.0.0.11"))
            .await
            .unwrap();

        wg.set_rate("wg-clear", 750).await.unwrap();
        assert_eq!(wg.get_rate("wg-clear").await.unwrap(), 750);

        wg.set_rate("wg-clear", 0).await.unwrap();
        assert_eq!(wg.get_rate("wg-clear").await.unwrap(), 0);
        let row = wg.get("wg-clear").await.unwrap().unwrap();
        assert_eq!(row.rate_kbps, 0);
    }

    #[tokio::test]
    async fn wg_repo_multi_peer_user_helpers_preserve_user_flag() {
        let (_dir, pool) = pool().await;
        let users = UsersRepo::new(&pool);
        let wg = WgRepo::new(&pool);
        users.create("u-wg", "alice-wg", None, None).await.unwrap();
        users
            .create("u-other", "other-wg", None, None)
            .await
            .unwrap();

        let mut first = wg_peer("peer-b", 21, "10.0.0.21");
        first.user_id = Some("u-wg".to_owned());
        first.name = Some("alice-wg".to_owned());
        first.label = Some("laptop".to_owned());
        wg.add_peer_for_user("u-wg", first).await.unwrap();

        let mut second = wg_peer("peer-a", 22, "10.0.0.22");
        second.user_id = Some("u-wg".to_owned());
        second.name = Some("alice-wg".to_owned());
        wg.add_peer_for_user("u-wg", second).await.unwrap();

        let mut third = wg_peer("peer-c", 23, "10.0.0.23");
        third.user_id = Some("u-wg".to_owned());
        third.name = Some("alice-wg".to_owned());
        wg.add_peer_for_user("u-wg", third).await.unwrap();

        sqlx::query("UPDATE wg_peers SET created_at = CASE id WHEN 'peer-a' THEN 1 WHEN 'peer-b' THEN 2 ELSE 2 END")
            .execute(&pool)
            .await
            .unwrap();

        let listed = wg.list_by_user("u-wg").await.unwrap();
        assert_eq!(
            listed.iter().map(|row| row.id.as_str()).collect::<Vec<_>>(),
            vec!["peer-a", "peer-b", "peer-c"]
        );
        assert_eq!(wg.count_by_user("u-wg").await.unwrap(), 3);
        assert!(users.get("u-wg").await.unwrap().unwrap().wg_enabled);

        assert!(wg.update_label("peer-a", Some("phone")).await.unwrap());
        assert_eq!(
            wg.get("peer-a").await.unwrap().unwrap().label.as_deref(),
            Some("phone")
        );
        assert!(wg.update_label("peer-a", None).await.unwrap());
        assert!(wg.get("peer-a").await.unwrap().unwrap().label.is_none());
        assert!(!wg.update_label("missing-peer", Some("x")).await.unwrap());

        assert!(!wg.delete_for_user("u-other", "peer-a").await.unwrap());
        assert_eq!(wg.count_by_user("u-wg").await.unwrap(), 3);

        assert!(wg.delete_for_user("u-wg", "peer-a").await.unwrap());
        assert!(users.get("u-wg").await.unwrap().unwrap().wg_enabled);
        assert!(wg.delete_for_user("u-wg", "peer-b").await.unwrap());
        assert!(users.get("u-wg").await.unwrap().unwrap().wg_enabled);
        assert!(wg.delete_for_user("u-wg", "peer-c").await.unwrap());
        assert!(!users.get("u-wg").await.unwrap().unwrap().wg_enabled);
        assert_eq!(wg.count_by_user("u-wg").await.unwrap(), 0);
    }

    #[tokio::test]
    async fn wg_repo_add_peer_for_user_requires_existing_user() {
        let (_dir, pool) = pool().await;
        let wg = WgRepo::new(&pool);
        let mut peer = wg_peer("missing-user-peer", 24, "10.0.0.24");
        peer.user_id = Some("missing-user".to_owned());

        let err = wg
            .add_peer_for_user("missing-user", peer)
            .await
            .unwrap_err();
        assert!(matches!(err, crate::DbError::NotFound));
    }

    #[tokio::test]
    async fn wg_rate_migration_defaults_existing_rows_and_accepts_range() {
        let (_dir, pool) = raw_pool().await;
        sqlx::query(
            "CREATE TABLE wg_peers (id TEXT PRIMARY KEY, user_id TEXT NULL, name TEXT, public_key BLOB NOT NULL UNIQUE, preshared_key_enc BLOB, allowed_ip TEXT NOT NULL UNIQUE, endpoint TEXT, keepalive INTEGER, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)",
        )
        .execute(&pool)
        .await
        .unwrap();

        let now = chrono::Utc::now().timestamp();
        sqlx::query(
            "INSERT INTO wg_peers(id, user_id, name, public_key, preshared_key_enc, allowed_ip, endpoint, keepalive, created_at, updated_at) VALUES (?, NULL, NULL, ?, NULL, ?, NULL, NULL, ?, ?)",
        )
        .bind("legacy-peer")
        .bind([12u8; 32].as_slice())
        .bind("10.0.0.12")
        .bind(now)
        .bind(now)
        .execute(&pool)
            .await
            .unwrap();

        sqlx::query(include_str!("../../../migrations/0015_wg_rate.sql"))
            .execute(&pool)
            .await
            .unwrap();

        let (legacy_rate,): (i64,) =
            sqlx::query_as("SELECT rate_kbps FROM wg_peers WHERE id = 'legacy-peer'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(legacy_rate, 0);

        sqlx::query(
            "INSERT INTO wg_peers(id, user_id, name, public_key, preshared_key_enc, allowed_ip, endpoint, keepalive, created_at, updated_at, rate_kbps) VALUES (?, NULL, NULL, ?, NULL, ?, NULL, NULL, ?, ?, ?)",
        )
        .bind("max-rate-peer")
        .bind([13u8; 32].as_slice())
        .bind("10.0.0.13")
        .bind(now)
        .bind(now)
        .bind(1_000_000_i64)
        .execute(&pool)
        .await
        .unwrap();

        let (max_rate,): (i64,) =
            sqlx::query_as("SELECT rate_kbps FROM wg_peers WHERE id = 'max-rate-peer'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(max_rate, 1_000_000);
    }

    #[tokio::test]
    async fn user_row_round_trips_expires_at() {
        let (_dir, pool) = pool().await;
        let repo = UsersRepo::new(&pool);

        // Create with a deadline.
        repo.create("u-1", "alice", Some("note"), Some(1_800_000_000))
            .await
            .expect("create");
        let row = repo.get("u-1").await.expect("get").expect("present");
        assert_eq!(row.expires_at, Some(1_800_000_000));
        assert_eq!(row.note.as_deref(), Some("note"));

        // Create without a deadline.
        repo.create("u-2", "bob", None, None).await.expect("create");
        let row = repo.get("u-2").await.expect("get").expect("present");
        assert_eq!(row.expires_at, None);

        // Patch the deadline.
        assert!(repo
            .update_expires_at("u-1", Some(2_000_000_000))
            .await
            .unwrap());
        let row = repo.get("u-1").await.unwrap().unwrap();
        assert_eq!(row.expires_at, Some(2_000_000_000));

        // Clear the deadline.
        assert!(repo.update_expires_at("u-1", None).await.unwrap());
        let row = repo.get("u-1").await.unwrap().unwrap();
        assert_eq!(row.expires_at, None);

        // List preserves the column.
        let list = repo.list(None).await.unwrap();
        assert_eq!(list.len(), 2);
        let by_id: std::collections::HashMap<_, _> =
            list.into_iter().map(|r| (r.id.clone(), r)).collect();
        assert_eq!(by_id["u-1"].expires_at, None);
        assert_eq!(by_id["u-2"].expires_at, None);
    }

    #[tokio::test]
    async fn expire_due_deletes_wg_peer_and_proxy_credential() {
        // Pins NSP-005: expire_due must drop wg_peers and
        // proxy_credentials for due users in the same transaction
        // that flips their flags, because the WG and proxy drivers
        // build their active set by reading those tables directly
        // (no join on users.{wg,proxy}_enabled). Flag-only soft-disable
        // would leave traffic flowing.
        let (_dir, pool) = pool().await;
        let users = UsersRepo::new(&pool);
        users
            .create("u-exp", "expiring", None, Some(0))
            .await
            .expect("create user");

        // Seed every enable flag and the matching protocol rows. The
        // public_key + allowed_ip values just need to be unique inside
        // this test database — they never reach a real WG device here.
        sqlx::query(
            "UPDATE users SET ss_enabled = 1, wg_enabled = 1, proxy_enabled = 1 WHERE id = ?",
        )
        .bind("u-exp")
        .execute(&pool)
        .await
        .unwrap();
        let now = chrono::Utc::now().timestamp();
        for idx in 0..3u8 {
            sqlx::query(
                "INSERT INTO wg_peers(id, user_id, name, public_key, preshared_key_enc,
                                      allowed_ip, endpoint, keepalive, created_at, updated_at)
                 VALUES (?, ?, NULL, ?, NULL, ?, NULL, NULL, ?, ?)",
            )
            .bind(format!("peer-exp-{idx}"))
            .bind("u-exp")
            .bind([idx + 1; 32].as_slice())
            .bind(format!("10.0.0.{}/32", 42 + idx))
            .bind(now)
            .bind(now)
            .execute(&pool)
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO proxy_credentials(user_id, username, password_enc, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind("u-exp")
        .bind("expiring-user")
        .bind(b"sealed-blob".as_slice())
        .bind(now)
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();

        // Sanity: rows exist pre-sweep.
        let wg_repo = WgRepo::new(&pool);
        assert_eq!(wg_repo.list_by_user("u-exp").await.unwrap().len(), 3);
        let proxy_repo = ProxyRepo::new(&pool);
        assert!(proxy_repo.get_by_user("u-exp").await.unwrap().is_some());

        let sweep = collect_sweep(&users, chrono::Utc::now().timestamp())
            .await
            .unwrap();
        assert_eq!(sweep.changed_user_ids, vec!["u-exp".to_owned()]);

        // Flags cleared.
        let row = users.get("u-exp").await.unwrap().unwrap();
        assert!(!row.ss_enabled);
        assert!(!row.wg_enabled);
        assert!(!row.proxy_enabled);

        // WG peer + proxy credential blobs gone — the drivers will
        // observe an empty active set on their next reconcile pass.
        assert!(wg_repo.list_by_user("u-exp").await.unwrap().is_empty());
        assert!(proxy_repo.get_by_user("u-exp").await.unwrap().is_none());

        // The user row itself survives so audit history and traffic
        // samples stay attached to a real identity.
        assert!(users.get("u-exp").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn expire_due_deletes_all_wg_peers_for_one_user() {
        let (_dir, pool) = pool().await;
        let users = UsersRepo::new(&pool);
        users
            .create("u-many-wg", "multi peer", None, Some(0))
            .await
            .expect("create user");
        sqlx::query("UPDATE users SET wg_enabled = 1 WHERE id = ?")
            .bind("u-many-wg")
            .execute(&pool)
            .await
            .unwrap();

        let now = chrono::Utc::now().timestamp();
        let peer_ids = ["peer-many-a", "peer-many-b", "peer-many-c"];
        for (idx, peer_id) in peer_ids.iter().enumerate() {
            sqlx::query(
                "INSERT INTO wg_peers(id, user_id, name, public_key, preshared_key_enc,
                                      allowed_ip, endpoint, keepalive, created_at, updated_at)
                 VALUES (?, ?, NULL, ?, NULL, ?, NULL, NULL, ?, ?)",
            )
            .bind(*peer_id)
            .bind("u-many-wg")
            .bind([idx as u8 + 11; 32].as_slice())
            .bind(format!("10.0.1.{}/32", idx + 10))
            .bind(now)
            .bind(now)
            .execute(&pool)
            .await
            .unwrap();
        }

        let wg_repo = WgRepo::new(&pool);
        assert_eq!(wg_repo.list_by_user("u-many-wg").await.unwrap().len(), 3);

        let sweep = collect_sweep(&users, now).await.unwrap();
        assert_eq!(sweep.changed_user_ids, vec!["u-many-wg".to_owned()]);

        for peer_id in peer_ids {
            assert!(
                wg_repo.get(peer_id).await.unwrap().is_none(),
                "{peer_id} should be deleted"
            );
        }
        assert!(wg_repo.list_by_user("u-many-wg").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn expire_due_returns_only_active_protocol_rows() {
        let (_dir, pool) = pool().await;
        let repo = UsersRepo::new(&pool);
        repo.create("u-due", "due", None, Some(0)).await.unwrap();
        repo.create("u-future", "future", None, Some(i64::MAX))
            .await
            .unwrap();
        repo.create("u-none", "none", None, None).await.unwrap();
        // Past-deadline row whose protocol flags are already all zero;
        // sweeper should ignore it so we don't write a redundant audit
        // row.
        repo.create("u-already-off", "off", None, Some(0))
            .await
            .unwrap();
        // Flip flags on for the rows that should be considered.
        sqlx::query("UPDATE users SET ss_enabled = 1 WHERE id = 'u-due'")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE users SET wg_enabled = 1 WHERE id = 'u-future'")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE users SET proxy_enabled = 1 WHERE id = 'u-none'")
            .execute(&pool)
            .await
            .unwrap();

        let now = chrono::Utc::now().timestamp();
        let sweep = collect_sweep(&repo, now).await.unwrap();
        assert_eq!(sweep.changed_user_ids, vec!["u-due".to_owned()]);

        // The due row's flags are cleared.
        let due = repo.get("u-due").await.unwrap().unwrap();
        assert!(!due.ss_enabled && !due.wg_enabled && !due.proxy_enabled);

        // Untouched rows remain enabled.
        let fut = repo.get("u-future").await.unwrap().unwrap();
        assert!(fut.wg_enabled);
        let none = repo.get("u-none").await.unwrap().unwrap();
        assert!(none.proxy_enabled);
    }

    #[tokio::test]
    async fn expire_due_picks_up_orphan_rows() {
        // Pins NSP-007 #1: pre-NSP-005 deployments swept the flags
        // but left wg_peers + proxy_credentials behind. The sweeper
        // must reach those rows on its next tick without a backfill
        // migration, otherwise the WG and proxy data planes keep
        // accepting expired users until process restart.
        let (_dir, pool) = pool().await;
        let users = UsersRepo::new(&pool);
        users
            .create("u-orphan", "orphan", None, Some(0))
            .await
            .expect("create user");
        // Flags are already 0 — this is exactly the state USR-001
        // left behind on main between `3cdf370` and `7517d5e`.
        assert!(!users.get("u-orphan").await.unwrap().unwrap().wg_enabled);

        let now = chrono::Utc::now().timestamp();
        sqlx::query(
            "INSERT INTO wg_peers(id, user_id, name, public_key, preshared_key_enc,
                                  allowed_ip, endpoint, keepalive, created_at, updated_at)
             VALUES (?, ?, NULL, ?, NULL, ?, NULL, NULL, ?, ?)",
        )
        .bind("peer-orphan")
        .bind("u-orphan")
        .bind([7u8; 32].as_slice())
        .bind("10.0.0.7")
        .bind(now)
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO proxy_credentials(user_id, username, password_enc, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind("u-orphan")
        .bind("orphan-user")
        .bind(b"sealed-blob".as_slice())
        .bind(now)
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();

        let sweep = collect_sweep(&users, now).await.unwrap();
        assert_eq!(sweep.changed_user_ids, vec!["u-orphan".to_owned()]);

        let wg_repo = WgRepo::new(&pool);
        let proxy_repo = ProxyRepo::new(&pool);
        assert!(wg_repo.get_by_user("u-orphan").await.unwrap().is_none());
        assert!(proxy_repo.get_by_user("u-orphan").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn expire_due_skips_truly_clean_users() {
        // Pins NSP-007 #2: now that the candidate SELECT can return
        // zero-flag users (for the orphan-reach branch), the audit
        // hand-off must distinguish "found, nothing to do" from "made
        // a change". A row with flags=0 and no per-protocol blobs
        // must NOT appear in changed_user_ids — otherwise the
        // sweeper emits a spurious `user.expired` row on every tick.
        let (_dir, pool) = pool().await;
        let users = UsersRepo::new(&pool);
        users
            .create("u-clean", "clean", None, Some(0))
            .await
            .expect("create user");
        // No flag flip, no wg_peers, no proxy_credentials. Past
        // deadline alone is not a reason to audit.

        let sweep = collect_sweep(&users, chrono::Utc::now().timestamp())
            .await
            .unwrap();
        assert!(
            sweep.changed_user_ids.is_empty(),
            "clean row produced a spurious audit candidate: {:?}",
            sweep.changed_user_ids
        );
    }

    #[tokio::test]
    async fn expire_due_chunks_large_batches() {
        // Pins NSP-007 #4: previously the SQL built one IN list with
        // N placeholders, so a sweep with N > SQLITE_MAX_VARIABLE_NUMBER
        // (default 999 on older SQLite builds) failed for the entire
        // tick. The current implementation chunks at 500, well below
        // that bound; 1500 ids forces three chunks so the per-chunk
        // transaction loop is exercised end-to-end.
        let (_dir, pool) = pool().await;
        let users = UsersRepo::new(&pool);
        let now = chrono::Utc::now().timestamp();
        const N: usize = 1500;

        // Batch the seed into one transaction so the test stays fast.
        let mut tx = pool.begin().await.unwrap();
        for i in 0..N {
            sqlx::query(
                "INSERT INTO users(id, name, created_at, ss_enabled, wg_enabled, proxy_enabled,
                                   note, source, expires_at)
                 VALUES (?, ?, ?, 1, 0, 0, NULL, 'local', 0)",
            )
            .bind(format!("u-batch-{i:04}"))
            .bind(format!("user-{i:04}"))
            .bind(now)
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();

        let sweep = collect_sweep(&users, now).await.unwrap();
        assert_eq!(
            sweep.changed_user_ids.len(),
            N,
            "every seeded user must land in changed_user_ids"
        );

        // Spot-check both ends of the id range to confirm the chunk
        // boundary did not silently skip a slice.
        let first = users.get("u-batch-0000").await.unwrap().unwrap();
        let last = users
            .get(&format!("u-batch-{:04}", N - 1))
            .await
            .unwrap()
            .unwrap();
        assert!(!first.ss_enabled);
        assert!(!last.ss_enabled);
    }

    #[tokio::test]
    async fn expire_due_skips_renewed_user_in_same_chunk() {
        // Pins NSP-008 P1 #1: between the candidate scan (run outside
        // any transaction) and a chunk's UPDATE/DELETE, an admin can
        // bump the user's `expires_at` to a future timestamp. The
        // per-chunk SQL must re-apply the expiry predicate so the
        // renewed user's flags survive untouched. Forcing chunk_size=1
        // gives us a deterministic window between u1's commit and u2's
        // transaction begin to perform the renewal.
        let (_dir, pool) = pool().await;
        let users = UsersRepo::new(&pool);
        let now = chrono::Utc::now().timestamp();

        users.create("u1", "alice", None, Some(0)).await.unwrap();
        users.create("u2", "bob", None, Some(0)).await.unwrap();
        sqlx::query("UPDATE users SET ss_enabled = 1 WHERE id IN ('u1', 'u2')")
            .execute(&pool)
            .await
            .unwrap();

        let mut seen_chunks: Vec<Vec<String>> = Vec::new();
        let pool_clone = pool.clone();
        let total = users
            .expire_due_chunked(now, 1, |chunk| {
                seen_chunks.push(chunk.changed_user_ids.clone());
                let renew_u2 = seen_chunks.len() == 1;
                let pool = pool_clone.clone();
                async move {
                    if renew_u2 {
                        sqlx::query("UPDATE users SET expires_at = ? WHERE id = 'u2'")
                            .bind(i64::MAX)
                            .execute(&pool)
                            .await
                            .unwrap();
                    }
                }
            })
            .await
            .unwrap();

        // u1's chunk fires with u1 in changed_user_ids; u2's chunk
        // fires after the renewal, finds no still-due rows, and
        // produces an empty sweep.
        assert_eq!(seen_chunks.len(), 2, "both chunks must run");
        assert_eq!(seen_chunks[0], vec!["u1".to_owned()]);
        assert!(
            seen_chunks[1].is_empty(),
            "renewed user must not land in any chunk's changed_user_ids: {:?}",
            seen_chunks[1]
        );
        assert_eq!(total, 1, "only u1's transition counts");

        let u1 = users.get("u1").await.unwrap().unwrap();
        assert!(!u1.ss_enabled, "u1's flag must be cleared");
        let u2 = users.get("u2").await.unwrap().unwrap();
        assert!(u2.ss_enabled, "u2's flag must survive the renewal");
        assert_eq!(u2.expires_at, Some(i64::MAX), "renewal must persist");
    }

    #[tokio::test]
    async fn expire_sweep_partial_failure_emits_completed_chunks() {
        // Pins NSP-008 P1 #2: if chunk K+1's transaction errors out,
        // chunks 1..K have already been emitted via `on_chunk`. The
        // sweep layer relies on this to write audit rows for the
        // committed chunks before propagating the failure; without it,
        // those chunks' persistent mutations would silently outlive the
        // audit trail. We simulate a chunk-2 failure by dropping the
        // `wg_peers` table between chunks so chunk 2's pre-state SELECT
        // hits a missing-table error.
        let (_dir, pool) = pool().await;
        let users = UsersRepo::new(&pool);
        let now = chrono::Utc::now().timestamp();

        users.create("u1", "alice", None, Some(0)).await.unwrap();
        users.create("u2", "bob", None, Some(0)).await.unwrap();
        sqlx::query("UPDATE users SET ss_enabled = 1 WHERE id IN ('u1', 'u2')")
            .execute(&pool)
            .await
            .unwrap();

        let mut emitted: Vec<Vec<String>> = Vec::new();
        let pool_clone = pool.clone();
        let result = users
            .expire_due_chunked(now, 1, |chunk| {
                emitted.push(chunk.changed_user_ids.clone());
                let trigger = emitted.len() == 1;
                let pool = pool_clone.clone();
                async move {
                    if trigger {
                        sqlx::query("DROP TABLE wg_peers")
                            .execute(&pool)
                            .await
                            .unwrap();
                    }
                }
            })
            .await;

        assert!(result.is_err(), "chunk 2 must propagate the error");
        assert_eq!(
            emitted.len(),
            1,
            "only the committed chunk's callback must have fired"
        );
        assert_eq!(emitted[0], vec!["u1".to_owned()]);

        // u1's flag transition committed before the failure; u2's
        // chunk-tx failed before its UPDATE, so u2 is unchanged.
        let u1 = users.get("u1").await.unwrap().unwrap();
        assert!(!u1.ss_enabled, "u1's chunk committed before the failure");
        let u2 = users.get("u2").await.unwrap().unwrap();
        assert!(u2.ss_enabled, "u2's chunk failed and rolled back");
    }
}
