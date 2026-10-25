//! `settings` singleton row: editable system settings decoupled from
//! driver runtime state.
//!
//! Patch semantics use `Option<Option<T>>` for nullable fields:
//! * `None`       -> don't touch the column
//! * `Some(None)` -> clear the column to NULL
//! * `Some(Some(v))` -> set the column to `v`
//!
//! Non-nullable fields use plain `Option<T>` (`None` = no change).

use nsp_core::config::{PortRange, ShadowsocksConfig};

use crate::{repo::SsRepo, Pool};

pub const SS_LISTEN_PORT_IN_USE: &str = "conflicts with an explicit per-user port override";

#[derive(Debug, Clone)]
pub struct SettingsRow {
    pub domain: Option<String>,
    pub wg_subnet: Option<String>,
    pub ss_listen_port: i64,
    pub wg_listen_port: i64,
    pub admin_password_hash: Option<String>,
    pub token_generation: i64,
    pub updated_at: i64,
}

type SettingsTuple = (
    Option<String>, // domain
    Option<String>, // wg_subnet
    i64,            // ss_listen_port
    i64,            // wg_listen_port
    Option<String>, // admin_password_hash
    i64,            // token_generation
    i64,            // updated_at
);

fn row_from_tuple(t: SettingsTuple) -> SettingsRow {
    SettingsRow {
        domain: t.0,
        wg_subnet: t.1,
        ss_listen_port: t.2,
        wg_listen_port: t.3,
        admin_password_hash: t.4,
        token_generation: t.5,
        updated_at: t.6,
    }
}

#[derive(Debug, Default, Clone)]
pub struct SettingsPatch {
    pub domain: Option<Option<String>>,
    pub wg_subnet: Option<Option<String>>,
    pub ss_listen_port: Option<i64>,
    pub wg_listen_port: Option<i64>,
    pub admin_password_hash: Option<String>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SettingsPatchOptions {
    pub ss_port_range: Option<PortRange>,
}

impl SettingsPatch {
    pub fn is_empty(&self) -> bool {
        self.domain.is_none()
            && self.wg_subnet.is_none()
            && self.ss_listen_port.is_none()
            && self.wg_listen_port.is_none()
            && self.admin_password_hash.is_none()
    }
}

pub struct SettingsRepo<'a> {
    pub pool: &'a Pool,
}

impl<'a> SettingsRepo<'a> {
    /// Nullable managed fields retain their initialization separately from their value.
    pub async fn managed_field_state(&self) -> crate::Result<(bool, bool)> {
        let (domain, subnet): (i64, i64) = sqlx::query_as(
            "SELECT managed_domain_set, managed_subnet_set FROM settings WHERE id = 1",
        )
        .fetch_one(self.pool)
        .await?;
        Ok((domain != 0, subnet != 0))
    }

    pub async fn effective_managed_policy(
        &self,
    ) -> crate::Result<Option<nsp_core::managed::ManagedSettings>> {
        let row: Option<(String,)> = sqlx::query_as(
            "SELECT settings_json FROM managed_effective_policy WHERE singleton = 1",
        )
        .fetch_optional(self.pool)
        .await?;
        row.map(|(json,)| {
            serde_json::from_str(&json)
                .map_err(|_| crate::DbError::Invalid("invalid effective managed policy".into()))
        })
        .transpose()
    }

    /// Publish the effective policy and its API mirrors in a single transaction.
    pub async fn save_effective_managed_policy(
        &self,
        policy: &nsp_core::managed::ManagedSettings,
        dns: &nsp_core::config::DnsConfig,
        split: &nsp_core::config::SplitTunnelConfig,
    ) -> crate::Result<()> {
        let json = serde_json::to_string(policy)
            .map_err(|_| crate::DbError::Invalid("invalid effective managed policy".into()))?;
        let primary = serde_json::to_string(&dns.primary_upstreams)
            .map_err(|_| crate::DbError::Invalid("invalid DNS policy".into()))?;
        let secondary = serde_json::to_string(&dns.secondary_upstreams)
            .map_err(|_| crate::DbError::Invalid("invalid DNS policy".into()))?;
        let timeout = dns
            .query_timeout_ms
            .map(i64::try_from)
            .transpose()
            .map_err(|_| crate::DbError::Invalid("DNS timeout out of range".into()))?;
        let (source_kind, source_value) =
            match &split.source {
                nsp_core::config::SplitTunnelSource::Auto => ("auto", None),
                nsp_core::config::SplitTunnelSource::File(path) => (
                    "file",
                    Some(path.to_str().ok_or_else(|| {
                        crate::DbError::Invalid("invalid split source path".into())
                    })?),
                ),
            };
        let interval = i64::try_from(split.refresh_interval_secs)
            .map_err(|_| crate::DbError::Invalid("split interval out of range".into()))?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query("INSERT INTO managed_effective_policy(singleton, settings_json) VALUES (1, ?) ON CONFLICT(singleton) DO UPDATE SET settings_json = excluded.settings_json")
            .bind(json).execute(&mut *tx).await?;
        let updated = sqlx::query("UPDATE settings SET domain = ?, wg_subnet = ?, managed_domain_set = 1, managed_subnet_set = 1, updated_at = strftime('%s','now') WHERE id = 1")
            .bind(policy.domain()).bind(policy.wg_subnet()).execute(&mut *tx).await?;
        if updated.rows_affected() != 1 {
            return Err(crate::DbError::Invalid("settings row missing".into()));
        }
        let updated = sqlx::query("UPDATE dns_settings SET enabled = ?, port = ?, primary_bind = ?, secondary_bind = ?, query_timeout_ms = ?, primary_upstreams = ?, secondary_upstreams = ?, initialized = 1, updated_at = strftime('%s','now') WHERE id = 1")
            .bind(i64::from(dns.enabled)).bind(dns.port.map(i64::from))
            .bind(dns.primary_bind.map(|ip| ip.to_string())).bind(dns.secondary_bind.map(|ip| ip.to_string()))
            .bind(timeout).bind(primary).bind(secondary).execute(&mut *tx).await?;
        if updated.rows_affected() != 1 {
            return Err(crate::DbError::Invalid("DNS settings row missing".into()));
        }
        sqlx::query("INSERT INTO split_tunnel_settings(id, enabled, interface_cn, interface_default, source_kind, source_value, refresh_interval_secs, mark_outbound_proxies, mark_cn, mark_default, mark_udp_relay, initialized, updated_at) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, strftime('%s','now')) ON CONFLICT(id) DO UPDATE SET enabled = excluded.enabled, interface_cn = excluded.interface_cn, interface_default = excluded.interface_default, source_kind = excluded.source_kind, source_value = excluded.source_value, refresh_interval_secs = excluded.refresh_interval_secs, mark_outbound_proxies = excluded.mark_outbound_proxies, mark_cn = excluded.mark_cn, mark_default = excluded.mark_default, mark_udp_relay = excluded.mark_udp_relay, initialized = 1, updated_at = excluded.updated_at")
            .bind(i64::from(split.enabled)).bind(&split.interface_cn).bind(&split.interface_default)
            .bind(source_kind).bind(source_value).bind(interval).bind(i64::from(split.mark_outbound_proxies))
            .bind(i64::from(split.mark_cn)).bind(i64::from(split.mark_default)).bind(i64::from(split.mark_udp_relay)).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    pub fn new(pool: &'a Pool) -> Self {
        Self { pool }
    }

    /// Load the singleton row. The migration seeds a default row so
    /// this never returns `None` in practice; we surface an `Invalid`
    /// error if the row is missing because that indicates a broken
    /// install.
    pub async fn get(&self) -> crate::Result<SettingsRow> {
        let row: Option<SettingsTuple> = sqlx::query_as(
            "SELECT domain, wg_subnet, ss_listen_port, wg_listen_port,
                    admin_password_hash, token_generation, updated_at
               FROM settings WHERE id = 1",
        )
        .fetch_optional(self.pool)
        .await?;
        row.map(row_from_tuple)
            .ok_or_else(|| crate::DbError::Invalid("settings row missing".into()))
    }

    /// Apply `patch` and return the resulting row.
    pub async fn patch(&self, patch: SettingsPatch) -> crate::Result<SettingsRow> {
        self.patch_with_origin(patch, true, false).await
    }

    /// Apply a center-owned patch without marking local business history.
    pub async fn patch_managed(&self, patch: SettingsPatch) -> crate::Result<SettingsRow> {
        self.patch_with_origin(patch, false, true).await
    }

    /// Seed effective host configuration without recording a local business edit.
    pub async fn patch_host_seed(&self, patch: SettingsPatch) -> crate::Result<SettingsRow> {
        self.patch_with_origin(patch, false, false).await
    }

    async fn patch_with_origin(
        &self,
        patch: SettingsPatch,
        local: bool,
        managed: bool,
    ) -> crate::Result<SettingsRow> {
        if patch.is_empty() {
            return self.get().await;
        }

        let writes_business = local && (patch.domain.is_some() || patch.wg_subnet.is_some());
        let now = chrono::Utc::now().timestamp();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        if managed {
            sqlx::query("UPDATE settings SET managed_domain_set = MAX(managed_domain_set, ?), managed_subnet_set = MAX(managed_subnet_set, ?) WHERE id = 1")
                .bind(i64::from(patch.domain.is_some()))
                .bind(i64::from(patch.wg_subnet.is_some()))
                .execute(&mut *tx)
                .await?;
        }

        if let Some(v) = patch.domain {
            sqlx::query("UPDATE settings SET domain = ? WHERE id = 1")
                .bind(v)
                .execute(&mut *tx)
                .await?;
        }
        if let Some(v) = patch.wg_subnet {
            sqlx::query("UPDATE settings SET wg_subnet = ? WHERE id = 1")
                .bind(v)
                .execute(&mut *tx)
                .await?;
        }
        if let Some(v) = patch.ss_listen_port {
            sqlx::query("UPDATE settings SET ss_listen_port = ? WHERE id = 1")
                .bind(v)
                .execute(&mut *tx)
                .await
                .map_err(map_ss_port_invariant)?;
        }
        if let Some(v) = patch.wg_listen_port {
            sqlx::query("UPDATE settings SET wg_listen_port = ? WHERE id = 1")
                .bind(v)
                .execute(&mut *tx)
                .await?;
        }
        if let Some(v) = patch.admin_password_hash {
            sqlx::query(
                "UPDATE settings
                    SET admin_password_hash = ?,
                        token_generation = token_generation + 1
                  WHERE id = 1",
            )
            .bind(v)
            .execute(&mut *tx)
            .await?;
        }
        if writes_business {
            sqlx::query("UPDATE settings SET business_override_written = 1 WHERE id = 1")
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query("UPDATE settings SET updated_at = ? WHERE id = 1")
            .bind(now)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;
        self.get().await
    }

    /// Apply `patch` after validating settings invariants that need runtime
    /// context. Database triggers still enforce the cross-table port invariant
    /// in case a concurrent writer wins after this pre-check.
    pub async fn patch_checked(
        &self,
        patch: SettingsPatch,
        options: SettingsPatchOptions,
    ) -> crate::Result<SettingsRow> {
        self.patch_checked_with_origin(patch, options, true).await
    }

    pub async fn patch_checked_managed(
        &self,
        patch: SettingsPatch,
        options: SettingsPatchOptions,
    ) -> crate::Result<SettingsRow> {
        self.patch_checked_with_origin(patch, options, false).await
    }

    async fn patch_checked_with_origin(
        &self,
        patch: SettingsPatch,
        options: SettingsPatchOptions,
        local: bool,
    ) -> crate::Result<SettingsRow> {
        if let Some(port) = patch.ss_listen_port {
            let port = db_ss_listen_port_to_u16(port)?;
            if let Some(port_range) = options.ss_port_range {
                ShadowsocksConfig {
                    port,
                    port_range,
                    ..Default::default()
                }
                .validate_port_in_range()
                .map_err(crate::DbError::Invalid)?;
            }

            let current = self.get().await?;
            if i64::from(port) != current.ss_listen_port
                && SsRepo::new(self.pool).port_in_use(port).await?
            {
                return Err(crate::DbError::Invalid(format!(
                    "ss_listen_port {port} {SS_LISTEN_PORT_IN_USE}"
                )));
            }
        }

        self.patch_with_origin(patch, local, !local).await
    }

    /// Explicitly bump the token generation counter. Handlers call this
    /// for out-of-band session invalidation without changing the password hash.
    pub async fn bump_token_generation(&self) -> crate::Result<i64> {
        let now = chrono::Utc::now().timestamp();
        sqlx::query(
            "UPDATE settings
                SET token_generation = token_generation + 1,
                    updated_at = ?
              WHERE id = 1",
        )
        .bind(now)
        .execute(self.pool)
        .await?;
        let (tgen,): (i64,) = sqlx::query_as("SELECT token_generation FROM settings WHERE id = 1")
            .fetch_one(self.pool)
            .await?;
        Ok(tgen)
    }

    /// Read the current token generation without fetching the full row.
    pub async fn token_generation(&self) -> crate::Result<i64> {
        let (tgen,): (i64,) = sqlx::query_as("SELECT token_generation FROM settings WHERE id = 1")
            .fetch_one(self.pool)
            .await?;
        Ok(tgen)
    }
}

fn db_ss_listen_port_to_u16(port: i64) -> crate::Result<u16> {
    let Ok(port) = u16::try_from(port) else {
        return Err(crate::DbError::Invalid(
            "ss_listen_port must be between 1 and 65535".into(),
        ));
    };
    if port == 0 {
        return Err(crate::DbError::Invalid(
            "ss_listen_port must be non-zero".into(),
        ));
    }
    Ok(port)
}

fn map_ss_port_invariant(err: sqlx::Error) -> crate::DbError {
    if is_ss_port_invariant_violation(&err) {
        crate::DbError::Invalid(format!("ss_listen_port {SS_LISTEN_PORT_IN_USE}"))
    } else {
        crate::DbError::Sqlx(err)
    }
}

fn is_ss_port_invariant_violation(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Database(db_err) => db_err.message().contains("ss_port_invariant"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{open, UsersRepo};

    async fn test_pool() -> (tempfile::TempDir, Pool) {
        let dir = tempfile::tempdir().unwrap();
        let pool = open(&dir.path().join("t.db")).await.unwrap();
        (dir, pool)
    }

    #[tokio::test]
    async fn split_udp_relay_mark_migration_default() {
        let (_dir, pool) = test_pool().await;
        sqlx::query("INSERT INTO split_tunnel_settings (id, updated_at) VALUES (1, 0) ON CONFLICT DO NOTHING")
            .execute(&pool).await.unwrap();
        let mark: i64 =
            sqlx::query_scalar("SELECT mark_udp_relay FROM split_tunnel_settings WHERE id = 1")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(mark, 258);
    }

    #[tokio::test]
    async fn managed_split_udp_relay_mark_round_trip() {
        let (_dir, pool) = test_pool().await;
        let policy = nsp_core::managed::ManagedSettings::try_from(serde_json::json!({
            "domain": null, "wg_subnet": null,
            "dns": {"enabled": false, "primary_upstreams": [], "secondary_upstreams": [], "query_timeout_ms": null},
            "split_tunnel": {"enabled": null, "source": null, "refresh_interval_secs": null, "mark_outbound_proxies": null, "mark_cn": null, "mark_default": null},
            "quic": {"enabled": false, "mode": "auto", "max_conns": 1024, "idle_timeout_secs": 60, "max_streams_per_conn": 32, "hello_rate_per_ip_per_min": 30, "hello_rate_global_per_min": 300}
        })).unwrap();
        let repo = SettingsRepo::new(&pool);
        for mark in [0x302, 0x402] {
            let split = nsp_core::config::SplitTunnelConfig {
                mark_udp_relay: mark,
                ..Default::default()
            };
            repo.save_effective_managed_policy(&policy, &Default::default(), &split)
                .await
                .unwrap();
            let stored: i64 =
                sqlx::query_scalar("SELECT mark_udp_relay FROM split_tunnel_settings WHERE id = 1")
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert_eq!(stored, i64::from(mark));
        }
    }

    #[tokio::test]
    async fn business_override_marker_tracks_writes_even_when_value_is_default() {
        let (_dir, pool) = test_pool().await;
        let repo = SettingsRepo::new(&pool);
        let marker = || async {
            let (value,): (i64,) =
                sqlx::query_as("SELECT business_override_written FROM settings WHERE id = 1")
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            value
        };
        assert_eq!(marker().await, 0);
        repo.patch(SettingsPatch {
            ss_listen_port: Some(4500),
            ..Default::default()
        })
        .await
        .unwrap();
        repo.patch(SettingsPatch {
            admin_password_hash: Some("hash".into()),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(marker().await, 0);
        repo.patch(SettingsPatch {
            domain: Some(None),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(marker().await, 1);
    }

    #[tokio::test]
    async fn managed_settings_write_does_not_mark_local_override() {
        let (_dir, pool) = test_pool().await;
        SettingsRepo::new(&pool)
            .patch_managed(SettingsPatch {
                domain: Some(Some("managed.example".into())),
                ..Default::default()
            })
            .await
            .unwrap();
        let marker: i64 =
            sqlx::query_scalar("SELECT business_override_written FROM settings WHERE id = 1")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(marker, 0);
    }

    #[tokio::test]
    async fn defaults_and_round_trip() {
        let (_dir, pool) = test_pool().await;
        let repo = SettingsRepo::new(&pool);
        let row = repo.get().await.unwrap();
        assert_eq!(row.ss_listen_port, 4433);
        assert_eq!(row.wg_listen_port, 51820);
        assert_eq!(row.token_generation, 1);
        assert!(row.domain.is_none());
        assert!(row.wg_subnet.is_none());

        let patched = repo
            .patch(SettingsPatch {
                domain: Some(Some("example.com".into())),
                wg_subnet: Some(Some("10.255.0.0/16".into())),
                ss_listen_port: Some(4500),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(patched.domain.as_deref(), Some("example.com"));
        assert_eq!(patched.wg_subnet.as_deref(), Some("10.255.0.0/16"));
        assert_eq!(patched.ss_listen_port, 4500);
        // unchanged fields
        assert_eq!(patched.wg_listen_port, 51820);
        assert_eq!(patched.token_generation, 1);
    }

    #[tokio::test]
    async fn clear_nullable_fields() {
        let (_dir, pool) = test_pool().await;
        let repo = SettingsRepo::new(&pool);
        repo.patch(SettingsPatch {
            domain: Some(Some("x.test".into())),
            wg_subnet: Some(Some("10.0.0.0/24".into())),
            ..Default::default()
        })
        .await
        .unwrap();
        let row = repo
            .patch(SettingsPatch {
                domain: Some(None),
                wg_subnet: Some(None),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(row.domain.is_none());
        assert!(row.wg_subnet.is_none());
    }

    #[tokio::test]
    async fn password_change_bumps_token_generation() {
        let (_dir, pool) = test_pool().await;
        let repo = SettingsRepo::new(&pool);
        let before = repo.get().await.unwrap().token_generation;
        let after = repo
            .patch(SettingsPatch {
                admin_password_hash: Some("phc".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(after.token_generation, before + 1);
        assert_eq!(after.admin_password_hash.as_deref(), Some("phc"));
    }

    #[tokio::test]
    async fn bump_token_generation_direct() {
        let (_dir, pool) = test_pool().await;
        let repo = SettingsRepo::new(&pool);
        let before = repo.token_generation().await.unwrap();
        let returned = repo.bump_token_generation().await.unwrap();
        assert_eq!(returned, before + 1);
        assert_eq!(repo.token_generation().await.unwrap(), before + 1);
    }

    #[tokio::test]
    async fn checked_patch_rejects_port_outside_runtime_range() {
        let (_dir, pool) = test_pool().await;
        let repo = SettingsRepo::new(&pool);
        repo.patch(SettingsPatch {
            ss_listen_port: Some(5000),
            ..Default::default()
        })
        .await
        .unwrap();

        let err = repo
            .patch_checked(
                SettingsPatch {
                    ss_listen_port: Some(4433),
                    ..Default::default()
                },
                SettingsPatchOptions {
                    ss_port_range: Some(PortRange {
                        low: 5000,
                        high: 5099,
                    }),
                },
            )
            .await
            .unwrap_err();

        assert!(err
            .to_string()
            .contains("shadowsocks port 4433 is outside port_range 5000-5099"));
        assert_eq!(repo.get().await.unwrap().ss_listen_port, 5000);
    }

    #[tokio::test]
    async fn concurrent_default_and_explicit_port_writes_preserve_invariant() {
        let (_dir, pool) = test_pool().await;
        UsersRepo::new(&pool)
            .create("u1", "alice", None, None)
            .await
            .unwrap();
        let ss = SsRepo::new(&pool);
        ss.enable_user("u1", b"sealed-psk").await.unwrap();

        let settings_pool = pool.clone();
        let ss_pool = pool.clone();
        let (settings_result, ss_result) = tokio::join!(
            async move {
                SettingsRepo::new(&settings_pool)
                    .patch(SettingsPatch {
                        ss_listen_port: Some(4500),
                        ..Default::default()
                    })
                    .await
            },
            async move { SsRepo::new(&ss_pool).set_port("u1", Some(4500)).await }
        );

        assert_ne!(settings_result.is_ok(), ss_result.is_ok());
        let row = SettingsRepo::new(&pool).get().await.unwrap();
        let explicit = SsRepo::new(&pool).get_port("u1").await.unwrap();
        assert_ne!(Some(u16::try_from(row.ss_listen_port).unwrap()), explicit);
    }
}
