//! `dns_settings` singleton row: editable DNS forwarder runtime
//! configuration decoupled from driver runtime state.
//!
//! Persistence shape mirrors [`crate::settings`] — a single row pinned
//! to `id = 1` via a `CHECK` constraint, seeded by the migration.
//! Scalar columns hold the simple knobs (enable flag / port / bind
//! addresses / per-query timeout); the two upstream resolver arrays
//! are stored as JSON-encoded `TEXT` columns so the resolver list can
//! grow without a schema migration or a join.
//!
//! Invalid bind address strings degrade to `None` on load with a
//! `tracing::warn!`. Real validation lands when the driver wires up
//! in P6 — at that point a bad bind should surface as a config error
//! rather than silently disable the listener.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use nsp_core::config::{DnsConfig, DnsUpstream};

use crate::Pool;

type DnsRowTuple = (
    i64,            // enabled (0/1)
    Option<i64>,    // port
    Option<String>, // primary_bind
    Option<String>, // secondary_bind
    Option<i64>,    // query_timeout_ms
    String,         // primary_upstreams JSON
    String,         // secondary_upstreams JSON
    i64,            // initialized (0/1)
    String,         // hosts JSON
);

#[derive(Debug, Clone)]
pub struct DnsSettings {
    pub config: DnsConfig,
    pub initialized: bool,
}

/// Load the singleton DNS config row.
///
/// The migration seeds `id = 1`, so this normally finds a row. If the
/// row is missing — indicating a broken install — we fall back to
/// [`DnsConfig::default()`] with a warn rather than failing boot.
pub async fn load_dns_settings(pool: &Pool) -> crate::Result<DnsConfig> {
    Ok(load_dns_settings_with_state(pool).await?.config)
}

/// Load the singleton DNS config row plus its one-time initialization marker.
pub async fn load_dns_settings_with_state(pool: &Pool) -> crate::Result<DnsSettings> {
    let row: Option<DnsRowTuple> = sqlx::query_as(
        "SELECT enabled, port, primary_bind, secondary_bind,
                query_timeout_ms, primary_upstreams, secondary_upstreams,
                initialized, hosts
           FROM dns_settings WHERE id = 1",
    )
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        tracing::warn!(
            "dns_settings row missing; returning default config and uninitialized state"
        );
        return Ok(DnsSettings {
            config: DnsConfig::default(),
            initialized: false,
        });
    };

    Ok(DnsSettings {
        initialized: row.7 != 0,
        config: config_from_row(row)?,
    })
}

fn config_from_row(row: DnsRowTuple) -> crate::Result<DnsConfig> {
    let primary_bind = parse_bind("primary_bind", row.2.as_deref());
    let secondary_bind = parse_bind("secondary_bind", row.3.as_deref());

    let primary_upstreams: Vec<DnsUpstream> = serde_json::from_str(&row.5)
        .map_err(|e| crate::DbError::Invalid(format!("primary_upstreams JSON: {e}")))?;
    let secondary_upstreams: Vec<DnsUpstream> = serde_json::from_str(&row.6)
        .map_err(|e| crate::DbError::Invalid(format!("secondary_upstreams JSON: {e}")))?;
    let hosts: BTreeMap<String, Ipv4Addr> = serde_json::from_str(&row.8)
        .map_err(|e| crate::DbError::Invalid(format!("hosts JSON: {e}")))?;

    Ok(DnsConfig {
        enabled: row.0 != 0,
        port: row.1.and_then(|p| u16::try_from(p).ok()),
        primary_bind,
        secondary_bind,
        query_timeout_ms: row.4.and_then(|t| u64::try_from(t).ok()),
        primary_upstreams,
        secondary_upstreams,
        hosts,
    })
}

/// Persist `cfg` over the singleton DNS config row.
pub async fn save_dns_settings(pool: &Pool, cfg: &DnsConfig) -> crate::Result<()> {
    let primary = serde_json::to_string(&cfg.primary_upstreams)
        .map_err(|e| crate::DbError::Invalid(format!("primary_upstreams JSON: {e}")))?;
    let secondary = serde_json::to_string(&cfg.secondary_upstreams)
        .map_err(|e| crate::DbError::Invalid(format!("secondary_upstreams JSON: {e}")))?;
    let hosts = serde_json::to_string(&cfg.hosts)
        .map_err(|e| crate::DbError::Invalid(format!("hosts JSON: {e}")))?;
    let timeout: Option<i64> = cfg
        .query_timeout_ms
        .map(|t| i64::try_from(t).unwrap_or(i64::MAX));

    let result = sqlx::query(
        "UPDATE dns_settings
            SET enabled = ?,
                port = ?,
                primary_bind = ?,
                secondary_bind = ?,
                query_timeout_ms = ?,
                primary_upstreams = ?,
                secondary_upstreams = ?,
                hosts = ?,
                updated_at = strftime('%s','now')
          WHERE id = 1",
    )
    .bind(i64::from(cfg.enabled))
    .bind(cfg.port.map(i64::from))
    .bind(cfg.primary_bind.map(|ip| ip.to_string()))
    .bind(cfg.secondary_bind.map(|ip| ip.to_string()))
    .bind(timeout)
    .bind(primary)
    .bind(secondary)
    .bind(hosts)
    .execute(pool)
    .await?;

    if result.rows_affected() != 1 {
        return Err(crate::DbError::Invalid(format!(
            "dns_settings update affected {} rows (expected 1)",
            result.rows_affected()
        )));
    }
    Ok(())
}

/// Persist `cfg` and the one-time initialization marker over the singleton row.
pub async fn save_dns_settings_with_state(
    pool: &Pool,
    cfg: &DnsConfig,
    initialized: bool,
) -> crate::Result<()> {
    let primary = serde_json::to_string(&cfg.primary_upstreams)
        .map_err(|e| crate::DbError::Invalid(format!("primary_upstreams JSON: {e}")))?;
    let secondary = serde_json::to_string(&cfg.secondary_upstreams)
        .map_err(|e| crate::DbError::Invalid(format!("secondary_upstreams JSON: {e}")))?;
    let hosts = serde_json::to_string(&cfg.hosts)
        .map_err(|e| crate::DbError::Invalid(format!("hosts JSON: {e}")))?;
    let timeout: Option<i64> = cfg
        .query_timeout_ms
        .map(|t| i64::try_from(t).unwrap_or(i64::MAX));

    let result = sqlx::query(
        "UPDATE dns_settings
            SET enabled = ?,
                port = ?,
                primary_bind = ?,
                secondary_bind = ?,
                query_timeout_ms = ?,
                primary_upstreams = ?,
                secondary_upstreams = ?,
                hosts = ?,
                initialized = ?,
                updated_at = strftime('%s','now')
          WHERE id = 1",
    )
    .bind(i64::from(cfg.enabled))
    .bind(cfg.port.map(i64::from))
    .bind(cfg.primary_bind.map(|ip| ip.to_string()))
    .bind(cfg.secondary_bind.map(|ip| ip.to_string()))
    .bind(timeout)
    .bind(primary)
    .bind(secondary)
    .bind(hosts)
    .bind(i64::from(initialized))
    .execute(pool)
    .await?;

    if result.rows_affected() != 1 {
        return Err(crate::DbError::Invalid(format!(
            "dns_settings update affected {} rows (expected 1)",
            result.rows_affected()
        )));
    }
    Ok(())
}

fn parse_bind(field: &str, raw: Option<&str>) -> Option<IpAddr> {
    let raw = raw?;
    match raw.parse::<IpAddr>() {
        Ok(ip) => Some(ip),
        Err(err) => {
            tracing::warn!(
                target: "nsp_db::dns",
                field = field,
                value = raw,
                error = %err,
                "invalid dns_settings bind address; falling back to None"
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::open;
    use std::net::Ipv4Addr;

    use sqlx::sqlite::{
        SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous,
    };

    async fn test_pool() -> (tempfile::TempDir, Pool) {
        let dir = tempfile::tempdir().unwrap();
        let pool = open(&dir.path().join("t.db")).await.unwrap();
        (dir, pool)
    }

    async fn raw_pool() -> (tempfile::TempDir, Pool) {
        let dir = tempfile::tempdir().unwrap();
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

    async fn run_dns_migration(pool: &Pool, sql: &str) {
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned()))
            .execute(pool)
            .await
            .expect("run dns migration");
    }

    fn assert_upstream_eq(a: &DnsUpstream, b: &DnsUpstream) {
        assert_eq!(a.url, b.url);
        assert_eq!(a.tls_insecure, b.tls_insecure);
        assert_eq!(a.tls_server_name, b.tls_server_name);
        assert_eq!(a.tls_ca, b.tls_ca);
        assert_eq!(a.tls_client_cert, b.tls_client_cert);
        assert_eq!(a.tls_client_key, b.tls_client_key);
    }

    fn assert_config_eq(a: &DnsConfig, b: &DnsConfig) {
        assert_eq!(a.enabled, b.enabled);
        assert_eq!(a.port, b.port);
        assert_eq!(a.primary_bind, b.primary_bind);
        assert_eq!(a.secondary_bind, b.secondary_bind);
        assert_eq!(a.query_timeout_ms, b.query_timeout_ms);
        assert_eq!(a.primary_upstreams.len(), b.primary_upstreams.len());
        for (l, r) in a.primary_upstreams.iter().zip(b.primary_upstreams.iter()) {
            assert_upstream_eq(l, r);
        }
        assert_eq!(a.secondary_upstreams.len(), b.secondary_upstreams.len());
        for (l, r) in a
            .secondary_upstreams
            .iter()
            .zip(b.secondary_upstreams.iter())
        {
            assert_upstream_eq(l, r);
        }
        assert_eq!(a.hosts, b.hosts);
    }

    #[tokio::test]
    async fn round_trip_keeps_hosts_and_tls_files() {
        let (_dir, pool) = test_pool().await;
        let saved = DnsConfig {
            enabled: true,
            primary_upstreams: vec![DnsUpstream {
                url: "tls://43.239.85.8".into(),
                tls_server_name: Some("www.example.net".into()),
                tls_ca: Some("/etc/nsp/dns/ca.pem".into()),
                tls_client_cert: Some("/etc/nsp/dns/client.pem".into()),
                tls_client_key: Some("/etc/nsp/dns/client-key.pem".into()),
                ..DnsUpstream::default()
            }],
            hosts: [("k.cloud.com".to_owned(), Ipv4Addr::new(22, 0, 0, 1))].into(),
            ..DnsConfig::default()
        };

        save_dns_settings(&pool, &saved).await.expect("save");
        assert_config_eq(&load_dns_settings(&pool).await.expect("load"), &saved);
        save_dns_settings_with_state(&pool, &saved, true)
            .await
            .expect("save state");
        assert_config_eq(
            &load_dns_settings_with_state(&pool)
                .await
                .expect("load")
                .config,
            &saved,
        );
    }

    #[tokio::test]
    async fn round_trip_default() {
        let (_dir, pool) = test_pool().await;
        let cfg = load_dns_settings(&pool).await.expect("load");
        assert_config_eq(&cfg, &DnsConfig::default());
        assert!(!cfg.enabled);
        assert!(cfg.port.is_none());
        assert!(cfg.primary_bind.is_none());
        assert!(cfg.secondary_bind.is_none());
        assert!(cfg.query_timeout_ms.is_none());
        assert!(cfg.primary_upstreams.is_empty());
        assert!(cfg.secondary_upstreams.is_empty());

        let state = load_dns_settings_with_state(&pool)
            .await
            .expect("load state");
        assert!(!state.initialized);
        assert_config_eq(&state.config, &DnsConfig::default());
    }

    #[tokio::test]
    async fn round_trip_save_then_load() {
        let (_dir, pool) = test_pool().await;

        let saved = DnsConfig {
            enabled: true,
            port: Some(5353),
            primary_bind: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 53))),
            secondary_bind: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 54))),
            query_timeout_ms: Some(1500),
            primary_upstreams: vec![
                DnsUpstream {
                    url: "udp://1.1.1.1:53".into(),
                    tls_insecure: false,
                    tls_server_name: None,
                    ..DnsUpstream::default()
                },
                DnsUpstream {
                    url: "tls://1.0.0.1:853".into(),
                    tls_insecure: true,
                    tls_server_name: Some("one.one.one.one".into()),
                    ..DnsUpstream::default()
                },
            ],
            secondary_upstreams: vec![DnsUpstream {
                url: "udp://8.8.8.8:53".into(),
                tls_insecure: false,
                tls_server_name: None,
                ..DnsUpstream::default()
            }],
            ..DnsConfig::default()
        };

        save_dns_settings(&pool, &saved).await.expect("save");
        let loaded = load_dns_settings(&pool).await.expect("load");
        assert_config_eq(&loaded, &saved);
    }

    #[tokio::test]
    async fn round_trip_save_with_initialized_state() {
        let (_dir, pool) = test_pool().await;

        let saved = DnsConfig {
            enabled: true,
            port: Some(5353),
            primary_bind: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 53))),
            primary_upstreams: vec![DnsUpstream {
                url: "udp://1.1.1.1:53".into(),
                tls_insecure: false,
                tls_server_name: None,
                ..DnsUpstream::default()
            }],
            ..DnsConfig::default()
        };

        save_dns_settings_with_state(&pool, &saved, true)
            .await
            .expect("save state");
        let loaded = load_dns_settings_with_state(&pool)
            .await
            .expect("load state");
        assert!(loaded.initialized);
        assert_config_eq(&loaded.config, &saved);
    }

    #[tokio::test]
    async fn save_dns_settings_preserves_initialized_marker() {
        let (_dir, pool) = test_pool().await;

        save_dns_settings_with_state(&pool, &DnsConfig::default(), true)
            .await
            .expect("seed initialized");
        let saved = DnsConfig {
            port: Some(5353),
            ..DnsConfig::default()
        };
        save_dns_settings(&pool, &saved).await.expect("save config");

        let loaded = load_dns_settings_with_state(&pool)
            .await
            .expect("load state");
        assert!(loaded.initialized);
        assert_config_eq(&loaded.config, &saved);
    }

    #[tokio::test]
    async fn initialized_migration_backfills_existing_non_default_row() {
        let (_dir, pool) = raw_pool().await;
        run_dns_migration(
            &pool,
            include_str!("../../../migrations/0007_dns_settings.sql"),
        )
        .await;
        sqlx::query(
            "UPDATE dns_settings
                SET enabled = 1,
                    port = 5353,
                    primary_upstreams = ?
              WHERE id = 1",
        )
        .bind(r#"[{"url":"udp://9.9.9.9:53","tls_insecure":false,"tls_server_name":null}]"#)
        .execute(&pool)
        .await
        .expect("seed existing non-default row");

        run_dns_migration(
            &pool,
            include_str!("../../../migrations/0008_dns_settings_initialized.sql"),
        )
        .await;
        run_dns_migration(
            &pool,
            include_str!("../../../migrations/0023_dns_hosts.sql"),
        )
        .await;

        let loaded = load_dns_settings_with_state(&pool)
            .await
            .expect("load migrated state");
        assert!(loaded.initialized);
        assert!(loaded.config.enabled);
        assert_eq!(loaded.config.port, Some(5353));
        assert_eq!(loaded.config.primary_upstreams.len(), 1);
        assert_eq!(loaded.config.primary_upstreams[0].url, "udp://9.9.9.9:53");
    }

    #[tokio::test]
    async fn initialized_migration_keeps_existing_default_row_uninitialized() {
        let (_dir, pool) = raw_pool().await;
        run_dns_migration(
            &pool,
            include_str!("../../../migrations/0007_dns_settings.sql"),
        )
        .await;
        run_dns_migration(
            &pool,
            include_str!("../../../migrations/0008_dns_settings_initialized.sql"),
        )
        .await;
        run_dns_migration(
            &pool,
            include_str!("../../../migrations/0023_dns_hosts.sql"),
        )
        .await;

        let loaded = load_dns_settings_with_state(&pool)
            .await
            .expect("load migrated state");
        assert!(!loaded.initialized);
        assert_config_eq(&loaded.config, &DnsConfig::default());
    }

    #[tokio::test]
    async fn invalid_bind_string_falls_back_to_none() {
        let (_dir, pool) = test_pool().await;

        sqlx::query("UPDATE dns_settings SET primary_bind = ?, secondary_bind = ? WHERE id = 1")
            .bind("not-an-ip")
            .bind("also-bad")
            .execute(&pool)
            .await
            .expect("manual update");

        let loaded = load_dns_settings(&pool).await.expect("load");
        assert!(loaded.primary_bind.is_none());
        assert!(loaded.secondary_bind.is_none());
    }
}
