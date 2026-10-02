//! Database layer: sqlx SQLite pool, migrations, and repositories.

#![forbid(unsafe_code)]

use std::path::Path;

use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
    SqlitePool,
};
use thiserror::Error;

pub mod dns;
pub mod iptables;
pub mod managed;
pub mod managed_control;
pub mod repo;
pub mod settings;
pub mod traffic;

pub use iptables::{IptablesRepo, IptablesRuleInsert, IptablesRuleRow};
pub use managed::{ManagedEnrollment, ManagedEnrollmentRepo, ManagedEnrollmentState};
pub use repo::{
    tunnel_psk_lookup_hash, AuditLogRow, AuditRepo, ExpireSweep, ProxyCredentialRow, ProxyRepo,
    ServerConfigRepo, SsRepo, SsUserRow, TunnelLookup, UserRow, UserSource, UsersRepo,
    WgPeerInsert, WgPeerRow, WgRepo,
};
pub use settings::{
    SettingsPatch, SettingsPatchOptions, SettingsRepo, SettingsRow, SS_LISTEN_PORT_IN_USE,
};
pub use traffic::{
    bucket_for, ProxyRecordOutcome, ProxyTrafficRepo, ProxyTrafficSample, ProxyTrafficSummary,
    RecordOutcome, SsRecordOutcome, SsTrafficRepo, SsTrafficSample, SsTrafficSummary,
    WgTrafficRepo, WgTrafficSample, WgTrafficSummary, TRAFFIC_BUCKET_SECS,
};

pub type Pool = SqlitePool;

pub type Result<T> = std::result::Result<T, DbError>;

#[derive(Debug, Error)]
pub enum DbError {
    #[error("sqlx: {0}")]
    Sqlx(#[from] sqlx::Error),

    #[error("migrate: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),

    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("not found")]
    NotFound,

    #[error("invalid state: {0}")]
    Invalid(String),
}

/// Open (or create) the sqlite database at `path`, enable WAL, and run all
/// embedded migrations.
pub async fn open(path: &Path) -> Result<Pool> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent).await?;
        }
    }

    let opts = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true);

    let pool = SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(opts)
        .await?;

    run_migrations(&pool).await?;
    Ok(pool)
}

/// Apply all migrations in `migrations/` (embedded at compile time).
pub async fn run_migrations(pool: &Pool) -> Result<()> {
    sqlx::migrate!("../../migrations").run(pool).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[tokio::test]
    async fn open_creates_tables() {
        let dir = tempfile_dir();
        let path = dir.path().join("t.db");
        let pool = open(&path).await.expect("open db");
        let row: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='users'",
        )
        .fetch_one(&pool)
        .await
        .expect("query");
        assert_eq!(row.0, 1);
        drop(pool);
        drop(dir);
        assert!(
            !path.exists(),
            "database directory remains after the test owner drops"
        );
    }

    #[tokio::test]
    async fn test_database_directories_are_unique() {
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..64 {
            tasks.spawn(async {
                let dir = tempfile_dir();
                let pool = open(&dir.path().join("t.db")).await.expect("open db");
                let migrations: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM _sqlx_migrations")
                    .fetch_one(&pool)
                    .await
                    .expect("query migrations");
                assert!(migrations.0 > 0);
                let path = dir.path().to_path_buf();
                drop(pool);
                drop(dir);
                assert!(
                    !path.exists(),
                    "database directory remains after the test owner drops"
                );
                path
            });
        }

        let mut directories = HashSet::new();
        while let Some(result) = tasks.join_next().await {
            let dir = result.expect("database task");
            assert!(directories.insert(dir), "database directory reused");
        }
        assert_eq!(directories.len(), 64);
    }

    fn tempfile_dir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("nsp-db-test-")
            .tempdir()
            .expect("temp dir")
    }
}
