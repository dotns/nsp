use std::collections::{BTreeMap, BTreeSet};

use md5::{Digest, Md5};
use nsp_core::config::NewvOlConfig;
use nsp_db::{Pool, SsRepo, UsersRepo};
use nsp_ss_driver::{LegacyUserSpec, SsDriver, SsError};
use secrecy::ExposeSecret;

pub(super) fn password(mgmt: &str, id: &str, group: &str, port: u16) -> String {
    format!(
        "{:x}",
        Md5::digest(format!("{mgmt}{id}{group}{port}").as_bytes())
    )
}

pub(super) fn rate_mbps(cfg: &NewvOlConfig, group: &str, linetype: &str) -> u32 {
    if group.starts_with("EXPIRE_OLT") || group.starts_with("LIMIT_OLT") {
        cfg.limited_rate_mbps
    } else if linetype.to_ascii_lowercase().contains("vip") {
        cfg.vip_rate_mbps
    } else {
        cfg.rate_mbps
    }
}

pub(super) struct Plan {
    pub apply: Vec<LegacyUserSpec>,
    pub remove: Vec<String>,
}

pub(super) async fn plan_sync(
    pool: &Pool,
    driver: &SsDriver,
    specs: Vec<LegacyUserSpec>,
) -> anyhow::Result<Plan> {
    // Include disabled users: the global expiry sweep retains their port claims.
    let owners: Vec<(u16, String)> =
        sqlx::query_as("SELECT port,user_id FROM ss_credentials WHERE port IS NOT NULL")
            .fetch_all(pool)
            .await?;
    let owners: BTreeMap<_, _> = owners.into_iter().collect();
    let mut remove = BTreeSet::new();
    let mut accepted = Vec::new();
    let mut ports = BTreeSet::new();
    let mut ids = BTreeSet::new();
    let range = driver.port_range();
    let shared_port = driver.listen_port().await;
    for spec in specs {
        anyhow::ensure!(
            ids.insert(spec.user_id.clone()) && ports.insert(spec.port),
            "duplicate OL user or port"
        );
        if spec.port < range.low || spec.port > range.high || spec.port == shared_port {
            tracing::warn!(
                port = spec.port,
                "newv OL: unusable dedicated port; skipping"
            );
            continue;
        }
        if let Some(owner) = owners.get(&spec.port).filter(|id| **id != spec.user_id) {
            if !owner.starts_with("newvol-") {
                tracing::warn!(
                    port = spec.port,
                    "newv OL: port belongs to a non-OL user; skipping"
                );
                continue;
            }
            remove.insert(owner.clone());
        }
        accepted.push(spec);
    }
    driver.validate_legacy_users(&accepted).await?;
    let mut apply = Vec::new();
    for spec in accepted {
        let row = SsRepo::new(pool).get_user(&spec.user_id).await?;
        let user = UsersRepo::new(pool).get(&spec.user_id).await?;
        let same = match (row, user) {
            (Some(row), Some(user)) if !remove.contains(&spec.user_id) => {
                row.port == Some(spec.port)
                    && row.rate_kbps == spec.rate_kbps
                    && row.method == spec.method
                    && row.name == spec.name
                    && user.expires_at == spec.expires_at
                    && driver.user_client_material(&spec.user_id).await?.psk_hex
                        == hex::encode(spec.password.expose_secret())
            }
            _ => false,
        };
        if !same {
            apply.push(spec);
        }
    }
    Ok(Plan {
        apply,
        remove: remove.into_iter().collect(),
    })
}

pub(super) async fn apply_plan(pool: &Pool, driver: &SsDriver, plan: Plan) -> anyhow::Result<()> {
    driver.validate_legacy_users(&plan.apply).await?;
    if !plan.remove.is_empty() {
        driver.remove_users(&plan.remove).await?;
    }
    if plan.apply.is_empty() {
        return Ok(());
    }
    match driver.apply_legacy_users(&plan.apply).await {
        Ok(()) => Ok(()),
        Err(err) if port_conflict(&err) => {
            // Re-read ownership after a concurrent mutation; only OL holders may be removed.
            let retry = plan_sync(pool, driver, plan.apply).await?;
            if !retry.remove.is_empty() {
                driver.remove_users(&retry.remove).await?;
            }
            if !retry.apply.is_empty() {
                driver.apply_legacy_users(&retry.apply).await?;
            }
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

fn port_conflict(err: &SsError) -> bool {
    match err {
        SsError::Db(nsp_db::DbError::Invalid(message)) => {
            message == "ss port already in use" || message.starts_with("ss port already in use:")
        }
        SsError::Db(nsp_db::DbError::Sqlx(sqlx::Error::Database(err))) => {
            err.is_unique_violation() && err.message().contains("ss_credentials.port")
        }
        _ => false,
    }
}

pub(super) async fn sweep_expired(pool: &Pool, driver: &SsDriver, now: i64) -> anyhow::Result<()> {
    let ids: Vec<String> =
        sqlx::query_scalar("SELECT id FROM users WHERE id GLOB 'newvol-*' AND expires_at <= ?")
            .bind(now)
            .fetch_all(pool)
            .await?;
    if !ids.is_empty() {
        driver.remove_users(&ids).await?;
    }
    Ok(())
}
