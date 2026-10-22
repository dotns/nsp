//! Durable managed-control work, desired intent, outcomes, and reports.

use nsp_core::{crypto::DataKey, managed};
use serde_json::Value;

use crate::{DbError, Pool, Result};

const CURSOR_KEY: &str = "control_cursor";

pub struct ManagedControlRepo<'a> {
    pool: &'a Pool,
    key: &'a DataKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkItem {
    pub section: String,
    pub user_id: Option<String>,
    pub rule_id: Option<String>,
}

impl WorkItem {
    pub fn new(section: &str, user_id: Option<&str>, rule_id: Option<&str>) -> Self {
        Self {
            section: section.into(),
            user_id: user_id.map(str::to_owned),
            rule_id: rule_id.map(str::to_owned),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingWork {
    pub id: i64,
    pub cursor: String,
    pub kind: String,
    pub payload: Vec<u8>,
    pub items: Vec<WorkItem>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutcomeResult {
    Completed,
    Rejected,
    RuntimeFailure,
}

impl OutcomeResult {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "completed" => Ok(Self::Completed),
            "rejected" => Ok(Self::Rejected),
            "runtime_failure" => Ok(Self::RuntimeFailure),
            _ => Err(DbError::Invalid("unknown outcome result".into())),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Rejected => "rejected",
            Self::RuntimeFailure => "runtime_failure",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub result: OutcomeResult,
    pub code: Option<String>,
    pub content_digest: Option<String>,
}

impl Outcome {
    pub fn new(result: &str, code: Option<&str>, content_digest: Option<&str>) -> Self {
        Self {
            result: OutcomeResult::parse(result).expect("valid outcome result"),
            code: code.map(str::to_owned),
            content_digest: content_digest.map(str::to_owned),
        }
    }

    fn validate(&self) -> Result<()> {
        let fields_match = match self.result {
            OutcomeResult::Completed => self.code.is_none() && self.content_digest.is_none(),
            OutcomeResult::Rejected => self.code.is_some() && self.content_digest.is_some(),
            OutcomeResult::RuntimeFailure => self.code.is_some() && self.content_digest.is_none(),
        };
        if !fields_match {
            return Err(DbError::Invalid(
                "outcome fields do not match result".into(),
            ));
        }
        if self.code.as_deref().is_some_and(|code| {
            code.is_empty()
                || code.len() > 64
                || !code.as_bytes()[0].is_ascii_lowercase()
                || !code
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        }) {
            return Err(DbError::Invalid("invalid outcome code".into()));
        }
        if self.content_digest.as_deref().is_some_and(|digest| {
            digest.len() != 64
                || !digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }) {
            return Err(DbError::Invalid("invalid outcome digest".into()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedFailure {
    pub section: String,
    pub user_id: Option<String>,
    pub rule_id: Option<String>,
    pub result: OutcomeResult,
    pub code: Option<String>,
    pub content_digest: Option<String>,
    pub cursor: String,
    pub sequence: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxReport {
    pub id: i64,
    pub payload: Vec<u8>,
    pub attempts: i64,
    pub claim_generation: i64,
}

type OutcomeRow = (
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    String,
    i64,
);

impl<'a> ManagedControlRepo<'a> {
    pub fn new(pool: &'a Pool, key: &'a DataKey) -> Self {
        Self { pool, key }
    }

    pub async fn processed_cursor(&self) -> Result<Option<String>> {
        let value: Option<(Vec<u8>,)> =
            sqlx::query_as("SELECT value FROM server_config WHERE key = ?")
                .bind(CURSOR_KEY)
                .fetch_optional(self.pool)
                .await?;
        value
            .map(|(bytes,)| {
                String::from_utf8(bytes)
                    .map_err(|_| DbError::Invalid("invalid cursor encoding".into()))
            })
            .transpose()
    }

    /// Reserve a local ordering token before beginning an identity operation.
    pub async fn next_outcome_sequence(&self) -> Result<i64> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let (sequence,): (i64,) = sqlx::query_as(
            "UPDATE managed_control_state SET outcome_sequence = outcome_sequence + 1 WHERE singleton = 1 RETURNING outcome_sequence",
        )
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(sequence)
    }

    pub async fn receive(
        &self,
        cursor: &str,
        kind: &str,
        payload: &[u8],
        items: &[WorkItem],
    ) -> Result<i64> {
        if cursor.is_empty() || !matches!(kind, "full" | "delta" | "noop") {
            return Err(DbError::Invalid("invalid config work".into()));
        }
        let sealed = self
            .key
            .seal(payload)
            .map_err(|_| DbError::Invalid("could not seal config work".into()))?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let id = sqlx::query(
            "INSERT INTO managed_config_work(cursor, kind, sealed_payload) VALUES (?, ?, ?)",
        )
        .bind(cursor)
        .bind(kind)
        .bind(sealed)
        .execute(&mut *tx)
        .await?
        .last_insert_rowid();
        for item in items {
            validate_item(item)?;
            sqlx::query(
                "INSERT INTO managed_work_items(work_id, section, user_id, rule_id) VALUES (?, ?, ?, ?)",
            )
            .bind(id)
            .bind(&item.section)
            .bind(item.user_id.as_deref().unwrap_or(""))
            .bind(item.rule_id.as_deref().unwrap_or(""))
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(id)
    }

    pub async fn incomplete(&self) -> Result<Vec<PendingWork>> {
        let rows: Vec<(i64, String, String, Vec<u8>)> = sqlx::query_as(
            "SELECT id, cursor, kind, sealed_payload FROM managed_config_work WHERE completed = 0 ORDER BY id",
        )
        .fetch_all(self.pool)
        .await?;
        let mut work = Vec::with_capacity(rows.len());
        for (id, cursor, kind, sealed) in rows {
            let payload = self
                .key
                .open(&sealed)
                .map_err(|_| DbError::Invalid("could not open config work".into()))?;
            let item_rows: Vec<(String, String, String)> = sqlx::query_as(
                "SELECT section, user_id, rule_id FROM managed_work_items WHERE work_id = ? AND attempted = 0 ORDER BY section, user_id, rule_id",
            )
            .bind(id)
            .fetch_all(self.pool)
            .await?;
            let items = item_rows
                .into_iter()
                .map(|(section, user_id, rule_id)| WorkItem {
                    section,
                    user_id: nonempty(user_id),
                    rule_id: nonempty(rule_id),
                })
                .collect();
            work.push(PendingWork {
                id,
                cursor,
                kind,
                payload,
                items,
            });
        }
        Ok(work)
    }

    pub async fn record_progress(
        &self,
        work_id: i64,
        item: &WorkItem,
        outcome: &Outcome,
        sequence: i64,
    ) -> Result<()> {
        validate_item(item)?;
        outcome.validate()?;
        if sequence <= 0 {
            return Err(DbError::Invalid("outcome sequence must be positive".into()));
        }
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let cursor: Option<(String,)> =
            sqlx::query_as("SELECT cursor FROM managed_config_work WHERE id = ? AND completed = 0")
                .bind(work_id)
                .fetch_optional(&mut *tx)
                .await?;
        let cursor = cursor
            .ok_or_else(|| DbError::Invalid("work is not incomplete".into()))?
            .0;
        let changed = sqlx::query(
            "UPDATE managed_work_items SET attempted = 1, result = ? WHERE work_id = ? AND section = ? AND user_id = ? AND rule_id = ? AND attempted = 0",
        )
        .bind(outcome.result.as_str())
        .bind(work_id)
        .bind(&item.section)
        .bind(item.user_id.as_deref().unwrap_or(""))
        .bind(item.rule_id.as_deref().unwrap_or(""))
        .execute(&mut *tx)
        .await?;
        if changed.rows_affected() != 1 {
            return Err(DbError::Invalid(
                "work item is absent or already attempted".into(),
            ));
        }
        sqlx::query(
            "INSERT INTO managed_outcomes(section, user_id, rule_id, result, code, content_digest, cursor, sequence, resolved)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(section, user_id, rule_id) DO UPDATE SET result = excluded.result,
               code = excluded.code, content_digest = excluded.content_digest, cursor = excluded.cursor,
               sequence = excluded.sequence, resolved = excluded.resolved
             WHERE excluded.sequence > managed_outcomes.sequence",
        )
        .bind(&item.section)
        .bind(item.user_id.as_deref().unwrap_or(""))
        .bind(item.rule_id.as_deref().unwrap_or(""))
        .bind(outcome.result.as_str())
        .bind(&outcome.code)
        .bind(&outcome.content_digest)
        .bind(cursor)
        .bind(sequence)
        .bind(i64::from(outcome.result == OutcomeResult::Completed))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn complete(&self, work_id: i64) -> Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let exists: Option<(i64,)> =
            sqlx::query_as("SELECT id FROM managed_config_work WHERE id = ? AND completed = 0")
                .bind(work_id)
                .fetch_optional(&mut *tx)
                .await?;
        if exists.is_none() {
            return Err(DbError::Invalid("work is not incomplete".into()));
        }
        let missing: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM managed_work_items WHERE work_id = ? AND (attempted = 0 OR result IS NULL)",
        )
        .bind(work_id)
        .fetch_one(&mut *tx)
        .await?;
        if missing.0 != 0 {
            return Err(DbError::Invalid("work has items without outcomes".into()));
        }
        sqlx::query("UPDATE managed_config_work SET completed = 1 WHERE id = ?")
            .bind(work_id)
            .execute(&mut *tx)
            .await?;
        let next_incomplete: (Option<i64>,) =
            sqlx::query_as("SELECT MIN(id) FROM managed_config_work WHERE completed = 0")
                .fetch_one(&mut *tx)
                .await?;
        let acknowledged: Option<(i64, String)> = sqlx::query_as(
            "SELECT id, cursor FROM managed_config_work WHERE completed = 1 AND id < ? ORDER BY id DESC LIMIT 1",
        )
        .bind(next_incomplete.0.unwrap_or(i64::MAX))
        .fetch_optional(&mut *tx)
        .await?;
        if let Some((sequence, cursor)) = acknowledged {
            let advanced = sqlx::query(
                "UPDATE managed_control_state SET processed_sequence = ? WHERE singleton = 1 AND processed_sequence < ?",
            )
            .bind(sequence)
            .bind(sequence)
            .execute(&mut *tx)
            .await?;
            if advanced.rows_affected() == 1 {
                sqlx::query(
                    "INSERT INTO server_config(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                )
                .bind(CURSOR_KEY)
                .bind(cursor.as_bytes())
                .execute(&mut *tx)
                .await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn reset(&self) -> Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "UPDATE managed_control_state
             SET processed_sequence = MAX(processed_sequence,
                 COALESCE((SELECT MAX(id) FROM managed_config_work), 0))
             WHERE singleton = 1",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM managed_config_work WHERE completed = 0")
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM server_config WHERE key = ?")
            .bind(CURSOR_KEY)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn unresolved_failures(&self) -> Result<Vec<ManagedFailure>> {
        let rows: Vec<OutcomeRow> = sqlx::query_as(
            "SELECT section, user_id, rule_id, result, code, content_digest, cursor, sequence
                 FROM managed_outcomes WHERE resolved = 0 ORDER BY section, user_id, rule_id",
        )
        .fetch_all(self.pool)
        .await?;
        rows.into_iter()
            .map(
                |(section, user_id, rule_id, result, code, content_digest, cursor, sequence)| {
                    Ok(ManagedFailure {
                        section,
                        user_id: nonempty(user_id),
                        rule_id: nonempty(rule_id),
                        result: OutcomeResult::parse(&result)?,
                        code,
                        content_digest,
                        cursor,
                        sequence,
                    })
                },
            )
            .collect()
    }

    pub async fn put_desired_user(&self, user_id: &str, content: &Value) -> Result<String> {
        let digest = managed::hash_users(&Value::Array(vec![content.clone()]))
            .map_err(|_| DbError::Invalid("invalid desired user".into()))?;
        let sealed = seal_json(self.key, content)?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "INSERT INTO managed_desired_users(user_id, sealed_content, semantic_digest) VALUES (?, ?, ?)
             ON CONFLICT(user_id) DO UPDATE SET sealed_content = excluded.sealed_content, semantic_digest = excluded.semantic_digest",
        )
        .bind(user_id)
        .bind(sealed)
        .bind(&digest)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(digest)
    }

    pub async fn desired_user(&self, user_id: &str) -> Result<Option<(Value, String)>> {
        let row: Option<(Vec<u8>, String)> = sqlx::query_as(
            "SELECT sealed_content, semantic_digest FROM managed_desired_users WHERE user_id = ?",
        )
        .bind(user_id)
        .fetch_optional(self.pool)
        .await?;
        row.map(|(sealed, digest)| Ok((open_json(self.key, &sealed)?, digest)))
            .transpose()
    }

    pub async fn delete_desired_user(&self, user_id: &str) -> Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query("DELETE FROM managed_desired_users WHERE user_id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn put_desired_policy(&self, section: &str, content: &Value) -> Result<String> {
        let digest = match section {
            "settings" => managed::hash_settings(content),
            "firewall" => managed::hash_firewall(content),
            _ => return Err(DbError::Invalid("unknown desired policy section".into())),
        }
        .map_err(|_| DbError::Invalid("invalid desired policy".into()))?;
        let sealed = seal_json(self.key, content)?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "INSERT INTO managed_desired_policy(section, sealed_content, semantic_digest) VALUES (?, ?, ?)
             ON CONFLICT(section) DO UPDATE SET sealed_content = excluded.sealed_content, semantic_digest = excluded.semantic_digest",
        )
        .bind(section)
        .bind(sealed)
        .bind(&digest)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(digest)
    }

    pub async fn desired_policy(&self, section: &str) -> Result<Option<(Value, String)>> {
        let row: Option<(Vec<u8>, String)> = sqlx::query_as(
            "SELECT sealed_content, semantic_digest FROM managed_desired_policy WHERE section = ?",
        )
        .bind(section)
        .fetch_optional(self.pool)
        .await?;
        row.map(|(sealed, digest)| Ok((open_json(self.key, &sealed)?, digest)))
            .transpose()
    }

    pub async fn enqueue_report(&self, payload: &[u8], now: i64) -> Result<i64> {
        let value: Value = serde_json::from_slice(payload)
            .map_err(|_| DbError::Invalid("invalid report payload".into()))?;
        let _: managed::ReportRequest = serde_json::from_value(value.clone())
            .map_err(|_| DbError::Invalid("invalid report payload".into()))?;
        let safe_payload = serde_json::to_vec(&value)
            .map_err(|_| DbError::Invalid("invalid report payload".into()))?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let id = sqlx::query(
            "INSERT INTO managed_report_outbox(payload, next_attempt_at) VALUES (?, ?)",
        )
        .bind(safe_payload)
        .bind(now)
        .execute(&mut *tx)
        .await?
        .last_insert_rowid();
        tx.commit().await?;
        Ok(id)
    }

    pub async fn claim_due_reports(&self, now: i64, limit: i64) -> Result<Vec<OutboxReport>> {
        if limit <= 0 {
            return Ok(Vec::new());
        }
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let rows: Vec<(i64,)> = sqlx::query_as(
            "SELECT id FROM managed_report_outbox
             WHERE next_attempt_at <= ? AND claimed_until <= ? ORDER BY id LIMIT ?",
        )
        .bind(now)
        .bind(now)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await?;
        let mut claimed = Vec::with_capacity(rows.len());
        for (id,) in rows {
            let row: (Vec<u8>, i64, i64) = sqlx::query_as(
                "UPDATE managed_report_outbox
                 SET claimed_until = ?, claim_generation = claim_generation + 1
                 WHERE id = ? AND next_attempt_at <= ? AND claimed_until <= ?
                 RETURNING payload, attempts, claim_generation",
            )
            .bind(now.saturating_add(60))
            .bind(id)
            .bind(now)
            .bind(now)
            .fetch_one(&mut *tx)
            .await?;
            claimed.push(OutboxReport {
                id,
                payload: row.0,
                attempts: row.1,
                claim_generation: row.2,
            });
        }
        tx.commit().await?;
        Ok(claimed)
    }

    pub async fn reschedule_report(&self, report: &OutboxReport, now: i64) -> Result<i64> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let attempts = report.attempts.saturating_add(1);
        let shift = attempts.saturating_sub(1).min(7) as u32;
        let delay = (30_i64 << shift).min(3600);
        let next = now.saturating_add(delay);
        let changed = sqlx::query(
            "UPDATE managed_report_outbox SET attempts = ?, next_attempt_at = ?, claimed_until = 0,
             claim_generation = claim_generation + 1 WHERE id = ? AND claim_generation = ? AND claimed_until > 0",
        )
        .bind(attempts)
        .bind(next)
        .bind(report.id)
        .bind(report.claim_generation)
        .execute(&mut *tx)
        .await?;
        if changed.rows_affected() != 1 {
            return Err(DbError::Invalid("report claim is no longer current".into()));
        }
        tx.commit().await?;
        Ok(next)
    }

    pub async fn mark_report_delivered(&self, report: &OutboxReport) -> Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let changed = sqlx::query(
            "DELETE FROM managed_report_outbox WHERE id = ? AND claim_generation = ? AND claimed_until > 0",
        )
            .bind(report.id)
            .bind(report.claim_generation)
            .execute(&mut *tx)
            .await?;
        if changed.rows_affected() != 1 {
            return Err(DbError::Invalid("report claim is no longer current".into()));
        }
        tx.commit().await?;
        Ok(())
    }
}

fn nonempty(value: String) -> Option<String> {
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

fn validate_item(item: &WorkItem) -> Result<()> {
    let valid = match item.section.as_str() {
        "settings" => item.user_id.is_none() && item.rule_id.is_none(),
        "firewall" => item.user_id.is_none(),
        "user" | "ss" | "proxy" | "wg" | "tunnel" => {
            item.user_id.as_deref().is_some_and(|id| !id.is_empty()) && item.rule_id.is_none()
        }
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(DbError::Invalid("invalid work item identity".into()))
    }
}

fn seal_json(key: &DataKey, content: &Value) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(content)
        .map_err(|_| DbError::Invalid("invalid desired content".into()))?;
    key.seal(&bytes)
        .map_err(|_| DbError::Invalid("could not seal desired content".into()))
}

fn open_json(key: &DataKey, sealed: &[u8]) -> Result<Value> {
    let bytes = key
        .open(sealed)
        .map_err(|_| DbError::Invalid("could not open desired content".into()))?;
    serde_json::from_slice(&bytes).map_err(|_| DbError::Invalid("invalid desired content".into()))
}
