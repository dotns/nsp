//! Durable ownership state for control-center enrollment.

use crate::{DbError, Pool, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagedEnrollmentState {
    None,
    Pending,
    Enrolled,
}

impl ManagedEnrollmentState {
    pub fn is_managed(self) -> bool {
        self != Self::None
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pending => "pending",
            Self::Enrolled => "enrolled",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ManagedEnrollment {
    pub state: ManagedEnrollmentState,
    pub node_id: Option<String>,
    pub center_url: Option<String>,
    pub sealed_bearer: Option<Vec<u8>>,
}

pub struct ManagedEnrollmentRepo<'a> {
    pool: &'a Pool,
}

impl<'a> ManagedEnrollmentRepo<'a> {
    pub fn new(pool: &'a Pool) -> Self {
        Self { pool }
    }

    pub async fn get(&self) -> Result<ManagedEnrollment> {
        let row: (String, Option<String>, Option<String>, Option<Vec<u8>>) = sqlx::query_as(
            "SELECT state, node_id, center_url, sealed_bearer FROM managed_enrollment WHERE singleton = 1",
        )
        .fetch_one(self.pool)
        .await?;
        let state = match row.0.as_str() {
            "none" => ManagedEnrollmentState::None,
            "pending" => ManagedEnrollmentState::Pending,
            "enrolled" => ManagedEnrollmentState::Enrolled,
            other => {
                return Err(DbError::Invalid(format!(
                    "unknown enrollment state: {other}"
                )))
            }
        };
        Ok(ManagedEnrollment {
            state,
            node_id: row.1,
            center_url: row.2,
            sealed_bearer: row.3,
        })
    }

    pub async fn transition(
        &self,
        expected: ManagedEnrollmentState,
        target: ManagedEnrollmentState,
        node_id: Option<&str>,
        center_url: Option<&str>,
        sealed_bearer: Option<&[u8]>,
    ) -> Result<()> {
        let allowed = matches!(
            (expected, target),
            (
                ManagedEnrollmentState::None,
                ManagedEnrollmentState::Pending
            ) | (
                ManagedEnrollmentState::Pending,
                ManagedEnrollmentState::Enrolled
            ) | (
                ManagedEnrollmentState::Pending,
                ManagedEnrollmentState::Pending
            ) | (
                ManagedEnrollmentState::Pending,
                ManagedEnrollmentState::None
            )
        );
        if !allowed {
            return Err(DbError::Invalid("invalid enrollment transition".into()));
        }
        let result = sqlx::query(
            "UPDATE managed_enrollment SET state = ?, node_id = ?, center_url = ?, sealed_bearer = ? WHERE singleton = 1 AND state = ? AND (? != 'none' OR sealed_bearer IS NULL)",
        )
        .bind(target.as_str())
        .bind(node_id)
        .bind(center_url)
        .bind(sealed_bearer)
        .bind(expected.as_str())
        .bind(target.as_str())
        .execute(self.pool)
        .await?;
        if result.rows_affected() != 1 {
            return Err(DbError::Invalid("enrollment state changed".into()));
        }
        Ok(())
    }
}
