//! The audit trail of an organisation's secrets: who set, renamed,
//! deleted, pruned or referenced which secret and version, and when.
//! It never holds a value.

use chrono::{DateTime, Utc};
use sqlx::PgExecutor;
use uuid::Uuid;

/// One audited act.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Entry {
    pub actor: Uuid,
    pub action: String,
    pub secret_id: Uuid,
    pub name: String,
    pub version: Option<i32>,
    /// What else the act names: a new name, pruned versions, a stack service.
    pub detail: String,
    pub occurred_at: DateTime<Utc>,
}

/// What [`record`] writes.
pub struct Act<'a> {
    pub organisation_id: Uuid,
    pub actor: Uuid,
    pub action: &'a str,
    pub secret_id: Uuid,
    pub name: &'a str,
    pub version: Option<i32>,
    pub detail: &'a str,
}

/// Appends one act.
pub async fn record(executor: impl PgExecutor<'_>, act: Act<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO grund_organisation_secret_audit \
         (organisation_id, audit_id, actor, action, secret_id, name, version, detail) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(act.organisation_id)
    .bind(Uuid::now_v7())
    .bind(act.actor)
    .bind(act.action)
    .bind(act.secret_id)
    .bind(act.name)
    .bind(act.version)
    .bind(act.detail)
    .execute(executor)
    .await
    .map(drop)
}

/// The organisation's acts, oldest first.
pub async fn entries(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
) -> Result<Vec<Entry>, sqlx::Error> {
    sqlx::query_as(
        "SELECT actor, action, secret_id, name, version, detail, occurred_at \
         FROM grund_organisation_secret_audit WHERE organisation_id = $1 ORDER BY audit_id",
    )
    .bind(organisation_id)
    .fetch_all(executor)
    .await
}
