//! The audit trail of scratch copies: who restored, renewed or discarded
//! which copy, of which source and point, for which stack and until when,
//! and when grund expired one.

use chrono::{DateTime, Utc};
use sqlx::PgExecutor;
use uuid::Uuid;

use super::Copy;

/// One audited act; `actor` is `None` when grund expired the copy.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Entry {
    pub actor: Option<Uuid>,
    /// The actor's username, while the account exists.
    pub actor_name: Option<String>,
    pub action: String,
    pub volume_id: Uuid,
    pub copy_name: String,
    pub source_volume_id: Uuid,
    pub source_name: String,
    pub snapshot_id: String,
    pub stack_name: String,
    pub expires_at: DateTime<Utc>,
    pub occurred_at: DateTime<Utc>,
}

/// Appends `action` by `actor` on `copy`, whose lease now ends at `expires_at`.
pub async fn record(
    executor: impl PgExecutor<'_>,
    (actor, action): (Option<Uuid>, &str),
    copy: &Copy,
    expires_at: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO grund_volume_copy_audit (organisation_id, audit_id, actor, action, volume_id, \
         copy_name, source_volume_id, source_name, snapshot_id, stack_name, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(copy.organisation_id)
    .bind(Uuid::now_v7())
    .bind(actor)
    .bind(action)
    .bind(copy.volume_id)
    .bind(&copy.copy_name)
    .bind(copy.source_volume_id)
    .bind(&copy.source_name)
    .bind(&copy.snapshot_id)
    .bind(&copy.stack_name)
    .bind(expires_at)
    .execute(executor)
    .await
    .map(drop)
}

/// The organisation's newest `limit` acts, newest first.
pub async fn entries(
    executor: impl PgExecutor<'_>,
    org: Uuid,
    limit: i64,
) -> Result<Vec<Entry>, sqlx::Error> {
    sqlx::query_as(
        "SELECT a.actor, acc.username AS actor_name, a.action, a.volume_id, a.copy_name, \
         a.source_volume_id, a.source_name, a.snapshot_id, a.stack_name, a.expires_at, a.occurred_at \
         FROM grund_volume_copy_audit a LEFT JOIN grund_accounts acc ON acc.account_id = a.actor \
         WHERE a.organisation_id = $1 ORDER BY a.audit_id DESC LIMIT $2",
    )
    .bind(org)
    .bind(limit)
    .fetch_all(executor)
    .await
}
