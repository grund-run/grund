//! Scratch copies (grund-docs design/volume-scratch-copies.md): the lease
//! projection and its reads. A copy is live while its own volume is not
//! being deleted, so deleting the copy ends its lease.

use chrono::{DateTime, Utc};
use grund_domain::volume::Lease;
use sqlx::{PgConnection, PgExecutor};
use uuid::Uuid;

pub mod audit;

#[cfg(test)]
mod tests;

/// One live scratch copy, with its source and restore as they are now.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Copy {
    pub organisation_id: Uuid,
    pub volume_id: Uuid,
    pub copy_name: String,
    pub source_volume_id: Uuid,
    pub source_name: String,
    pub snapshot_id: String,
    pub stack_name: String,
    pub expires_at: DateTime<Utc>,
    pub leased_by: Uuid,
    pub leased_at: DateTime<Utc>,
    /// The copy's volume status, such as `requested` while it restores.
    pub status: String,
    pub claim_state: String,
    /// The stack whose service claims the copy, if one does.
    pub claim_stack_id: Option<Uuid>,
    pub machine_id: Option<Uuid>,
    /// The newest restore attempt's ledger status.
    pub restore_status: Option<String>,
}

/// Projects one `Leased` event of the copy `volume_id`.
pub async fn apply(
    volume_id: Uuid,
    version: i64,
    (lease, leased_at): (&Lease, DateTime<Utc>),
    conn: &mut PgConnection,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO grund_volume_copies (volume_id, organisation_id, source_volume_id, snapshot_id, \
         stack_name, expires_at, leased_by, leased_at, stream_version) \
         SELECT $1, organisation_id, $3, $4, $5, $6, $7, $8, $2 FROM grund_volumes WHERE volume_id = $1 \
         ON CONFLICT (volume_id) DO UPDATE SET expires_at = EXCLUDED.expires_at, \
         leased_by = EXCLUDED.leased_by, leased_at = EXCLUDED.leased_at, stream_version = EXCLUDED.stream_version \
         WHERE grund_volume_copies.stream_version < EXCLUDED.stream_version",
    )
    .bind(volume_id)
    .bind(version)
    .bind(lease.source_volume_id)
    .bind(&lease.snapshot_id)
    .bind(&lease.stack)
    .bind(lease.expires_at)
    .bind(lease.actor)
    .bind(leased_at)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE grund_volumes SET stream_version = $2 WHERE volume_id = $1 AND stream_version < $2",
    )
    .bind(volume_id)
    .bind(version)
    .execute(&mut *conn)
    .await
    .map(drop)
}

/// Which live copies [`find`] reads.
#[derive(Debug, Clone, Copy)]
pub enum Key<'a> {
    /// The copy named so.
    Named(&'a str),
    /// The copy whose volume this is.
    Volume(Uuid),
    /// The copies a scratch stack named so may claim.
    Stack(&'a str),
    /// Every copy.
    All,
}

macro_rules! live {
    ($filter:literal) => {
        concat!(
            "SELECT c.organisation_id, c.volume_id, COALESCE(v.volume_name, v.name) AS copy_name, \
     c.source_volume_id, COALESCE(s.volume_name, s.name, '') AS source_name, c.snapshot_id, \
     c.stack_name, c.expires_at, c.leased_by, c.leased_at, v.status, v.claim_state, \
     v.stack_id AS claim_stack_id, v.machine_id, \
     (SELECT a.status FROM grund_volume_backup_attempts a WHERE a.organisation_id = c.organisation_id \
      AND a.destination_volume_id = c.volume_id AND a.operation = 'restore' \
      ORDER BY a.attempt_id DESC LIMIT 1) AS restore_status \
     FROM grund_volume_copies c \
     JOIN grund_volumes v ON v.organisation_id = c.organisation_id AND v.volume_id = c.volume_id \
     LEFT JOIN grund_volumes s ON s.organisation_id = c.organisation_id AND s.volume_id = c.source_volume_id \
     WHERE v.status NOT IN ('pending_deletion', 'deleting', 'deleted')",
            $filter
        )
    };
}

/// The live copies of `org` that `key` names, soonest expiry first.
pub async fn find(
    executor: impl PgExecutor<'_>,
    org: Uuid,
    key: Key<'_>,
) -> Result<Vec<Copy>, sqlx::Error> {
    let (name, volume, stack) = match key {
        Key::Named(name) => (Some(name), None, None),
        Key::Volume(volume) => (None, Some(volume), None),
        Key::Stack(stack) => (None, None, Some(stack)),
        Key::All => (None, None, None),
    };
    sqlx::query_as(live!(
        " AND c.organisation_id = $1 AND ($2::text IS NULL OR COALESCE(v.volume_name, v.name) = $2) \
         AND ($3::uuid IS NULL OR c.volume_id = $3) AND ($4::text IS NULL OR c.stack_name = $4) \
         ORDER BY c.expires_at, c.volume_id"
    ))
    .bind(org)
    .bind(name)
    .bind(volume)
    .bind(stack)
    .fetch_all(executor)
    .await
}

/// The one live copy `key` names.
pub async fn one(
    executor: impl PgExecutor<'_>,
    org: Uuid,
    key: Key<'_>,
) -> Result<Option<Copy>, sqlx::Error> {
    Ok(find(executor, org, key).await?.into_iter().next())
}

/// Live copies whose lease ended at or before `at`, soonest first.
pub async fn due(
    executor: impl PgExecutor<'_>,
    at: DateTime<Utc>,
) -> Result<Vec<Copy>, sqlx::Error> {
    sqlx::query_as(live!(
        " AND c.expires_at <= $1 ORDER BY c.expires_at, c.volume_id LIMIT 100"
    ))
    .bind(at)
    .fetch_all(executor)
    .await
}
