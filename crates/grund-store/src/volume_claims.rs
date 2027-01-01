//! The organisation-resource columns of `grund_volumes` (grund-docs
//! design/volumes.md): the org-unique name, the reclaim policy and whether
//! the volume is claimed, released or available. `app_id` keeps the current
//! or last consumer.

use grund_domain::volume::VolumeEvent;
use sqlx::{PgConnection, PgExecutor};
use uuid::Uuid;

use crate::volumes::VolumeRow;

#[cfg(test)]
mod released_tests;
#[cfg(test)]
mod tests;

/// Projects the claim events of one volume stream.
pub async fn apply(
    volume_id: Uuid,
    version: i64,
    event: &VolumeEvent,
    conn: &mut PgConnection,
) -> Result<(), sqlx::Error> {
    let done = match event {
        VolumeEvent::Named { name, .. } => sqlx::query(
            "UPDATE grund_volumes SET volume_name = $3, stream_version = $2 WHERE volume_id = $1 AND stream_version < $2",
        )
        .bind(volume_id)
        .bind(version)
        .bind(name),
        VolumeEvent::ReclaimSet { reclaim, .. } => sqlx::query(
            "UPDATE grund_volumes SET reclaim = $3, stream_version = $2 WHERE volume_id = $1 AND stream_version < $2",
        )
        .bind(volume_id)
        .bind(version)
        .bind(reclaim.as_str()),
        VolumeEvent::Claimed { claim, .. } => sqlx::query(
            "UPDATE grund_volumes SET app_id = $3, stack_id = $4, service = $5, name = $6, path = $7, claim_state = 'claimed', stream_version = $2 WHERE volume_id = $1 AND stream_version < $2",
        )
        .bind(volume_id)
        .bind(version)
        .bind(claim.app_id)
        .bind(claim.stack_id)
        .bind(&claim.service)
        .bind(&claim.mount)
        .bind(&claim.path),
        VolumeEvent::Unclaimed { .. } => sqlx::query(
            "UPDATE grund_volumes SET claim_state = 'released', status = CASE WHEN status = 'attached' AND size_gib IS NULL THEN 'available' ELSE status END, stream_version = $2 WHERE volume_id = $1 AND stream_version < $2",
        )
        .bind(volume_id)
        .bind(version),
        VolumeEvent::Freed { .. } => sqlx::query(
            "UPDATE grund_volumes SET claim_state = 'available', stream_version = $2 WHERE volume_id = $1 AND stream_version < $2",
        )
        .bind(volume_id)
        .bind(version),
        _ => return Ok(()),
    };
    done.execute(&mut *conn).await.map(|_| ())
}

/// The live volume of an organisation with this name.
pub async fn by_volume_name(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
    name: &str,
) -> Result<Option<VolumeRow>, sqlx::Error> {
    sqlx::query_as(crate::volumes::select_volumes!(
        "WHERE organisation_id = $1 AND volume_name = $2 AND status <> 'deleted'"
    ))
    .bind(organisation_id)
    .bind(name)
    .fetch_optional(executor)
    .await
}

/// A volume not yet named, with what its default name is built from.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Unnamed {
    pub organisation_id: Uuid,
    pub volume_id: Uuid,
    pub app_id: Uuid,
    pub mount: String,
    pub path: String,
    pub app_name: String,
    pub stack_id: Option<Uuid>,
    pub stack_name: Option<String>,
    pub service: Option<String>,
}

/// Live volumes without a name, oldest first, with their consumer's app and
/// stack membership.
pub async fn unnamed(
    executor: impl PgExecutor<'_>,
    limit: i64,
) -> Result<Vec<Unnamed>, sqlx::Error> {
    sqlx::query_as(
        "SELECT v.organisation_id, v.volume_id, v.app_id, v.name AS mount, v.path, a.name AS app_name, \
                m.stack_id, s.name AS stack_name, m.service \
         FROM grund_volumes v \
         JOIN grund_apps a ON a.organisation_id = v.organisation_id AND a.app_id = v.app_id \
         LEFT JOIN grund_stack_members m ON m.organisation_id = v.organisation_id AND m.app_id = v.app_id \
         LEFT JOIN grund_stacks s ON s.organisation_id = m.organisation_id AND s.stack_id = m.stack_id \
         WHERE v.volume_name IS NULL AND v.status <> 'deleted' \
         ORDER BY v.created_at, v.volume_id LIMIT $1",
    )
    .bind(limit)
    .fetch_all(executor)
    .await
}

/// What a claiming app's default volume names are built from.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Consumer {
    pub app_name: String,
    pub stack_id: Option<Uuid>,
    pub stack_name: Option<String>,
    pub service: Option<String>,
}

/// The app, and its stack and service when it is a stack member.
pub async fn consumer(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
    app_id: Uuid,
) -> Result<Option<Consumer>, sqlx::Error> {
    sqlx::query_as(
        "SELECT a.name AS app_name, m.stack_id, s.name AS stack_name, m.service \
         FROM grund_apps a \
         LEFT JOIN grund_stack_members m ON m.organisation_id = a.organisation_id AND m.app_id = a.app_id \
         LEFT JOIN grund_stacks s ON s.organisation_id = m.organisation_id AND s.stack_id = m.stack_id \
         WHERE a.organisation_id = $1 AND a.app_id = $2",
    )
    .bind(organisation_id)
    .bind(app_id)
    .fetch_optional(executor)
    .await
}
