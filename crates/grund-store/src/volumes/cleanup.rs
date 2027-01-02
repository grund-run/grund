use chrono::{DateTime, Utc};
use grund_domain::volume::VolumeEvent;
use sqlx::{FromRow, PgConnection, PgExecutor};
use uuid::Uuid;

#[derive(Debug, Clone, FromRow)]
pub struct CleanupRow {
    pub volume_id: Uuid,
    pub app_id: Uuid,
}

pub async fn pending_cleanup(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
    machine_id: Uuid,
) -> Result<Vec<CleanupRow>, sqlx::Error> {
    sqlx::query_as("SELECT volume_id, app_id FROM grund_volume_cleanup WHERE organisation_id = $1 AND machine_id = $2 AND acknowledged_at IS NULL ORDER BY volume_id")
        .bind(organisation_id).bind(machine_id).fetch_all(executor).await
}

pub async fn pending_ack(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
    machine_id: Uuid,
    app_id: Uuid,
    volume_id: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM grund_volume_cleanup WHERE organisation_id = $1 AND machine_id = $2 AND app_id = $3 AND volume_id = $4 AND acknowledged_at IS NULL)")
        .bind(organisation_id).bind(machine_id).bind(app_id).bind(volume_id).fetch_one(executor).await
}

pub(super) async fn apply(
    volume_id: Uuid,
    version: i64,
    event: &VolumeEvent,
    conn: &mut PgConnection,
) -> Result<(), sqlx::Error> {
    match event {
        VolumeEvent::DeleteRequested {
            machine_id,
            requested_at,
            purge_after,
        } => {
            let updated: Option<Uuid> = sqlx::query_scalar("UPDATE grund_volumes SET status = CASE WHEN $2::timestamptz IS NULL THEN 'deleting' ELSE 'pending_deletion' END, purge_after = $2, stream_version = $3 WHERE volume_id = $1 AND stream_version < $3 RETURNING organisation_id")
                .bind(volume_id).bind(purge_after).bind(version).fetch_optional(&mut *conn).await?;
            if let (Some(org), Some(machine), None) = (updated, machine_id, purge_after) {
                enqueue(conn, org, volume_id, *machine, *requested_at, version).await?;
            }
        }
        VolumeEvent::PurgeRequested { requested_at, .. } => {
            let updated: Option<(Uuid, Option<Uuid>)> = sqlx::query_as("UPDATE grund_volumes SET status = 'deleting', purge_after = NULL, stream_version = $2 WHERE volume_id = $1 AND stream_version < $2 RETURNING organisation_id, machine_id")
                .bind(volume_id).bind(version).fetch_optional(&mut *conn).await?;
            if let Some((org, Some(machine))) = updated {
                enqueue(conn, org, volume_id, machine, *requested_at, version).await?;
            }
        }
        VolumeEvent::Deleted { deleted_at } => {
            let updated: Option<Uuid> = sqlx::query_scalar("UPDATE grund_volumes SET status = 'deleted', deleted_at = $2, stream_version = $3 WHERE volume_id = $1 AND stream_version < $3 RETURNING organisation_id")
                .bind(volume_id).bind(deleted_at).bind(version).fetch_optional(&mut *conn).await?;
            if let Some(org) = updated {
                sqlx::query("UPDATE grund_volume_cleanup SET acknowledged_at = $3, stream_version = $4 WHERE organisation_id = $1 AND volume_id = $2 AND stream_version < $4")
                    .bind(org).bind(volume_id).bind(deleted_at).bind(version).execute(&mut *conn).await?;
            }
        }
        _ => {}
    }
    Ok(())
}

async fn enqueue(
    conn: &mut PgConnection,
    org: Uuid,
    volume_id: Uuid,
    machine: Uuid,
    requested_at: DateTime<Utc>,
    version: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO grund_volume_cleanup (organisation_id, app_id, volume_id, machine_id, requested_at, stream_version) SELECT $1, COALESCE((SELECT a.app_id FROM grund_volume_backup_attempts a WHERE a.organisation_id = $1 AND a.destination_volume_id = $2 AND a.operation = 'restore' ORDER BY a.attempt_id DESC LIMIT 1), app_id), $2, $3, $4, $5 FROM grund_volumes WHERE volume_id = $2 AND source IS NULL AND size_gib IS NULL ON CONFLICT (organisation_id, volume_id) DO UPDATE SET stream_version = EXCLUDED.stream_version WHERE grund_volume_cleanup.stream_version < EXCLUDED.stream_version")
        .bind(org).bind(volume_id).bind(machine).bind(requested_at).bind(version).execute(conn).await?;
    Ok(())
}

pub async fn rename_restored_cleanups(conn: &mut PgConnection) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE grund_volume_cleanup c SET app_id = o.app_id FROM (SELECT p.organisation_id, p.volume_id, \
           (SELECT a.app_id FROM grund_volume_backup_attempts a WHERE a.organisation_id = p.organisation_id \
              AND a.destination_volume_id = p.volume_id AND a.operation = 'restore' \
              ORDER BY a.attempt_id DESC LIMIT 1) AS app_id \
           FROM grund_volume_cleanup p WHERE p.acknowledged_at IS NULL) o \
         WHERE c.organisation_id = o.organisation_id AND c.volume_id = o.volume_id \
           AND c.acknowledged_at IS NULL AND c.app_id <> o.app_id \
         RETURNING c.machine_id",
    )
    .fetch_all(conn)
    .await
}
