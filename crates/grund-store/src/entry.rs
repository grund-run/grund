//! The traffic path's reads and writes (migration 0016; grund-docs
//! design/traffic.md §6.7, §8.1): which machines run a copy of which app,
//! suspended apps, and the entry bytes edges report.

use chrono::{DateTime, NaiveDate, Utc};
use sqlx::{PgConnection, PgExecutor};
use uuid::Uuid;

#[macro_use]
mod address_sql;
pub mod addresses;
pub mod routes;

pub use addresses::{AppNameRow, app_by_slug, apps_named, public_name};
pub use routes::{RouteRow, route_rows};

/// Records a bounded pause for a provider-owned management machine, or clears
/// only the migration that set it. An unknown provider id has the same result
/// as a revoked machine.
pub async fn set_migration_pause(
    executor: impl PgExecutor<'_>,
    provider_machine_id: &str,
    migration_id: Uuid,
    paused: bool,
) -> Result<bool, sqlx::Error> {
    if paused {
        let row: Option<Uuid> = sqlx::query_scalar(
            "INSERT INTO grund_machine_migration_pauses (machine_id, migration_id, expires_at) \
             SELECT machine_id, $2, clock_timestamp() + interval '120 seconds' \
               FROM grund_machines WHERE provider_machine_id = $1 \
                 AND pool = 'management' AND state <> 'revoked' \
               ORDER BY registered_at DESC LIMIT 1 \
             ON CONFLICT (machine_id) DO UPDATE SET migration_id = EXCLUDED.migration_id, \
                 expires_at = CASE WHEN grund_machine_migration_pauses.migration_id = EXCLUDED.migration_id \
                   THEN grund_machine_migration_pauses.expires_at ELSE EXCLUDED.expires_at END, \
                 clear_requested_at = CASE WHEN grund_machine_migration_pauses.migration_id = EXCLUDED.migration_id \
                   THEN grund_machine_migration_pauses.clear_requested_at ELSE NULL END, \
                 recovery_heartbeat_at = CASE WHEN grund_machine_migration_pauses.migration_id = EXCLUDED.migration_id \
                   THEN grund_machine_migration_pauses.recovery_heartbeat_at ELSE NULL END \
               WHERE grund_machine_migration_pauses.migration_id = EXCLUDED.migration_id \
                  OR grund_machine_migration_pauses.expires_at <= clock_timestamp() \
             RETURNING machine_id",
        )
        .bind(provider_machine_id)
        .bind(migration_id)
        .fetch_optional(executor)
        .await?;
        Ok(row.is_some())
    } else {
        sqlx::query_scalar(
            "WITH machine AS (SELECT machine_id FROM grund_machines \
               WHERE provider_machine_id = $1 AND pool = 'management' AND state <> 'revoked' \
               ORDER BY registered_at DESC LIMIT 1), \
             settling AS (UPDATE grund_machine_migration_pauses p \
               SET clear_requested_at = clock_timestamp(), \
                   expires_at = clock_timestamp() + interval '10 seconds' \
               FROM machine m WHERE p.machine_id = m.machine_id AND p.migration_id = $2 \
                 AND p.clear_requested_at IS NULL RETURNING p.machine_id) \
             SELECT EXISTS(SELECT 1 FROM machine)",
        )
        .bind(provider_machine_id)
        .bind(migration_id)
        .fetch_one(executor)
        .await
    }
}

/// Clears a settling pause only after this agent has both heartbeated and
/// reported one of its own running copies ready since Fleet's restore clear.
pub async fn finish_settled_pause(
    executor: impl PgExecutor<'_>,
    machine_id: Uuid,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "DELETE FROM grund_machine_migration_pauses pause \
         WHERE pause.machine_id = $1 AND pause.clear_requested_at IS NOT NULL \
           AND pause.expires_at > clock_timestamp() \
           AND pause.recovery_heartbeat_at > pause.clear_requested_at \
           AND EXISTS (SELECT 1 FROM grund_replicas r \
             JOIN grund_replica_status rs ON rs.replica_id = r.replica_id \
               AND rs.machine_id = r.machine_id \
             WHERE r.machine_id = pause.machine_id AND r.state = 'running' \
               AND rs.state = 'running' AND rs.ready \
               AND rs.observed_at > pause.clear_requested_at) \
         RETURNING pause.migration_id",
    )
    .bind(machine_id)
    .fetch_optional(executor)
    .await
}

/// Remove expired pauses when building the next route table, recording which
/// migrations had to fall back to their deadline.
pub async fn expire_migration_pauses(
    executor: impl PgExecutor<'_>,
) -> Result<Vec<(Uuid, Uuid, bool, DateTime<Utc>)>, sqlx::Error> {
    sqlx::query_as(
        "DELETE FROM grund_machine_migration_pauses WHERE expires_at <= clock_timestamp() \
         RETURNING machine_id, migration_id, (clear_requested_at IS NOT NULL), expires_at",
    )
    .fetch_all(executor)
    .await
}

/// The slug of an organisation.
pub async fn organisation_slug(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT slug FROM grund_organisations WHERE organisation_id = $1")
        .bind(organisation_id)
        .fetch_optional(executor)
        .await
}

/// Suspends an app, or changes why. True when it was not suspended before.
pub async fn suspend(
    executor: impl PgExecutor<'_>,
    app_id: Uuid,
    reason: &str,
) -> Result<bool, sqlx::Error> {
    let inserted: Option<bool> = sqlx::query_scalar(
        "INSERT INTO grund_app_suspensions (app_id, reason) VALUES ($1, $2) \
         ON CONFLICT (app_id) DO UPDATE SET reason = EXCLUDED.reason \
         RETURNING (xmax = 0)",
    )
    .bind(app_id)
    .bind(reason)
    .fetch_optional(executor)
    .await?;
    Ok(inserted.unwrap_or(false))
}

/// Lifts a suspension. True when there was one.
pub async fn lift(executor: impl PgExecutor<'_>, app_id: Uuid) -> Result<bool, sqlx::Error> {
    let done = sqlx::query("DELETE FROM grund_app_suspensions WHERE app_id = $1")
        .bind(app_id)
        .execute(executor)
        .await?;
    Ok(done.rows_affected() > 0)
}

/// One address's bytes on one path, as an edge reports them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageRow {
    pub name: String,
    pub path: String,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub connections: i64,
}

/// Adds a report's usage to `day`, once per `report_id`. False when the
/// report was counted before.
pub async fn record_usage(
    connection: &mut PgConnection,
    report_id: Uuid,
    edge_id: Uuid,
    day: NaiveDate,
    usage: &[UsageRow],
) -> Result<bool, sqlx::Error> {
    let fresh = sqlx::query(
        "INSERT INTO grund_entry_usage_reports (report_id, edge_id) VALUES ($1, $2) \
         ON CONFLICT (report_id) DO NOTHING",
    )
    .bind(report_id)
    .bind(edge_id)
    .execute(&mut *connection)
    .await?
    .rows_affected()
        > 0;
    if !fresh {
        return Ok(false);
    }
    for row in usage {
        sqlx::query(
            "INSERT INTO grund_entry_usage (day, name, path, bytes_in, bytes_out, connections) \
             VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (day, name, path) DO UPDATE SET \
               bytes_in = grund_entry_usage.bytes_in + EXCLUDED.bytes_in, \
               bytes_out = grund_entry_usage.bytes_out + EXCLUDED.bytes_out, \
               connections = grund_entry_usage.connections + EXCLUDED.connections",
        )
        .bind(day)
        .bind(&row.name)
        .bind(&row.path)
        .bind(row.bytes_in)
        .bind(row.bytes_out)
        .bind(row.connections)
        .execute(&mut *connection)
        .await?;
    }
    Ok(true)
}

/// The usage of `day`, by name and path.
pub async fn usage_of(
    executor: impl PgExecutor<'_>,
    day: NaiveDate,
) -> Result<Vec<UsageRow>, sqlx::Error> {
    let rows: Vec<(String, String, i64, i64, i64)> = sqlx::query_as(
        "SELECT name, path, bytes_in, bytes_out, connections FROM grund_entry_usage \
          WHERE day = $1 ORDER BY name, path",
    )
    .bind(day)
    .fetch_all(executor)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(name, path, bytes_in, bytes_out, connections)| UsageRow {
            name,
            path,
            bytes_in,
            bytes_out,
            connections,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use sqlx::PgPool;

    use super::*;

    #[sqlx::test(migrations = "./migrations")]
    async fn a_report_is_counted_once_and_adds_to_its_day(pool: PgPool) {
        let day = NaiveDate::from_ymd_opt(2026, 10, 1).unwrap();
        let row = UsageRow {
            name: "photos-kasper.grund.run".into(),
            path: "relay".into(),
            bytes_in: 10,
            bytes_out: 100,
            connections: 1,
        };
        let (first, second, edge) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let mut tx = pool.begin().await.unwrap();
        assert!(
            record_usage(&mut tx, first, edge, day, std::slice::from_ref(&row))
                .await
                .unwrap()
        );
        assert!(
            !record_usage(&mut tx, first, edge, day, std::slice::from_ref(&row))
                .await
                .unwrap()
        );
        assert!(
            record_usage(&mut tx, second, edge, day, std::slice::from_ref(&row))
                .await
                .unwrap()
        );
        tx.commit().await.unwrap();
        assert_eq!(
            usage_of(&pool, day).await.unwrap(),
            vec![UsageRow {
                bytes_in: 20,
                bytes_out: 200,
                connections: 2,
                ..row
            }]
        );
    }
}
