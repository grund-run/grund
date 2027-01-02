//! The route table's rows: every live app under the name it answers to
//! (`addresses`), with its running copies and where they run.

use chrono::{DateTime, Utc};
use sqlx::{PgExecutor, types::Json};
use uuid::Uuid;

/// One running copy of a live app, or a live app with none (`replica_id`
/// unset), with what the route table and documents need of it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RouteRow {
    pub app_id: Uuid,
    pub organisation_id: Uuid,
    pub app_name: String,
    pub organisation_slug: String,
    pub app_created_at: DateTime<Utc>,
    pub suspended: bool,
    /// The spec of the app's current release, if it has one.
    pub current_spec: Option<Json<grund_config::app::spec::AppSpec>>,
    pub replica_id: Option<Uuid>,
    pub machine_id: Option<Uuid>,
    pub spec: Option<Json<grund_config::app::spec::AppSpec>>,
    pub ready: bool,
    pub migration_paused: bool,
    /// The machine's key, lowercase hex: its iroh endpoint id.
    pub machine_key: Option<String>,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub relay_url: Option<String>,
}

const ROUTE_ROWS: &str = concat!(
    with_desired!("true", "SELECT a.app_id, a.organisation_id, "),
    address_name!(),
    " AS app_name, o.slug AS organisation_slug, \
     CASE WHEN stack.public_service=member.service THEN stack.first_at ELSE a.created_at END AS app_created_at, \
     (s.app_id IS NOT NULL) AS suspended, \
     cur.spec AS current_spec, r.replica_id, r.machine_id, rel.spec, \
     COALESCE(rs.ready, false) AS ready, \
     (pause.machine_id IS NOT NULL) AS migration_paused, \
     m.public_key AS machine_key, p.last_seen_at, \
     (SELECT ns.home_relay_url FROM grund_network_slots ns \
       WHERE ns.machine_id = r.machine_id AND ns.freed_at IS NULL \
       ORDER BY ns.assigned_at DESC LIMIT 1) AS relay_url \
     FROM grund_apps a JOIN grund_organisations o ON o.organisation_id = a.organisation_id",
    member_of!(),
    "LEFT JOIN grund_app_suspensions s ON s.app_id = a.app_id \
     LEFT JOIN grund_releases cur ON cur.app_id = a.app_id AND cur.number = a.current_release \
     LEFT JOIN grund_replicas r ON r.app_id = a.app_id AND r.state = 'running' \
     LEFT JOIN grund_releases rel ON rel.app_id = r.app_id AND rel.number = r.release \
     LEFT JOIN grund_replica_status rs ON rs.replica_id = r.replica_id AND rs.machine_id = r.machine_id \
     LEFT JOIN grund_machines m ON m.machine_id = r.machine_id AND m.state <> 'revoked' \
     LEFT JOIN grund_machine_presence p ON p.machine_id = r.machine_id \
     LEFT JOIN grund_machine_migration_pauses pause \
       ON pause.machine_id = m.machine_id AND pause.expires_at > clock_timestamp() \
     WHERE a.deleted_at IS NULL AND ",
    addressed!(),
    " ORDER BY app_created_at, a.app_id, r.machine_id, r.replica_id"
);

/// Every live app and its running (not draining) copies, oldest app first.
pub async fn route_rows(executor: impl PgExecutor<'_>) -> Result<Vec<RouteRow>, sqlx::Error> {
    sqlx::query_as(ROUTE_ROWS).fetch_all(executor).await
}

#[cfg(test)]
#[path = "routes_tests.rs"]
mod tests;
