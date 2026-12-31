//! Renaming, deleting and pruning an organisation's secrets, and what keeps
//! a version from going: a live release that pins it.

use sqlx::PgExecutor;
use uuid::Uuid;

/// The versions of `name` that a live release pins: a live stack's desired
/// or applied revision, or a release a copy still runs.
pub async fn pinned_versions(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
    name: &str,
) -> Result<Vec<i32>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT DISTINCT (pin->>'version')::int FROM ( \
           SELECT jsonb_path_query(s.state->'revisions'->r.number, \
             '$.services.*.release.secret_versions[*] ? (@.name == $n && @.source == \"organisation\")', \
             jsonb_build_object('n', $2::text)) AS pin \
           FROM grund_stacks s, \
             LATERAL unnest(ARRAY[s.state->>'desired_revision', s.state->>'applied_revision']) AS r(number) \
           WHERE s.organisation_id = $1 AND s.status <> 'deleted' \
           UNION ALL \
           SELECT jsonb_path_query(rel.secret_versions, \
             '$[*] ? (@.name == $n && @.source == \"organisation\")', jsonb_build_object('n', $2::text)) \
           FROM grund_replicas rp JOIN grund_releases rel ON rel.app_id = rp.app_id AND rel.number = rp.release \
           WHERE rp.organisation_id = $1) used ORDER BY 1",
    )
    .bind(organisation_id)
    .bind(name)
    .fetch_all(executor)
    .await
}

/// The id of the organisation's secret called `name`.
pub async fn secret_id(
    executor: impl PgExecutor<'_>,
    organisation_id: Uuid,
    name: &str,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT secret_id FROM grund_organisation_secrets WHERE organisation_id = $1 AND name = $2",
    )
    .bind(organisation_id)
    .bind(name)
    .fetch_optional(executor)
    .await
}

/// Gives a secret a new name; `false` when the organisation has one by that name.
pub async fn rename(
    executor: impl PgExecutor<'_>,
    secret_id: Uuid,
    name: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE grund_organisation_secrets s SET name = $2 WHERE secret_id = $1 \
         AND NOT EXISTS (SELECT 1 FROM grund_organisation_secrets o \
           WHERE o.organisation_id = s.organisation_id AND o.name = $2)",
    )
    .bind(secret_id)
    .bind(name)
    .execute(executor)
    .await
    .map(|done| done.rows_affected() == 1)
}

/// Removes a secret and every version of it.
pub async fn delete(executor: impl PgExecutor<'_>, secret_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM grund_organisation_secrets WHERE secret_id = $1")
        .bind(secret_id)
        .execute(executor)
        .await
        .map(drop)
}

/// Removes the versions older than the newest `keep` that are not in
/// `pinned`; the versions removed, oldest first.
pub async fn prune(
    executor: impl PgExecutor<'_>,
    secret_id: Uuid,
    keep: i64,
    pinned: &[i32],
) -> Result<Vec<i32>, sqlx::Error> {
    sqlx::query_scalar(
        "WITH gone AS (DELETE FROM grund_organisation_secret_versions WHERE secret_id = $1 \
           AND version <> ALL($3) AND version NOT IN (SELECT version FROM \
             grund_organisation_secret_versions WHERE secret_id = $1 ORDER BY version DESC LIMIT $2) \
           RETURNING version) SELECT version FROM gone ORDER BY version",
    )
    .bind(secret_id)
    .bind(keep)
    .bind(pinned)
    .fetch_all(executor)
    .await
}
