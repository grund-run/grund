//! Which replica coordinates each organisation's stacks: a lease row per
//! organisation (migration 0064). A holder renews its leases before they run
//! out and takes any that are free or expired; a replica that stops renewing
//! loses its organisations once `leased_until` passes.

use sqlx::PgExecutor;
use uuid::Uuid;

/// Organisations with live stacks whose lease `holder` may take or should
/// renew: unleased, expired, or its own with less than `renew_within`
/// seconds left. Takes no row locks, so an idle pass blocks nothing.
pub async fn due(
    executor: impl PgExecutor<'_>,
    holder: Uuid,
    renew_within: f64,
) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT s.organisation_id FROM (SELECT DISTINCT organisation_id FROM grund_stacks \
         WHERE status <> 'deleted') s LEFT JOIN grund_coordinator_leases l USING (organisation_id) \
         WHERE l.organisation_id IS NULL OR l.leased_until < clock_timestamp() \
            OR (l.holder = $1 AND l.leased_until < clock_timestamp() + make_interval(secs => $2)) \
         ORDER BY 1",
    )
    .bind(holder)
    .bind(renew_within)
    .fetch_all(executor)
    .await
}

/// Takes or renews the leases on `organisations` for `ttl` seconds. A lease
/// another holder still holds is left alone, so of two replicas racing for
/// a free organisation exactly one gets it. Rows are written in key order.
pub async fn claim(
    executor: impl PgExecutor<'_>,
    holder: Uuid,
    organisations: &[Uuid],
    ttl: f64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO grund_coordinator_leases (organisation_id, holder, leased_until) \
         SELECT id, $1, clock_timestamp() + make_interval(secs => $3) \
           FROM unnest($2::uuid[]) id ORDER BY id \
         ON CONFLICT (organisation_id) DO UPDATE \
            SET holder = EXCLUDED.holder, leased_until = EXCLUDED.leased_until \
          WHERE grund_coordinator_leases.holder = EXCLUDED.holder \
             OR grund_coordinator_leases.leased_until < clock_timestamp()",
    )
    .bind(holder)
    .bind(organisations)
    .bind(ttl)
    .execute(executor)
    .await?;
    Ok(())
}

/// Whether `holder` still holds `organisation`'s lease. Holds the row
/// FOR SHARE until the transaction ends, so no other replica can take the
/// lease while the caller acts on what it checked.
pub async fn fence(
    executor: impl PgExecutor<'_>,
    organisation: Uuid,
    holder: Uuid,
) -> Result<bool, sqlx::Error> {
    let held: Option<Uuid> = sqlx::query_scalar(
        "SELECT holder FROM grund_coordinator_leases \
         WHERE organisation_id = $1 AND holder = $2 AND leased_until > clock_timestamp() \
         FOR SHARE",
    )
    .bind(organisation)
    .bind(holder)
    .fetch_optional(executor)
    .await?;
    Ok(held.is_some())
}

/// Gives up every lease `holder` has, so another replica takes them on its
/// next pass instead of waiting for them to expire.
pub async fn release(executor: impl PgExecutor<'_>, holder: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM grund_coordinator_leases WHERE holder = $1")
        .bind(holder)
        .execute(executor)
        .await?;
    Ok(())
}

/// A page of the live stacks in organisations `holder` holds, after the
/// `(organisation, stack)` key `after`, in key order.
pub async fn held_stacks(
    executor: impl PgExecutor<'_>,
    holder: Uuid,
    after: Option<(Uuid, Uuid)>,
    limit: i64,
) -> Result<Vec<(Uuid, Uuid)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT s.organisation_id, s.stack_id FROM grund_stacks s \
         JOIN grund_coordinator_leases l USING (organisation_id) \
         WHERE s.status <> 'deleted' AND l.holder = $1 AND l.leased_until > clock_timestamp() \
           AND ($2::uuid IS NULL OR (s.organisation_id, s.stack_id) > ($2, $3)) \
         ORDER BY s.organisation_id, s.stack_id LIMIT $4",
    )
    .bind(holder)
    .bind(after.map(|(org, _)| org))
    .bind(after.map(|(_, id)| id))
    .bind(limit)
    .fetch_all(executor)
    .await
}
