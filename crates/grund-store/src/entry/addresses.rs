//! Which name an app answers to: its own, or its stack's for the stack's
//! selected public service (traffic.md §2, "address").
//!
//! A stack's desired revision sits inside `grund_stacks.state`, a TOASTed
//! JSONB that every `state->…` expression decompresses whole. Each query
//! here reads it once per stack, in the materialised `desired` CTE, and the
//! per-member expressions read that CTE's small columns instead. The CTE's
//! inner `OFFSET 0` keeps the planner from inlining the extraction back into
//! every reference; `$stacks` narrows it to the stacks a lookup can touch.
//! The shared fragments join an app `a` to its membership `member` and its
//! stack's `desired` row `stack`, name the address it answers to, and say
//! whether it has one: it is no member, or its live stack selects it as the
//! public service or it publishes a port.

use chrono::{DateTime, Utc};
use sqlx::PgExecutor;
use uuid::Uuid;

/// A live app's name and its organisation's slug, with when it was made.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct AppNameRow {
    pub app_id: Uuid,
    pub app_name: String,
    pub organisation_slug: String,
    pub app_created_at: DateTime<Utc>,
}

/// Every live app whose `<app>-<organisation>` is `label`, oldest first:
/// the first holds the address (traffic.md §2, "address").
pub async fn apps_named(
    executor: impl PgExecutor<'_>,
    label: &str,
) -> Result<Vec<AppNameRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        with_desired!("true", "SELECT a.app_id, "),
        address_name!(),
        " AS app_name, o.slug AS organisation_slug, \
         CASE WHEN stack.public_service=member.service THEN stack.first_at ELSE a.created_at END AS app_created_at \
         FROM grund_apps a JOIN grund_organisations o ON o.organisation_id=a.organisation_id",
        member_of!(),
        "WHERE a.deleted_at IS NULL AND ",
        address_name!(),
        "||'-'||o.slug=$1 AND ",
        addressed!(),
        " ORDER BY app_created_at,a.app_id"
    ))
    .bind(label)
    .fetch_all(executor)
    .await
}

/// An ordinary or independently published member app name, or the owning stack
/// name for its legacy selected public service. Private members have no address.
pub async fn public_name(
    executor: impl PgExecutor<'_>,
    app_id: Uuid,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(concat!(
        with_desired!(
            "(organisation_id, stack_id) IN \
               (SELECT organisation_id, stack_id FROM grund_stack_members WHERE app_id=$1)",
            "SELECT "
        ),
        address_name!(),
        " FROM grund_apps a",
        member_of!(),
        "WHERE a.app_id=$1 AND a.deleted_at IS NULL AND ",
        addressed!()
    ))
    .bind(app_id)
    .fetch_optional(executor)
    .await
}

/// The live app `name` of the organisation `slug`.
pub async fn app_by_slug(
    executor: impl PgExecutor<'_>,
    slug: &str,
    name: &str,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(concat!(
        with_desired!(
            "organisation_id IN (SELECT organisation_id FROM grund_organisations WHERE slug=$1)",
            "SELECT a.app_id FROM grund_apps a JOIN grund_organisations o ON o.organisation_id=a.organisation_id"
        ),
        member_of!(),
        "WHERE o.slug=$1 AND ",
        address_name!(),
        "=$2 AND a.deleted_at IS NULL AND ",
        addressed!()
    ))
    .bind(slug)
    .bind(name)
    .fetch_optional(executor)
    .await
}

#[cfg(test)]
#[path = "addresses_tests.rs"]
mod tests;
