//! Verified domains across organisations that cover a name, for the
//! parent-domain coverage rule (grund-docs design/declarative-stacks.md §6).

use sqlx::PgExecutor;
use uuid::Uuid;

/// One live verified or bound domain and the organisation that holds it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ClaimRow {
    pub organisation_id: Uuid,
    pub name: String,
}

/// Every verified or bound domain, in any organisation, that is `name` or one of its parents.
pub async fn covering(
    executor: impl PgExecutor<'_>,
    name: &str,
) -> Result<Vec<ClaimRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT organisation_id, name FROM grund_domains \
          WHERE state IN ('verified', 'bound') \
            AND ($1 = name OR right($1, length(name) + 1) = '.' || name) \
          ORDER BY length(name) DESC, name",
    )
    .bind(name)
    .fetch_all(executor)
    .await
}
