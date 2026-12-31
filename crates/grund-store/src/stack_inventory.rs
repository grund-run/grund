//! The stacks one Forest owner (project and destination) holds in an
//! organisation: what a release's inventory is compared with when it prunes.

use sqlx::PgExecutor;
use uuid::Uuid;

/// One stack an owner recorded, with its name, status and `prune` flag.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Held {
    pub stack_id: Uuid,
    pub name: String,
    pub status: String,
    pub prune: bool,
}

/// The stacks `project` deploys to `destination` in `org`, by name. An empty
/// `forest_organisation` matches the project in any Forest organisation.
pub async fn held(
    executor: impl PgExecutor<'_>,
    org: Uuid,
    forest_organisation: &str,
    project: &str,
    destination: &str,
) -> Result<Vec<Held>, sqlx::Error> {
    sqlx::query_as(
        "SELECT s.stack_id,s.name,s.status,o.prune FROM grund_stack_owners o \
         JOIN grund_stacks s ON s.organisation_id=o.organisation_id AND s.stack_id=o.stack_id \
         WHERE o.organisation_id=$1 AND ($2='' OR o.forest_organisation=$2) \
         AND o.project=$3 AND o.destination=$4 ORDER BY s.name",
    )
    .bind(org)
    .bind(forest_organisation)
    .bind(project)
    .bind(destination)
    .fetch_all(executor)
    .await
}

/// Whether `stack_id` keeps a removed service's volumes until an owner
/// purges them: it is declaratively managed and `app_id` still has data.
pub async fn keeps_orphan(
    executor: impl PgExecutor<'_>,
    org: Uuid,
    stack_id: Uuid,
    app_id: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM grund_stack_owners WHERE organisation_id=$1 AND stack_id=$2) \
         AND EXISTS(SELECT 1 FROM grund_volumes WHERE organisation_id=$1 AND app_id=$3 \
         AND status NOT IN ('pending_deletion','deleting','deleted'))",
    )
    .bind(org)
    .bind(stack_id)
    .bind(app_id)
    .fetch_one(executor)
    .await
}
