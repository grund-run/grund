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

/// Marks that a prune is deleting `stack_id`, before its operation exists.
pub async fn mark_pruning(
    executor: impl PgExecutor<'_>,
    org: Uuid,
    stack_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE grund_stack_owners SET pruning=true WHERE organisation_id=$1 AND stack_id=$2",
    )
    .bind(org)
    .bind(stack_id)
    .execute(executor)
    .await?;
    Ok(())
}

/// Records the delete operation a prune started on `stack_id`.
pub async fn mark_pruned(
    executor: impl PgExecutor<'_>,
    org: Uuid,
    stack_id: Uuid,
    operation: Option<Uuid>,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE grund_stack_owners SET pruning=false,pruned_operation=COALESCE($3,pruned_operation) WHERE organisation_id=$1 AND stack_id=$2")
        .bind(org)
        .bind(stack_id)
        .bind(operation)
        .execute(executor)
        .await?;
    Ok(())
}

/// Whether a prune started `operation`, the deletion of `stack_id`.
pub async fn pruned_by(
    executor: impl PgExecutor<'_>,
    org: Uuid,
    stack_id: Uuid,
    operation: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM grund_stack_owners WHERE organisation_id=$1 AND stack_id=$2 \
         AND (pruning OR pruned_operation=$3))",
    )
    .bind(org)
    .bind(stack_id)
    .bind(operation)
    .fetch_one(executor)
    .await
}

/// Whether `app_id` still has a volume that is not being deleted.
pub async fn holds_data(
    executor: impl PgExecutor<'_>,
    org: Uuid,
    app_id: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM grund_volumes WHERE organisation_id=$1 AND app_id=$2 \
         AND status NOT IN ('pending_deletion','deleting','deleted'))",
    )
    .bind(org)
    .bind(app_id)
    .fetch_one(executor)
    .await
}
