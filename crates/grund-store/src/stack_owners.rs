//! Declarative stack owners (migration 0054): the Forest release that owns a
//! stack, and the receipt a replayed release intent answers with.

use sqlx::PgExecutor;
use uuid::Uuid;

/// The owner a stack's first declarative release recorded, with the latest
/// release and commit it shipped.
#[derive(Debug, Clone, Default, PartialEq, Eq, sqlx::FromRow)]
pub struct Owner {
    pub stack_id: Uuid,
    pub forest_organisation: String,
    pub project: String,
    pub destination: String,
    pub release_name: String,
    pub commit_sha: String,
    pub adopted: bool,
    /// Whether the stack is deleted once it leaves its destination's inventory.
    pub prune: bool,
}

const COLUMNS: &str =
    "stack_id,forest_organisation,project,destination,release_name,commit_sha,adopted,prune";

/// The owner of one stack, `None` for a hand-made stack no release adopted.
pub async fn get(
    executor: impl PgExecutor<'_>,
    org: Uuid,
    stack_id: Uuid,
) -> Result<Option<Owner>, sqlx::Error> {
    let sql = format!(
        "SELECT {COLUMNS} FROM grund_stack_owners WHERE organisation_id=$1 AND stack_id=$2"
    );
    sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(org)
        .bind(stack_id)
        .fetch_optional(executor)
        .await
}

/// The owners of some of an organisation's stacks; unowned stacks are absent.
pub async fn of_stacks(
    executor: impl PgExecutor<'_>,
    org: Uuid,
    stack_ids: &[Uuid],
) -> Result<Vec<Owner>, sqlx::Error> {
    let sql = format!(
        "SELECT {COLUMNS} FROM grund_stack_owners WHERE organisation_id=$1 AND stack_id=ANY($2)"
    );
    sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(org)
        .bind(stack_ids)
        .fetch_all(executor)
        .await
}

/// Records `owner` on its stack, or its latest release when it already owns
/// it. `false` when another owner holds the stack; nothing changes then.
pub async fn record(
    executor: impl PgExecutor<'_>,
    org: Uuid,
    owner: &Owner,
) -> Result<bool, sqlx::Error> {
    let recorded: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO grund_stack_owners(organisation_id,stack_id,forest_organisation,project,\
         destination,release_name,commit_sha,adopted,prune) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) \
         ON CONFLICT (organisation_id,stack_id) DO UPDATE SET \
         release_name=EXCLUDED.release_name,commit_sha=EXCLUDED.commit_sha,released_at=now(),\
         prune=EXCLUDED.prune \
         WHERE grund_stack_owners.forest_organisation=EXCLUDED.forest_organisation \
         AND grund_stack_owners.project=EXCLUDED.project \
         AND grund_stack_owners.destination=EXCLUDED.destination \
         RETURNING stack_id",
    )
    .bind(org)
    .bind(owner.stack_id)
    .bind(&owner.forest_organisation)
    .bind(&owner.project)
    .bind(&owner.destination)
    .bind(&owner.release_name)
    .bind(&owner.commit_sha)
    .bind(owner.adopted)
    .bind(owner.prune)
    .fetch_optional(executor)
    .await?;
    Ok(recorded.is_some())
}

/// The response a deploy stored under `request_key`, while it is unexpired:
/// what a repeated release intent replays.
pub async fn deploy_receipt(
    executor: impl PgExecutor<'_>,
    org: Uuid,
    request_key: &str,
) -> Result<Option<serde_json::Value>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT response FROM grund_stack_requests WHERE organisation_id=$1 AND method='deploy' \
         AND request_key=$2 AND expires_at>clock_timestamp()",
    )
    .bind(org)
    .bind(request_key)
    .fetch_optional(executor)
    .await
}
