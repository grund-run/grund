//! Revisions a stack's state no longer keeps, read from the stream's facts.
//! The state keeps only what decisions read (grund-domain `stack::retention`);
//! a rollback may still target any earlier revision.

use grund_domain::stack::{Revision, Stack};
use mire::Aggregate;
use sqlx::{PgExecutor, types::Json};
use uuid::Uuid;

/// The revision `number` as its `RevisionRequested` fact recorded it, if the
/// stack's stream has one. The caller has already scoped `stack` to its
/// organisation.
pub async fn recorded(
    executor: impl PgExecutor<'_>,
    stack: Uuid,
    number: u32,
) -> Result<Option<Revision>, sqlx::Error> {
    let stream = format!("{}-{stack}", Stack::stream_category());
    let revision: Option<Json<Revision>> = sqlx::query_scalar(
        "SELECT data->'revision' FROM mire_events \
         WHERE tenant='grund' AND stream_id=$1 \
         AND event_type='grund-stack.revision-requested' \
         AND (data->'revision'->>'number')::bigint=$2 \
         ORDER BY version DESC LIMIT 1",
    )
    .bind(stream)
    .bind(i64::from(number))
    .fetch_optional(executor)
    .await?;
    Ok(revision.map(|Json(revision)| revision))
}

#[cfg(test)]
#[path = "stack_revisions_tests.rs"]
pub(crate) mod tests;
