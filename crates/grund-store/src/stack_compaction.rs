//! Shrinks stack read-model rows written before revision retention.
//!
//! `grund_stacks.state` is rewritten only when its stack's next fact is
//! applied, so an idle stack would keep every revision it ever had, and the
//! traffic path's SQL reads that JSONB directly. Decoding a `Stack` already
//! keeps only the revisions decisions read (grund-domain `stack::retention`),
//! so this re-encodes each row that holds more than that. Facts are
//! untouched: every dropped revision stays in its `RevisionRequested` event.
//! A row with at most `SMALL` revisions is left to its next write, so a boot
//! does not decode every stack.

use grund_domain::stack::Stack;
use sqlx::{PgPool, types::Json};
use uuid::Uuid;

const SMALL: i64 = 8;

/// Re-encodes every oversized stack row under its own row lock, keeping its
/// stream version. A row another transaction holds is skipped: that writer
/// already stores the bounded state. Returns how many rows shrank.
pub async fn compact(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let oversized: Vec<Uuid> = sqlx::query_scalar(
        "SELECT stack_id FROM grund_stacks \
         WHERE (SELECT count(*) FROM jsonb_object_keys(COALESCE(state->'revisions','{}'::jsonb))) > $1",
    )
    .bind(SMALL)
    .fetch_all(pool)
    .await?;
    let mut shrunk = 0;
    for id in oversized {
        shrunk += u64::from(compact_one(pool, id).await?);
    }
    Ok(shrunk)
}

async fn compact_one(pool: &PgPool, id: Uuid) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let row: Option<(Json<Stack>, i64)> = sqlx::query_as(
        "SELECT state, (SELECT count(*) FROM jsonb_object_keys(state->'revisions')) \
         FROM grund_stacks WHERE stack_id=$1 FOR UPDATE SKIP LOCKED",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((Json(state), stored)) = row else {
        return Ok(false);
    };
    if i64::try_from(state.revisions.len()).unwrap_or(i64::MAX) >= stored {
        return Ok(false);
    }
    sqlx::query("UPDATE grund_stacks SET state=$2 WHERE stack_id=$1")
        .bind(id)
        .bind(Json(&state))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(true)
}

#[cfg(test)]
#[path = "stack_compaction_tests.rs"]
mod tests;
