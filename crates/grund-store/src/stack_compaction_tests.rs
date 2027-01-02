use uuid::Uuid;

use super::*;
use crate::{stack_revisions::tests::revise_through, stacks::tests::fixture};

async fn revision_keys(pool: &PgPool, id: Uuid) -> anyhow::Result<(i64, i64)> {
    Ok(sqlx::query_as(
        "SELECT (SELECT count(*) FROM jsonb_object_keys(state->'revisions')), stream_version \
         FROM grund_stacks WHERE stack_id=$1",
    )
    .bind(id)
    .fetch_one(pool)
    .await?)
}

#[sqlx::test(migrations = "./migrations")]
async fn a_row_written_before_retention_shrinks_to_the_state_its_facts_fold_to(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (events, _, id, first, operation) = fixture(&pool).await?;
    revise_through(&events, id, &first, operation, 60).await?;
    let (bounded, version) = revision_keys(&pool, id).await?;
    let stream = format!("{}-{id}", <Stack as mire::Aggregate>::stream_category());
    sqlx::query(
        "UPDATE grund_stacks SET state=jsonb_set(state,'{revisions}',( \
           SELECT jsonb_object_agg(data->'revision'->>'number', data->'revision') FROM mire_events \
           WHERE tenant='grund' AND stream_id=$2 AND event_type='grund-stack.revision-requested')) \
         WHERE stack_id=$1",
    )
    .bind(id)
    .bind(stream)
    .execute(&pool)
    .await?;
    assert_eq!(revision_keys(&pool, id).await?, (60, version));

    assert_eq!(compact(&pool).await?, 1);
    assert_eq!(revision_keys(&pool, id).await?, (bounded, version));
    let folded = events.load::<Stack>(&id.to_string()).await?.unwrap();
    let row: Json<Stack> = sqlx::query_scalar("SELECT state FROM grund_stacks WHERE stack_id=$1")
        .bind(id)
        .fetch_one(&pool)
        .await?;
    assert_eq!(row.0, folded.state);
    assert_eq!(compact(&pool).await?, 0, "compaction is idempotent");
    Ok(())
}

#[sqlx::test(migrations = "./migrations")]
async fn a_row_another_writer_holds_is_left_to_that_writer(pool: PgPool) -> anyhow::Result<()> {
    let (events, _, id, first, operation) = fixture(&pool).await?;
    revise_through(&events, id, &first, operation, 20).await?;
    sqlx::query(
        "UPDATE grund_stacks SET state=jsonb_set(state,'{revisions}', \
           (SELECT jsonb_object_agg(n::text, state->'revisions'->'1') FROM generate_series(1,20) n)) \
         WHERE stack_id=$1",
    )
    .bind(id)
    .execute(&pool)
    .await?;
    let mut writer = pool.begin().await?;
    sqlx::query("SELECT 1 FROM grund_stacks WHERE stack_id=$1 FOR UPDATE")
        .bind(id)
        .execute(&mut *writer)
        .await?;
    assert_eq!(compact(&pool).await?, 0);
    writer.rollback().await?;
    assert_eq!(compact(&pool).await?, 1);
    Ok(())
}
