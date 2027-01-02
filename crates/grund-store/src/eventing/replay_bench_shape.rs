use grund_domain::stack::{Command, Operation, Revision, Stack, Status};
use sqlx::PgPool;
use uuid::Uuid;

use crate::work::Work;

pub(super) const REVISIONS: u32 = 780;

pub(super) async fn grow(
    events: &super::Log,
    id: Uuid,
    first: &Revision,
    mut op: Operation,
) -> anyhow::Result<Uuid> {
    let padding = format!("# {}\n", "x".repeat(1_900));
    for chunk in (2..=REVISIONS).collect::<Vec<_>>().chunks(50) {
        let mut work = Work::begin(events, Uuid::now_v7(), "bench").await?;
        for &number in chunk {
            let done = Command::Complete {
                operation_id: op.id,
                applied_revision: number - 1,
                status: Status::Ready,
                purge_after: None,
                failure: None,
            };
            work.stack(id, done).await?;
            let mut revision = first.clone();
            revision.number = number;
            revision.yaml = format!("# {number}\n{padding}{}", first.yaml);
            (op.id, op.target_revision, op.previous_revision) =
                (Uuid::now_v7(), number, number - 1);
            work.stack(
                id,
                Command::Revise {
                    revision,
                    operation: op.clone(),
                },
            )
            .await?;
        }
        work.commit().await?;
    }
    Ok(op.id)
}

pub(super) async fn unbound_snapshot(pool: &PgPool, id: Uuid) -> anyhow::Result<(i64, i64, i64)> {
    let stream = format!("{}-{id}", <Stack as mire::Aggregate>::stream_category());
    Ok(sqlx::query_as(
        "WITH r AS (SELECT jsonb_object_agg(data->'revision'->>'number', data->'revision') AS all \
           FROM mire_events WHERE tenant='grund' AND stream_id=$1 \
           AND event_type='grund-stack.revision-requested') \
         UPDATE mire_snapshots s SET state=jsonb_set(s.state,'{revisions}',r.all) FROM r \
         WHERE s.tenant='grund' AND s.stream_id=$1 \
         RETURNING s.version, pg_column_size(s.state)::bigint, \
           (SELECT version FROM mire_streams WHERE tenant='grund' AND stream_id=$1)",
    )
    .bind(stream)
    .fetch_one(pool)
    .await?)
}
