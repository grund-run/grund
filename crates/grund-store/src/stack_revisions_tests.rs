use grund_domain::stack::{Command, Status};
use uuid::Uuid;

use super::*;
use crate::stacks::tests::fixture;

pub(crate) async fn revise_through(
    events: &crate::eventing::Log,
    id: Uuid,
    first: &Revision,
    mut operation: grund_domain::stack::Operation,
    through: u32,
) -> anyhow::Result<()> {
    let mut work = crate::work::Work::begin(events, Uuid::now_v7(), "test").await?;
    for number in 2..=through {
        work.stack(
            id,
            Command::Complete {
                operation_id: operation.id,
                applied_revision: number - 1,
                status: Status::Ready,
                purge_after: None,
                failure: None,
            },
        )
        .await?;
        let mut revision = first.clone();
        revision.number = number;
        revision.yaml = format!("# {number}\n{}", first.yaml);
        operation.id = Uuid::now_v7();
        operation.target_revision = number;
        operation.previous_revision = number - 1;
        work.stack(
            id,
            Command::Revise {
                revision,
                operation: operation.clone(),
            },
        )
        .await?;
    }
    work.commit().await?;
    Ok(())
}

#[sqlx::test(migrations = "./migrations")]
async fn a_revision_the_state_dropped_is_still_read_from_its_fact(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    let (events, _, id, first, operation) = fixture(&pool).await?;
    revise_through(&events, id, &first, operation, 150).await?;
    let full = events.load::<Stack>(&id.to_string()).await?.unwrap();
    let cached = events
        .load_snapshotted::<Stack>(&id.to_string())
        .await?
        .unwrap();
    assert_eq!(cached.state, full.state);
    assert!(
        full.state.revisions.len() <= 4,
        "{:?}",
        full.state.revisions.keys()
    );
    assert!(!full.state.revisions.contains_key(&75));
    let dropped = recorded(&pool, id, 75).await?.unwrap();
    assert_eq!(dropped.number, 75);
    assert!(dropped.yaml.starts_with("# 75\n"));
    assert_eq!(recorded(&pool, id, 151).await?, None);
    assert_eq!(recorded(&pool, Uuid::now_v7(), 75).await?, None);
    Ok(())
}
