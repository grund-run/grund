use grund_domain::stack::Stack;
use sqlx::PgPool;

use crate::{
    eventing::{Log, states::Remembered},
    stack_revisions::tests::revise_through,
    stacks::tests::fixture,
};

fn stream(id: uuid::Uuid) -> String {
    format!("{}-{id}", <Stack as mire::Aggregate>::stream_category())
}

fn remember(events: &Log, id: uuid::Uuid, version: i64, state: Stack) {
    let remembered = Remembered {
        state,
        version,
        weight: 1,
    };
    events.shared.states.put(&stream(id), remembered);
}

#[sqlx::test(migrations = "./migrations")]
async fn an_unmoved_stream_is_not_replayed_again(pool: PgPool) -> anyhow::Result<()> {
    let (events, _, id, _, _) = fixture(&pool).await?;
    let loaded = events
        .load_snapshotted::<Stack>(&id.to_string())
        .await?
        .unwrap();
    let mut marked = loaded.state.clone();
    marked.name = "remembered".into();
    remember(&events, id, loaded.version, marked);
    let again = events
        .load_snapshotted::<Stack>(&id.to_string())
        .await?
        .unwrap();
    assert_eq!(
        (again.state.name.as_str(), again.version),
        ("remembered", loaded.version)
    );
    Ok(())
}

#[sqlx::test(migrations = "./migrations")]
async fn another_writers_events_are_folded_onto_the_remembered_state(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (events, _, id, first, operation) = fixture(&pool).await?;
    let before = events
        .load_snapshotted::<Stack>(&id.to_string())
        .await?
        .unwrap();
    let other = Log::new(pool.clone());
    revise_through(&other, id, &first, operation, 20).await?;
    let caught_up = events
        .load_snapshotted::<Stack>(&id.to_string())
        .await?
        .unwrap();
    let full = other.load::<Stack>(&id.to_string()).await?.unwrap();
    assert!(caught_up.version > before.version);
    assert_eq!(
        (caught_up.state, caught_up.version),
        (full.state, full.version)
    );
    Ok(())
}

#[sqlx::test(migrations = "./migrations")]
async fn a_long_way_behind_loads_through_the_snapshot(pool: PgPool) -> anyhow::Result<()> {
    let (events, _, id, first, operation) = fixture(&pool).await?;
    let before = events
        .load_snapshotted::<Stack>(&id.to_string())
        .await?
        .unwrap();
    let mut marked = before.state.clone();
    marked.name = "stale".into();
    remember(&events, id, before.version, marked);
    let other = Log::new(pool.clone());
    revise_through(&other, id, &first, operation, 80).await?;
    let loaded = events
        .load_snapshotted::<Stack>(&id.to_string())
        .await?
        .unwrap();
    let full = other.load::<Stack>(&id.to_string()).await?.unwrap();
    assert!(loaded.version - before.version > super::MAX_TAIL);
    assert_eq!((loaded.state, loaded.version), (full.state, full.version));
    Ok(())
}
