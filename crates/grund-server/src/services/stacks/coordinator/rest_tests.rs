use std::time::Duration as Wait;

use super::fixtures::fleet;
use super::lock_support::*;
use super::test_state::state;
use super::*;

#[sqlx::test(migrations = false)]
async fn a_healthy_stack_turn_takes_no_lock(pool: sqlx::PgPool) -> anyhow::Result<()> {
    let state = state(pool.clone()).await?;
    let org = fleet(&state, 1, 1, 3).await?.orgs.remove(0);
    let id = org.stacks[0];
    state.stacks().reconcile_one(org.id, id).await?;
    let locks = hold(&pool, &[hierarchy(), placement(org.id)]).await?;
    let stream = hold_stream(&pool, id).await?;
    let stacks = state.stacks();
    let turn = stacks.reconcile_one(org.id, id);
    tokio::time::timeout(Wait::from_secs(5), turn).await??;
    drop((locks, stream));
    assert_eq!(status(&pool, org.id, id).await?, Status::Ready);
    assert_eq!(health_changes(&pool, id).await?, 0);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn a_turn_that_may_act_waits_for_the_locks_and_decides_again_under_them(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    let state = state(pool.clone()).await?;
    let org = fleet(&state, 1, 1, 3).await?.orgs.remove(0);
    let id = org.stacks[0];
    state.stacks().reconcile_one(org.id, id).await?;
    let (producer, _) = member(&pool, id, "producer").await?;
    set_ready(&pool, producer, false).await?;
    let locks = hold(&pool, &[hierarchy()]).await?;
    let stacks = state.stacks();
    let turn = tokio::spawn(async move { stacks.reconcile_one(org.id, id).await });
    until_blocked(&pool).await?;
    set_ready(&pool, producer, true).await?;
    drop(locks);
    turn.await??;
    assert_eq!(health_changes(&pool, id).await?, 0);
    assert_eq!(status(&pool, org.id, id).await?, Status::Ready);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn a_dependency_going_unready_degrades_the_stack_and_closes_its_dependents_gate(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    let state = state(pool.clone()).await?;
    let org = fleet(&state, 1, 1, 3).await?.orgs.remove(0);
    let id = org.stacks[0];
    state.stacks().reconcile_one(org.id, id).await?;
    assert!(member(&pool, id, "consumer").await?.1);
    let (producer, _) = member(&pool, id, "producer").await?;
    set_ready(&pool, producer, false).await?;
    state.stacks().reconcile_one(org.id, id).await?;
    state.stacks().reconcile_one(org.id, id).await?;
    assert_eq!(status(&pool, org.id, id).await?, Status::Degraded);
    assert!(!member(&pool, id, "consumer").await?.1);
    assert_eq!(health_changes(&pool, id).await?, 1);
    Ok(())
}
