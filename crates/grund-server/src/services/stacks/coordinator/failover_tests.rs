use std::time::Duration as Wait;

use super::fixtures::fleet;
use super::lock_support::*;
use super::test_state::{replica, state};
use super::*;

const TTL: f64 = 3.0;

fn leases() -> Leases {
    Leases {
        holder: Uuid::now_v7(),
        ttl: TTL,
        renew_within: 1.0,
    }
}

#[sqlx::test(migrations = false)]
async fn a_replica_dying_mid_turn_is_replaced_within_the_lease_and_nothing_is_applied_twice(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    let (a, b) = (state(pool.clone()).await?, replica(&pool).await?);
    let org = fleet(&a, 2, 2, 3).await?.orgs.remove(0);
    let (la, lb) = (leases(), leases());
    assert_eq!(a.stacks().pass(la).await?, 4);
    assert_eq!(b.stacks().pass(lb).await?, 0, "one owner per organisation");
    let id = org.stacks[0];
    let (producer, _) = member(&pool, id, "producer").await?;
    set_ready(&pool, producer, false).await?;
    let locks = hold(&pool, &[placement(org.id)]).await?;
    let owner = a.clone();
    let turn = tokio::spawn(async move { owner.stacks().pass(la).await });
    until_blocked(&pool).await?;
    turn.abort();
    let died = tokio::time::Instant::now();
    assert!(turn.await.is_err_and(|error| error.is_cancelled()));
    drop(locks);
    let mut taken = 0;
    while taken == 0 {
        assert!(
            died.elapsed() < Wait::from_secs_f64(TTL + 2.0),
            "no takeover"
        );
        tokio::time::sleep(Wait::from_millis(200)).await;
        taken = b.stacks().pass(lb).await?;
    }
    assert_eq!(taken, 4, "the survivor coordinates every organisation");
    b.stacks().pass(lb).await?;
    assert_eq!(status(&pool, org.id, id).await?, Status::Degraded);
    assert_eq!(health_changes(&pool, id).await?, 1);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn an_owner_that_lost_its_lease_while_waiting_for_the_locks_does_not_act(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    let (a, b) = (state(pool.clone()).await?, replica(&pool).await?);
    let org = fleet(&a, 1, 1, 3).await?.orgs.remove(0);
    let (la, lb) = (leases(), leases());
    assert_eq!(a.stacks().pass(la).await?, 1);
    let id = org.stacks[0];
    let (producer, _) = member(&pool, id, "producer").await?;
    set_ready(&pool, producer, false).await?;
    let (woke_a, woke_b) = (a.wakes.subscribe(), b.wakes.subscribe());
    let locks = hold(&pool, &[placement(org.id)]).await?;
    let stale = a.clone();
    let stale = tokio::spawn(async move { stale.stacks().pass(la).await });
    until_blocked(&pool).await?;
    tokio::time::sleep(Wait::from_secs_f64(TTL + 0.5)).await;
    let taker = b.clone();
    let taker = tokio::spawn(async move { taker.stacks().pass(lb).await });
    tokio::time::sleep(Wait::from_millis(500)).await;
    let held: Uuid =
        sqlx::query_scalar("SELECT holder FROM grund_coordinator_leases WHERE organisation_id=$1")
            .bind(org.id)
            .fetch_one(&pool)
            .await?;
    assert_eq!(
        held, lb.holder,
        "the lease moved while the old owner waited"
    );
    drop(locks);
    stale.await??;
    assert_eq!(taker.await??, 1);
    assert!(!woke_a.has_changed()?, "the old owner recorded nothing");
    assert!(woke_b.has_changed()?, "the new owner acted");
    assert_eq!(health_changes(&pool, id).await?, 1);
    assert_eq!(status(&pool, org.id, id).await?, Status::Degraded);
    assert_eq!(a.stacks().pass(la).await?, 0, "the old owner stays out");
    Ok(())
}
