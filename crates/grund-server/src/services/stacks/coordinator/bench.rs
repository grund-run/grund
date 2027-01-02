use std::sync::atomic::{AtomicUsize, Ordering};

use super::bench_report::{Report, reset, waiting};
use super::fixtures::{Fleet, fleet};
use super::lock_support::{member, set_ready};
use super::test_state::{replica, state};
use super::*;

const ORGS: usize = 4;
const STACKS: usize = 10;
const REVISIONS: u32 = 20;
const CHURN: std::time::Duration = std::time::Duration::from_secs(10);
const WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

async fn pass(state: &State, holder: Uuid) -> anyhow::Result<usize> {
    let leases = Leases {
        holder,
        ttl: LEASE_SECONDS,
        renew_within: 90.0,
    };
    Ok(state.stacks().pass(leases).await?)
}

async fn run(state: State, turns: &AtomicUsize) -> anyhow::Result<()> {
    let holder = Uuid::now_v7();
    let started = tokio::time::Instant::now();
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
    while started.elapsed() < WINDOW {
        tick.tick().await;
        turns.fetch_add(pass(&state, holder).await?, Ordering::Relaxed);
    }
    Ok(())
}

async fn churn(pool: &sqlx::PgPool, fleet: &Fleet) -> anyhow::Result<()> {
    let started = tokio::time::Instant::now();
    let mut ready = false;
    while started.elapsed() + CHURN < WINDOW {
        tokio::time::sleep(CHURN).await;
        for org in &fleet.orgs {
            let (producer, _) = member(pool, org.stacks[0], "producer").await?;
            set_ready(pool, producer, ready).await?;
        }
        ready = !ready;
    }
    Ok(())
}

#[sqlx::test(migrations = false)]
#[ignore = "measurement; needs pg_stat_statements preloaded"]
async fn coordinator_bench(pool: sqlx::PgPool) -> anyhow::Result<()> {
    sqlx::query("CREATE EXTENSION IF NOT EXISTS pg_stat_statements")
        .execute(&pool)
        .await?;
    let first = state(pool.clone()).await?;
    let second = replica(&pool).await?;
    let fleet = fleet(&first, ORGS, STACKS, REVISIONS).await?;
    pass(&first, Uuid::now_v7()).await?;
    pass(&second, Uuid::now_v7()).await?;
    sqlx::query("DELETE FROM grund_coordinator_leases")
        .execute(&pool)
        .await?;
    reset(&pool).await?;
    let turns = AtomicUsize::new(0);
    let (samples, waits) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let sampler = waiting(&pool, WINDOW, &samples, &waits);
    let churn = churn(&pool, &fleet);
    let (a, b, s, c) = tokio::join!(run(first, &turns), run(second, &turns), sampler, churn);
    a?;
    b?;
    s?;
    c?;
    let report = Report::read(&pool, WINDOW).await?;
    report.print(
        turns.load(Ordering::Relaxed),
        samples.load(Ordering::Relaxed),
        waits.load(Ordering::Relaxed),
    );
    Ok(())
}
