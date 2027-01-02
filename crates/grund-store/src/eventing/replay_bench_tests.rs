use std::time::{Duration, Instant};

use grund_domain::stack::{Command, Status};
use sqlx::PgPool;
use uuid::Uuid;

use super::replay_bench_shape::{REVISIONS, grow, unbound_snapshot};
use crate::{stacks::tests::fixture, work::Work};

const TURNS: usize = 200;
const MOVED: usize = 30;

async fn turn(events: &super::Log, org: Uuid, id: Uuid, app: Uuid) -> anyhow::Result<()> {
    let mut work = Work::begin(events, Uuid::now_v7(), "bench").await?;
    crate::domains::lock_hierarchy_policy(&mut **work.sql()).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(format!("grund-apps-placement:{org}"))
        .execute(&mut **work.sql())
        .await?;
    work.allow_stack(id);
    let stack = work.load_stack(id).await?;
    assert!(stack.exists);
    work.load_app(app).await?;
    work.load_app(app).await?;
    work.commit().await?;
    Ok(())
}

async fn db_time(pool: &PgPool) -> anyhow::Result<(f64, i64)> {
    Ok(sqlx::query_as(
        "SELECT coalesce(sum(total_exec_time),0)::float8, coalesce(sum(calls),0)::bigint \
         FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database())",
    )
    .fetch_one(pool)
    .await?)
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "measurement, run by hand"]
async fn coordinator_turns_on_a_prod_shaped_stack(pool: PgPool) -> anyhow::Result<()> {
    let (events, org, id, first, operation) = fixture(&pool).await?;
    let app = first.services["web"].app_id;
    let last = grow(&events, id, &first, operation).await?;
    let (snapshot, bytes, head) = unbound_snapshot(&pool, id).await?;
    sqlx::query("CREATE EXTENSION IF NOT EXISTS pg_stat_statements")
        .execute(&pool)
        .await?;
    turn(&events, org, id, app).await?;
    sqlx::query("SELECT pg_stat_statements_reset()")
        .execute(&pool)
        .await?;
    let mut times: Vec<Duration> = Vec::with_capacity(TURNS);
    for _ in 0..TURNS {
        let started = Instant::now();
        turn(&events, org, id, app).await?;
        times.push(started.elapsed());
    }
    let (db_ms, calls) = db_time(&pool).await?;
    let top: Vec<(String, i64, f64)> = sqlx::query_as(
        "SELECT left(regexp_replace(query,'\\s+',' ','g'),60), calls, total_exec_time FROM pg_stat_statements \
         WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database()) \
         ORDER BY total_exec_time DESC LIMIT 3",
    )
    .fetch_all(&pool)
    .await?;
    for (query, calls, ms) in top {
        println!("replay-bench top {ms:.0}ms {calls} calls: {query}");
    }
    times.sort();
    let mean = times.iter().sum::<Duration>() / TURNS as u32;
    println!(
        "replay-bench head=v{head} snapshot=v{snapshot} ({bytes} B stored) turns={TURNS} \
         mean={mean:.2?} p50={:.2?} p95={:.2?} db_total={db_ms:.0}ms db_per_turn={:.2}ms calls={calls}",
        times[TURNS / 2],
        times[TURNS * 95 / 100],
        db_ms / TURNS as f64,
    );
    moved_turns(&pool, &events, (org, id, app), last).await
}

async fn moved_turns(
    pool: &PgPool,
    events: &super::Log,
    (org, id, app): (Uuid, Uuid, Uuid),
    last: Uuid,
) -> anyhow::Result<()> {
    let writer = super::Log::new(pool.clone());
    let mut work = Work::begin(&writer, Uuid::now_v7(), "bench").await?;
    let done = Command::Complete {
        operation_id: last,
        applied_revision: REVISIONS,
        status: Status::Ready,
        purge_after: None,
        failure: None,
    };
    work.stack(id, done).await?;
    work.commit().await?;
    let mut total = Duration::ZERO;
    for n in 0..MOVED {
        let status = if n % 2 == 0 {
            Status::Degraded
        } else {
            Status::Ready
        };
        let mut work = Work::begin(&writer, Uuid::now_v7(), "bench").await?;
        work.stack(id, Command::Health { status }).await?;
        work.commit().await?;
        let started = Instant::now();
        turn(events, org, id, app).await?;
        total += started.elapsed();
    }
    println!(
        "replay-bench moved turns={MOVED} mean={:.2?}",
        total / MOVED as u32
    );
    Ok(())
}
