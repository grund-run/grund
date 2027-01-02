use std::sync::atomic::{AtomicUsize, Ordering};

const DB: &str = "dbid=(SELECT oid FROM pg_database WHERE datname=current_database())";

pub async fn reset(pool: &sqlx::PgPool) -> anyhow::Result<()> {
    sqlx::query("SELECT pg_stat_statements_reset()")
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn waiting(
    pool: &sqlx::PgPool,
    window: std::time::Duration,
    samples: &AtomicUsize,
    waits: &AtomicUsize,
) -> anyhow::Result<()> {
    let started = tokio::time::Instant::now();
    while started.elapsed() < window {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted",
        )
        .fetch_one(pool)
        .await?;
        samples.fetch_add(1, Ordering::Relaxed);
        waits.fetch_add(usize::try_from(waiting)?, Ordering::Relaxed);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    Ok(())
}

pub struct Report {
    minutes: f64,
    locks: f64,
    lock_ms: f64,
    lock_max_ms: f64,
    statements: f64,
    db_ms: f64,
}

impl Report {
    pub async fn read(pool: &sqlx::PgPool, window: std::time::Duration) -> anyhow::Result<Self> {
        let (locks, lock_ms, lock_max_ms, statements, db_ms): (f64, f64, f64, f64, f64) =
            sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "SELECT COALESCE(sum(calls) FILTER (WHERE query ILIKE '%advisory%lock%'),0)::float8, \
                   COALESCE(sum(total_exec_time) FILTER (WHERE query ILIKE '%advisory%lock%'),0)::float8, \
                   COALESCE(max(max_exec_time) FILTER (WHERE query ILIKE '%advisory%lock%'),0)::float8, \
                   COALESCE(sum(calls) FILTER (WHERE query NOT ILIKE '%pg_locks%'),0)::float8, \
                   COALESCE(sum(total_exec_time) FILTER (WHERE query NOT ILIKE '%pg_locks%'),0)::float8 \
                 FROM pg_stat_statements WHERE {DB}"
            )))
            .fetch_one(pool)
            .await?;
        Ok(Self {
            minutes: window.as_secs_f64() / 60.0,
            locks,
            lock_ms,
            lock_max_ms,
            statements,
            db_ms,
        })
    }

    pub fn print(&self, turns: usize, samples: usize, waits: usize) {
        let turns = turns.max(1) as f64;
        println!(
            "coordinator_bench turns/min {:.0}; advisory locks/min {:.0}, {:.2} ms in them/min \
             (mean {:.3} ms, max {:.1} ms); waiting-lock samples {waits}/{samples}; \
             statements/turn {:.1}; DB time/turn {:.3} ms",
            turns / self.minutes,
            self.locks / self.minutes,
            self.lock_ms / self.minutes,
            self.lock_ms / self.locks.max(1.0),
            self.lock_max_ms,
            self.statements / turns,
            self.db_ms / turns,
        );
    }
}
