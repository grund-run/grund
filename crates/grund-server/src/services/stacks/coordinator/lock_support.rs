use sqlx::{PgPool, Postgres, Transaction};

use super::*;

pub struct Held(#[allow(dead_code)] Transaction<'static, Postgres>);

pub async fn hold(pool: &PgPool, keys: &[String]) -> anyhow::Result<Held> {
    let mut tx = pool.begin().await?;
    for key in keys {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(key)
            .execute(&mut *tx)
            .await?;
    }
    Ok(Held(tx))
}

pub fn hierarchy() -> String {
    "grund-domain-hierarchy-policy".into()
}

pub fn placement(org: Uuid) -> String {
    format!("grund-apps-placement:{org}")
}

pub async fn hold_stream(pool: &PgPool, id: Uuid) -> anyhow::Result<Held> {
    let mut tx = pool.begin().await?;
    let stream: String =
        sqlx::query_scalar("SELECT stream_id FROM mire_streams WHERE stream_id LIKE '%' || $1")
            .bind(id.to_string())
            .fetch_one(&mut *tx)
            .await?;
    grund_store::eventing::lock_stream(&mut tx, &stream).await?;
    Ok(Held(tx))
}

pub async fn until_blocked(pool: &PgPool) -> anyhow::Result<()> {
    for _ in 0..200 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted",
        )
        .fetch_one(pool)
        .await?;
        if waiting > 0 {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    anyhow::bail!("no turn waited for a lock")
}

pub async fn health_changes(pool: &PgPool, id: Uuid) -> anyhow::Result<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM mire_events WHERE stream_id LIKE '%' || $1 \
         AND data->>'type' = 'health_changed'",
    )
    .bind(id.to_string())
    .fetch_one(pool)
    .await?)
}

pub async fn member(pool: &PgPool, id: Uuid, service: &str) -> anyhow::Result<(Uuid, bool)> {
    Ok(sqlx::query_as(
        "SELECT app_id, enabled FROM grund_stack_members WHERE stack_id=$1 AND service=$2",
    )
    .bind(id)
    .bind(service)
    .fetch_one(pool)
    .await?)
}

pub async fn set_ready(pool: &PgPool, app: Uuid, ready: bool) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE grund_replica_status SET ready=$2 \
         WHERE replica_id IN (SELECT replica_id FROM grund_replicas WHERE app_id=$1)",
    )
    .bind(app)
    .bind(ready)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn status(pool: &PgPool, org: Uuid, id: Uuid) -> anyhow::Result<Status> {
    let row = store::get(pool, org, id).await?.context("stack row")?;
    Ok(row.state.0.status)
}
