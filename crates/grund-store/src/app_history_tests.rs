use grund_domain::app::App;
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    app_history_fixture::{deploy, grown, unbound_snapshot},
    eventing::Log,
};

async fn snapshot(pool: &PgPool, app: Uuid) -> anyhow::Result<(i64, i32)> {
    Ok(sqlx::query_as(
        "SELECT version, jsonb_array_length(state->'releases') FROM mire_snapshots \
         WHERE tenant='grund' AND stream_id=$1",
    )
    .bind(format!("grund-app-{app}"))
    .fetch_one(pool)
    .await?)
}

async fn cold(pool: &PgPool, app: Uuid) -> anyhow::Result<App> {
    let log = Log::new(pool.clone());
    Ok(log
        .load_snapshotted::<App>(&app.to_string())
        .await?
        .expect("app")
        .state)
}

#[sqlx::test(migrations = "./migrations")]
async fn the_release_list_keeps_every_release_the_state_drops(pool: PgPool) -> anyhow::Result<()> {
    let (_, _, app) = grown(&pool, 40).await?;
    let listed = crate::apps::releases(&pool, app, 100).await?;
    assert_eq!(listed.len(), 40);
    assert_eq!(listed.last().map(|r| r.number), Some(1));
    let state = cold(&pool, app).await?;
    let kept: Vec<u32> = state.releases.iter().map(|r| r.number).collect();
    assert_eq!(kept, [39, 40]);
    assert!(state.has_released(1) && !state.has_released(41));
    let (_, stored) = snapshot(&pool, app).await?;
    assert_eq!(stored, 2, "Mire's snapshot holds the bounded state");
    Ok(())
}

#[sqlx::test(migrations = "./migrations")]
async fn a_snapshot_from_before_retention_loads_bounded_until_the_next_replaces_it(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (log, _, app) = grown(&pool, 30).await?;
    let folded = cold(&pool, app).await?;
    unbound_snapshot(&pool, app).await?;
    let (version, stored) = snapshot(&pool, app).await?;
    assert_eq!(stored, 30);
    assert_eq!(cold(&pool, app).await?, folded);
    assert_eq!(cold(&pool, app).await?, folded, "decoding is idempotent");

    deploy(&log, app, (31, 40), 10).await?;
    let (next, stored) = snapshot(&pool, app).await?;
    assert!(next > version);
    assert_eq!(stored, 2, "the next snapshot is bounded");
    Ok(())
}
