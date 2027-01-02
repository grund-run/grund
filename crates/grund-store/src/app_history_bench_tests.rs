use std::time::{Duration, Instant};

use grund_domain::app::App;
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    app_history_fixture::{deploy, grown, unbound_snapshot},
    eventing::Log,
};

const LOADS: u32 = 30;

async fn stored(pool: &PgPool, app: Uuid) -> anyhow::Result<(i64, i64, i64, i32, i64)> {
    Ok(sqlx::query_as(
        "SELECT s.version, pg_column_size(s.state)::bigint, octet_length(s.state::text)::bigint, \
           jsonb_array_length(s.state->'releases'), \
           (SELECT version FROM mire_streams WHERE tenant='grund' AND stream_id=s.stream_id) \
         FROM mire_snapshots s WHERE s.tenant='grund' AND s.stream_id=$1",
    )
    .bind(format!("grund-app-{app}"))
    .fetch_one(pool)
    .await?)
}

async fn cold_load(pool: &PgPool, app: Uuid, warm: Uuid) -> anyhow::Result<(Duration, App)> {
    let log = Log::new(pool.clone());
    log.load_snapshotted::<App>(&warm.to_string()).await?;
    let started = Instant::now();
    let loaded = log.load_snapshotted::<App>(&app.to_string()).await?;
    Ok((started.elapsed(), loaded.expect("grown app").state))
}

async fn measure(pool: &PgPool, (app, warm): (Uuid, Uuid), case: &str) -> anyhow::Result<()> {
    let (snapshot, bytes, text, kept, head) = stored(pool, app).await?;
    let mut total = Duration::ZERO;
    let mut state = App::default();
    for _ in 0..LOADS {
        let (took, loaded) = cold_load(pool, app, warm).await?;
        total += took;
        state = loaded;
    }
    println!(
        "app-bench {case}: head=v{head} snapshot=v{snapshot} stored={bytes} B \
         (text {text} B, {kept} releases) decoded={} B ({} releases) cold_load_mean={:.2?}",
        serde_json::to_vec(&state)?.len(),
        state.releases.len(),
        total / LOADS,
    );
    Ok(())
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "measurement, run by hand"]
async fn an_app_deployed_many_times(pool: PgPool) -> anyhow::Result<()> {
    let releases = std::env::var("APP_RELEASES").map_or(Ok(300), |n| n.parse())?;
    let (log, _, app) = grown(&pool, releases).await?;
    let (_, _, warm) = grown(&pool, 1).await?;
    measure(
        &pool,
        (app, warm),
        &format!("{releases} releases, snapshot at head"),
    )
    .await?;
    deploy(&log, app, (releases + 1, releases + 9), 1).await?;
    measure(
        &pool,
        (app, warm),
        &format!("{} releases, snapshot behind", releases + 9),
    )
    .await?;
    unbound_snapshot(&pool, app).await?;
    measure(
        &pool,
        (app, warm),
        "the same, snapshot written before retention",
    )
    .await
}
