use chrono::Utc;
use uuid::Uuid;

use super::{fixture::source, request};
use crate::{
    services::{BackupsState, VolumesState, backups::tests::state},
    state::State,
};

async fn cleanup_app(state: &State, copy: Uuid) -> anyhow::Result<Option<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT app_id FROM grund_volume_cleanup WHERE volume_id = $1 AND acknowledged_at IS NULL",
    )
    .bind(copy)
    .fetch_optional(&state.pool)
    .await?)
}

async fn generation(state: &State, machine: Uuid) -> anyhow::Result<i64> {
    Ok(sqlx::query_scalar("SELECT COALESCE(max(generation), 0)::bigint FROM grund_machine_documents WHERE machine_id = $1")
        .bind(machine)
        .fetch_one(&state.pool)
        .await?)
}

#[sqlx::test(migrations = false)]
async fn a_discarded_copy_that_was_never_mounted_is_erased_for_its_restores_owner(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    let state = state(pool).await?;
    let s = source(&state).await?;
    let backups = state.backups();
    let actor = Uuid::now_v7();
    let copy = backups
        .restore_scratch((actor, s.org), request("rehearsal"), ("k", &[1; 32]))
        .await?;
    sqlx::query("UPDATE grund_volume_backup_attempts SET status = 'completed', completed_at = clock_timestamp() WHERE destination_volume_id = $1")
        .bind(copy.volume_id)
        .execute(&state.pool)
        .await?;
    backups.place_restores().await?;
    backups
        .discard_scratch((actor, s.org), "shop-db-copy")
        .await?;
    let later = Utc::now() + chrono::Duration::minutes(1);
    assert_eq!(state.volumes().purge_due(later).await?, 1);
    assert_eq!(
        cleanup_app(&state, copy.volume_id).await?,
        Some(s.volume),
        "the source's app, which the agent recorded at the restore"
    );

    sqlx::query("UPDATE grund_volume_cleanup SET app_id = volume_id WHERE volume_id = $1")
        .bind(copy.volume_id)
        .execute(&state.pool)
        .await?;
    let before = generation(&state, s.machine).await?;
    backups.expire_scratch_copies().await?;
    assert_eq!(
        cleanup_app(&state, copy.volume_id).await?,
        Some(s.volume),
        "an erasure queued before the rule is renamed"
    );
    assert!(
        generation(&state, s.machine).await? > before,
        "the machine gets the renamed erasure"
    );
    let after = generation(&state, s.machine).await?;
    backups.expire_scratch_copies().await?;
    assert_eq!(generation(&state, s.machine).await?, after, "renamed once");
    Ok(())
}
