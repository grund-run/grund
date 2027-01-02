use chrono::{Duration, Utc};
use grund_domain::volume::{Claim, Lease, Unclaim, VolumeCommand};
use grund_store::{volume_copies, volumes::VolumeRow, work::Work};
use uuid::Uuid;

use super::{fixture::source, request, untouched};
use crate::{
    services::{
        BackupsState,
        backups::tests::{recovery, state},
    },
    state::State,
};

async fn ended(state: &State, volume: Uuid) -> anyhow::Result<()> {
    sqlx::query("UPDATE grund_volume_copies SET expires_at = clock_timestamp() - interval '1 second' WHERE volume_id = $1")
        .bind(volume)
        .execute(&state.pool)
        .await?;
    Ok(())
}

async fn row(state: &State, volume: Uuid) -> anyhow::Result<VolumeRow> {
    let row = sqlx::query_as("SELECT organisation_id, app_id, volume_id, name, path, source, size_gib, backup, machine_id, slot, detachment_pending, status, lost_host_id, lost_host_name, lost_at, lost_snapshot_id, empty_replacement_accepted, measured_bytes, measured_at, created_at, deleted_at, purge_after, stream_version, custody_app_id, volume_name, reclaim, claim_state, stack_id, service FROM grund_volumes WHERE volume_id = $1")
        .bind(volume)
        .fetch_one(&state.pool)
        .await?;
    Ok(row)
}

#[sqlx::test(migrations = false)]
async fn a_verified_copy_is_available_then_erased_when_its_lease_ends(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    let state = state(pool).await?;
    let s = source(&state).await?;
    let before = untouched(&state, &s).await?;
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
    let placed = row(&state, copy.volume_id).await?;
    assert_eq!(
        (placed.status.as_str(), placed.claim_state.as_str()),
        ("available", "available")
    );
    assert_eq!(
        backups.expire_scratch_copies().await?,
        0,
        "a live lease is kept"
    );
    let renewed = backups
        .renew_scratch(
            (actor, s.org),
            "shop-db-copy",
            std::time::Duration::from_secs(3600),
        )
        .await?;
    assert!(
        renewed.expires_at < copy.expires_at,
        "a renewal may shorten the lease"
    );
    ended(&state, copy.volume_id).await?;
    assert_eq!(backups.expire_scratch_copies().await?, 1);
    let gone = row(&state, copy.volume_id).await?;
    assert_eq!(gone.status, "pending_deletion");
    assert!(
        gone.purge_after.is_some_and(|due| due <= Utc::now()),
        "erased at once"
    );
    assert!(
        volume_copies::find(&state.pool, s.org, volume_copies::Key::All)
            .await?
            .is_empty()
    );
    let (_, audit) = backups.scratch_copies(s.org).await?;
    let acts: Vec<_> = audit.iter().map(|e| (e.action.as_str(), e.actor)).collect();
    assert_eq!(
        acts,
        vec![
            ("expire", None),
            ("renew", Some(actor)),
            ("restore", Some(actor))
        ]
    );
    assert_eq!(
        untouched(&state, &s).await?,
        before,
        "the source never changes"
    );
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn a_running_restore_defers_expiry_and_a_discard_ends_a_pending_one_at_once(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    let state = state(pool).await?;
    let s = source(&state).await?;
    let backups = state.backups();
    let actor = Uuid::now_v7();
    let copy = backups
        .restore_scratch((actor, s.org), request("rehearsal"), ("k", &[1; 32]))
        .await?;
    sqlx::query("UPDATE grund_volume_backup_attempts SET status = 'leased', leased_until = clock_timestamp() + interval '1 hour' WHERE destination_volume_id = $1")
        .bind(copy.volume_id)
        .execute(&state.pool)
        .await?;
    ended(&state, copy.volume_id).await?;
    assert_eq!(
        backups.expire_scratch_copies().await?,
        0,
        "the restore is running"
    );
    assert_eq!(row(&state, copy.volume_id).await?.status, "requested");
    sqlx::query("UPDATE grund_volume_backup_attempts SET status = 'pending', leased_until = NULL WHERE destination_volume_id = $1")
        .bind(copy.volume_id)
        .execute(&state.pool)
        .await?;
    sqlx::query("UPDATE grund_volume_copies SET expires_at = clock_timestamp() + interval '1 hour' WHERE volume_id = $1")
        .bind(copy.volume_id)
        .execute(&state.pool)
        .await?;
    let discarded = backups
        .discard_scratch((actor, s.org), "shop-db-copy")
        .await?;
    assert_eq!(discarded.status, "pending_deletion");
    assert_eq!(copy.restore_status.as_deref(), Some("pending"));
    let attempt: String = sqlx::query_scalar(
        "SELECT status FROM grund_volume_backup_attempts WHERE destination_volume_id = $1",
    )
    .bind(copy.volume_id)
    .fetch_one(&state.pool)
    .await?;
    assert_eq!(attempt, "failed", "the unstarted restore is withdrawn");
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn an_ended_copy_claimed_by_its_scratch_stack_deletes_that_stack_first(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    let state = state(pool).await?;
    let r = recovery(&state).await?;
    let (copy, at) = (Uuid::now_v7(), Utc::now());
    let lease = Lease {
        source_volume_id: Uuid::now_v7(),
        snapshot_id: "a".repeat(64),
        stack: "storage".into(),
        expires_at: at + Duration::hours(1),
        actor: Uuid::now_v7(),
    };
    let claim = Claim {
        app_id: r.app,
        stack_id: Some(r.stack),
        service: Some("storage".into()),
        mount: "copy".into(),
        path: "/copy".into(),
    };
    let mut work = Work::begin(&state.events, Uuid::now_v7(), "test").await?;
    for command in [
        VolumeCommand::Request {
            organisation_id: r.org,
            app_id: copy,
            name: "copy".into(),
            path: "/data".into(),
            source: None,
            backup: false,
            size_gib: None,
            at,
        },
        VolumeCommand::Name {
            name: "storage-copy".into(),
            at,
        },
        VolumeCommand::Unclaim {
            reason: Unclaim::Detached,
            at,
        },
        VolumeCommand::Lease { lease, at },
        VolumeCommand::Claim { claim, at },
    ] {
        work.volume(copy, command).await?;
    }
    work.commit().await?;
    ended(&state, copy).await?;
    assert_eq!(state.backups().expire_scratch_copies().await?, 0);
    let mut work = Work::begin(&state.events, Uuid::now_v7(), "test").await?;
    let stack = work.load_stack(r.stack).await?;
    let operation = stack.operation.expect("the scratch stack is being deleted");
    assert_eq!(operation.kind, grund_domain::stack::Kind::Delete);
    assert!(
        !operation.delete_volumes,
        "its volumes follow their reclaim policy"
    );
    assert_eq!(
        row(&state, copy).await?.claim_state,
        "claimed",
        "the copy waits for the stack"
    );
    Ok(())
}
