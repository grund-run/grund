use chrono::{Duration, Utc};
use grund_domain::volume::{Claim, Lease, Unclaim, VolumeCommand};
use grund_store::{volume_copies, work::Work};
use uuid::Uuid;

use super::expiry::{ended, row};
use crate::services::{
    BackupsState,
    backups::{
        scratch::expiry::Step,
        tests::{recovery, state},
    },
};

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
    let waiting = volume_copies::one(&state.pool, r.org, volume_copies::Key::Volume(copy))
        .await?
        .expect("the copy is still leased");
    let again = state.backups().expire(&waiting).await;
    assert!(
        matches!(again, Ok(Step::Waiting)),
        "a later pass waits for the deletion instead of reusing its key: {again:?}"
    );
    Ok(())
}
