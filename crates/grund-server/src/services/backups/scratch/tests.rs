use std::time::Duration;

use uuid::Uuid;

use super::{ScratchError, ScratchRequest};
use crate::services::{BackupsState, backups::tests::state};

mod cleanup;
mod expiry;
mod expiry_stack;
mod fixture;
mod naming;
mod refusals;

use fixture::{source, untouched};

fn request(stack: &str) -> ScratchRequest {
    ScratchRequest {
        source: "shop-db-data".into(),
        snapshot: None,
        name: Some("shop-db-copy".into()),
        stack: stack.into(),
        ttl: Duration::ZERO,
    }
}

#[sqlx::test(migrations = false)]
async fn a_copy_restores_the_newest_point_for_a_day_and_leaves_the_source_alone(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    let state = state(pool).await?;
    let s = source(&state).await?;
    let before = untouched(&state, &s).await?;
    let actor = Uuid::now_v7();
    let backups = state.backups();
    let copy = backups
        .restore_scratch((actor, s.org), request("rehearsal"), ("k-1", &[1; 32]))
        .await?;
    assert_eq!(
        (
            copy.copy_name.as_str(),
            copy.source_volume_id,
            copy.snapshot_id.as_str()
        ),
        ("shop-db-copy", s.volume, s.snapshot.as_str())
    );
    assert_eq!(
        (copy.status.as_str(), copy.machine_id),
        ("requested", Some(s.machine))
    );
    assert_eq!(copy.restore_status.as_deref(), Some("pending"));
    let lifetime = copy.expires_at - copy.leased_at;
    assert!((lifetime - chrono::Duration::hours(24)).num_seconds().abs() < 5);
    let again = backups
        .restore_scratch((actor, s.org), request("rehearsal"), ("k-1", &[1; 32]))
        .await?;
    assert_eq!(
        again.volume_id, copy.volume_id,
        "a retried key answers the same copy"
    );
    assert!(matches!(
        backups
            .restore_scratch((actor, s.org), request("rehearsal"), ("k-1", &[2; 32]))
            .await,
        Err(ScratchError::Conflict)
    ));
    let (copies, audit) = backups.scratch_copies(s.org).await?;
    assert_eq!(copies, vec![copy]);
    assert_eq!(
        audit
            .iter()
            .map(|e| (e.action.as_str(), e.actor))
            .collect::<Vec<_>>(),
        vec![("restore", Some(actor))]
    );
    assert_eq!(
        untouched(&state, &s).await?,
        before,
        "the source never changes"
    );
    Ok(())
}
