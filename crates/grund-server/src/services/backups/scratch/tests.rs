use std::time::Duration;

use grund_store::volume_copies;
use uuid::Uuid;

use super::{ScratchError, ScratchRequest};
use crate::services::{BackupsState, backups::tests::state};

mod cleanup;
mod expiry;
mod fixture;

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

#[sqlx::test(migrations = false)]
async fn a_copy_is_refused_a_taken_stack_or_name_a_bad_lifetime_and_a_missing_point(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    let state = state(pool).await?;
    let s = source(&state).await?;
    let backups = state.backups();
    let actor = (Uuid::now_v7(), s.org);
    let mut work = grund_store::work::Work::begin(&state.events, Uuid::now_v7(), "test").await?;
    let create = grund_domain::stack::Command::Create {
        organisation_id: s.org,
        name: "production".into(),
    };
    work.stack(Uuid::now_v7(), create).await?;
    work.commit().await?;
    let refusals = [
        (request("production"), "already exists"),
        (
            ScratchRequest {
                name: Some("shop-db-data".into()),
                ..request("rehearsal")
            },
            "already exists",
        ),
        (
            ScratchRequest {
                ttl: Duration::from_secs(30),
                ..request("rehearsal")
            },
            "between 1 minute",
        ),
        (
            ScratchRequest {
                ttl: Duration::from_secs(8 * 86400),
                ..request("rehearsal")
            },
            "between 1 minute",
        ),
        (
            ScratchRequest {
                snapshot: Some("b".repeat(64)),
                ..request("rehearsal")
            },
            "no such verified",
        ),
        (
            ScratchRequest {
                source: "nothing".into(),
                ..request("rehearsal")
            },
            "no volume named",
        ),
        (request("Not-A-Stack"), "stack name"),
    ];
    for (n, (refused, says)) in refusals.into_iter().enumerate() {
        let key = format!("refused-{n}");
        let answer = backups
            .restore_scratch(actor, refused, (&key, &[3; 32]))
            .await;
        let message = answer.expect_err("refused").to_string();
        assert!(message.contains(says), "{says}: {message}");
    }
    assert!(
        volume_copies::find(&state.pool, s.org, volume_copies::Key::All)
            .await?
            .is_empty()
    );
    Ok(())
}
