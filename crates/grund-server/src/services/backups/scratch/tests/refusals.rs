use std::time::Duration;

use grund_store::volume_copies;
use uuid::Uuid;

use super::{ScratchRequest, fixture::source, request};
use crate::services::{BackupsState, backups::tests::state};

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
