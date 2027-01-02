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

async fn presence(
    state: &crate::state::State,
    machine: Uuid,
    agent: serde_json::Value,
) -> anyhow::Result<()> {
    sqlx::query("UPDATE grund_machine_presence SET agent_version = '0.1.0', capabilities = $2 WHERE machine_id = $1")
        .bind(machine)
        .bind(sqlx::types::Json(agent))
        .execute(&state.pool)
        .await?;
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn a_copy_is_refused_an_old_agent_and_a_disk_that_cannot_hold_it(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    let state = state(pool).await?;
    let s = source(&state).await?;
    let backups = state.backups();
    let actor = (Uuid::now_v7(), s.org);
    let old = serde_json::json!({"volumes": true, "usage": {"agent_revision": "ee6e5c1"}});
    presence(&state, s.machine, old).await?;
    let answer = backups
        .restore_scratch(actor, request("rehearsal"), ("old", &[4; 32]))
        .await;
    let message = answer.expect_err("an old agent").to_string();
    assert!(
        message.contains("grund agent 0.1.0 (ee6e5c1), which cannot hold scratch copies"),
        "{message}"
    );

    sqlx::query("UPDATE grund_volumes SET measured_bytes = 8 * 1024 * 1024 * 1024::bigint, measured_at = clock_timestamp() WHERE volume_id = $1")
        .bind(s.volume)
        .execute(&state.pool)
        .await?;
    let gib = 1u64 << 30;
    let full = serde_json::json!({"volumes": true, "volume_copies": true,
        "usage": {"disk_total_bytes": 100 * gib, "disk_used_bytes": 95 * gib}});
    presence(&state, s.machine, full).await?;
    let answer = backups
        .restore_scratch(actor, request("rehearsal"), ("full", &[5; 32]))
        .await;
    let message = answer.expect_err("a full disk").to_string();
    assert!(
        message.contains("needs about 9.8 GiB") && message.contains("has 5.0 GiB free"),
        "{message}"
    );

    let roomy = serde_json::json!({"volumes": true, "volume_copies": true,
        "usage": {"disk_total_bytes": 100 * gib, "disk_used_bytes": 50 * gib}});
    presence(&state, s.machine, roomy).await?;
    backups
        .restore_scratch(actor, request("rehearsal"), ("roomy", &[6; 32]))
        .await?;
    assert_eq!(
        volume_copies::find(&state.pool, s.org, volume_copies::Key::All)
            .await?
            .len(),
        1
    );
    Ok(())
}
