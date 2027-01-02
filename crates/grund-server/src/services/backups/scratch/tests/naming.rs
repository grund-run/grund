use uuid::Uuid;

use super::{fixture::source, request};
use crate::services::{BackupsState, backups::tests::state};

#[sqlx::test(migrations = false)]
async fn a_source_is_named_by_its_volume_name_or_as_app_slash_mount(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    let state = state(pool).await?;
    let s = source(&state).await?;
    let backups = state.backups();
    let actor = (Uuid::now_v7(), s.org);
    let settings = sqlx::types::Json(grund_config::app::spec::AppSettings::default());
    sqlx::query("INSERT INTO grund_apps (app_id,organisation_id,name,settings,created_by,created_at,stream_version) VALUES ($1,$2,'prod-db-93f4',$3,$4,clock_timestamp(),1)")
        .bind(s.volume).bind(s.org).bind(settings).bind(Uuid::nil()).execute(&state.pool).await?;
    sqlx::query(
        "UPDATE grund_volumes SET claim_state = 'released', name = 'data' WHERE volume_id = $1",
    )
    .bind(s.volume)
    .execute(&state.pool)
    .await?;

    let unknown = super::ScratchRequest {
        source: "prod-db-93f4/logs".into(),
        ..request("rehearsal")
    };
    let message = backups
        .restore_scratch(actor, unknown, ("unknown", &[7; 32]))
        .await
        .expect_err("no such mount")
        .to_string();
    assert!(
        message.contains("by its volume name (NAME in grund volume list), or as APP/MOUNT"),
        "{message}"
    );

    let by_mount = super::ScratchRequest {
        source: "prod-db-93f4/data".into(),
        name: None,
        ..request("rehearsal")
    };
    let copy = backups
        .restore_scratch(actor, by_mount, ("mount", &[8; 32]))
        .await?;
    assert_eq!(copy.source_volume_id, s.volume);
    assert!(
        copy.copy_name.starts_with("shop-db-data-copy-"),
        "named after the source's volume name: {}",
        copy.copy_name
    );
    Ok(())
}
