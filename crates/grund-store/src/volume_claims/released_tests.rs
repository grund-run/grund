use super::*;
use crate::volumes::{app_volumes, apply_volume, by_name};
use chrono::Utc;
use grund_domain::volume::Unclaim;

fn requested(org: Uuid, app: Uuid, at: chrono::DateTime<Utc>) -> VolumeEvent {
    VolumeEvent::Requested {
        organisation_id: org,
        app_id: app,
        name: "data".into(),
        path: "/data".into(),
        source: None,
        backup: false,
        size_gib: None,
        requested_at: at,
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn a_released_volume_is_no_longer_its_apps_mount(pool: sqlx::PgPool) -> anyhow::Result<()> {
    let (org, app, old, new) = (
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
    );
    let mut conn = pool.acquire().await?;
    let later = Utc::now() + chrono::Duration::minutes(1);
    apply_volume(old, 1, &requested(org, app, later), &mut conn).await?;
    assert_eq!(app_volumes(&mut *conn, org, app).await?.len(), 1);
    let released = VolumeEvent::Unclaimed {
        reason: Unclaim::Detached,
        unclaimed_at: Utc::now(),
    };
    apply_volume(old, 2, &released, &mut conn).await?;
    assert!(app_volumes(&mut *conn, org, app).await?.is_empty());
    apply_volume(new, 1, &requested(org, app, Utc::now()), &mut conn).await?;
    let mounts = app_volumes(&mut *conn, org, app).await?;
    assert_eq!(
        mounts.iter().map(|v| v.volume_id).collect::<Vec<_>>(),
        [new]
    );
    let mounted = by_name(&mut *conn, org, app, "data")
        .await?
        .expect("mounted");
    assert_eq!(
        (mounted.volume_id, mounted.claim_state.as_str()),
        (new, "claimed")
    );
    Ok(())
}
