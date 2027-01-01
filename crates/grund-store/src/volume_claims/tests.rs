use super::*;
use crate::volumes::apply_volume;
use chrono::Utc;
use grund_domain::volume::{Claim, Reclaim, Unclaim};

#[sqlx::test(migrations = "./migrations")]
async fn a_volume_is_named_claimed_released_and_freed_in_its_projection(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    let (org, app, next, id) = (
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
    );
    let at = Utc::now();
    let mut conn = pool.acquire().await?;
    let events = [
        VolumeEvent::Requested {
            organisation_id: org,
            app_id: app,
            name: "data".into(),
            path: "/data".into(),
            source: None,
            backup: false,
            size_gib: None,
            requested_at: at,
        },
        VolumeEvent::Attached {
            machine_id: Uuid::now_v7(),
            path: "/data".into(),
            attached_at: at,
        },
        VolumeEvent::Named {
            name: "shop-db-data".into(),
            named_at: at,
        },
        VolumeEvent::ReclaimSet {
            reclaim: Reclaim::Delete,
            set_at: at,
        },
        VolumeEvent::Unclaimed {
            reason: Unclaim::ServiceRemoved,
            unclaimed_at: at,
        },
    ];
    for (version, event) in events.iter().enumerate() {
        apply_volume(id, version as i64 + 1, event, &mut conn).await?;
    }
    let row = by_volume_name(&mut *conn, org, "shop-db-data")
        .await?
        .expect("named");
    assert_eq!(
        (
            row.app_id,
            row.claim_state.as_str(),
            row.status.as_str(),
            row.reclaim.as_str()
        ),
        (app, "released", "available", "delete")
    );
    let claim = Claim {
        app_id: next,
        stack_id: Some(Uuid::now_v7()),
        service: Some("db".into()),
        mount: "pgdata".into(),
        path: "/var/lib/postgresql".into(),
    };
    apply_volume(
        id,
        6,
        &VolumeEvent::Claimed {
            claim,
            claimed_at: at,
        },
        &mut conn,
    )
    .await?;
    let row = by_volume_name(&mut *conn, org, "shop-db-data")
        .await?
        .expect("named");
    assert_eq!(
        (
            row.app_id,
            row.claim_state.as_str(),
            row.name.as_str(),
            row.service.as_deref()
        ),
        (next, "claimed", "pgdata", Some("db"))
    );
    apply_volume(
        id,
        7,
        &VolumeEvent::Unclaimed {
            reason: Unclaim::Detached,
            unclaimed_at: at,
        },
        &mut conn,
    )
    .await?;
    apply_volume(id, 8, &VolumeEvent::Freed { freed_at: at }, &mut conn).await?;
    apply_volume(
        id,
        7,
        &VolumeEvent::Unclaimed {
            reason: Unclaim::Detached,
            unclaimed_at: at,
        },
        &mut conn,
    )
    .await?;
    let row = by_volume_name(&mut *conn, org, "shop-db-data")
        .await?
        .expect("named");
    assert_eq!(
        (row.claim_state.as_str(), row.stream_version),
        ("available", 8)
    );
    Ok(())
}

#[sqlx::test(migrations = "./migrations")]
async fn two_live_volumes_of_one_organisation_never_share_a_name(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    let org = Uuid::now_v7();
    let at = Utc::now();
    let mut conn = pool.acquire().await?;
    let mut results = Vec::new();
    for _ in 0..2 {
        let id = Uuid::now_v7();
        let request = VolumeEvent::Requested {
            organisation_id: org,
            app_id: Uuid::now_v7(),
            name: "data".into(),
            path: "/data".into(),
            source: None,
            backup: false,
            size_gib: None,
            requested_at: at,
        };
        apply_volume(id, 1, &request, &mut conn).await?;
        let name = "same".to_owned();
        let named = VolumeEvent::Named { name, named_at: at };
        results.push(apply_volume(id, 2, &named, &mut conn).await.is_ok());
    }
    assert_eq!(results, [true, false]);
    Ok(())
}
