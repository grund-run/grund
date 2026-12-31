use super::*;

#[sqlx::test(migrations = "./migrations")]
async fn lost_volume_stays_scoped_and_old_projection_replay_cannot_resurrect_bytes(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    let (org, other_org, app, id, machine, host) = (
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
    );
    let at = Utc::now();
    let mut connection = pool.acquire().await?;
    apply_volume(
        id,
        1,
        &VolumeEvent::Requested {
            organisation_id: org,
            app_id: app,
            name: "data".into(),
            path: "/data".into(),
            source: None,
            backup: true,
            size_gib: Some(1),
            requested_at: at,
        },
        &mut connection,
    )
    .await?;
    apply_volume(
        id,
        2,
        &VolumeEvent::Placed {
            machine_id: machine,
            placed_at: at,
        },
        &mut connection,
    )
    .await?;
    apply_volume(
        id,
        3,
        &VolumeEvent::Lost {
            host_id: host,
            host_name: "lost-h1".into(),
            lost_at: at,
            snapshot_id: Some(Uuid::now_v7().to_string()),
        },
        &mut connection,
    )
    .await?;
    apply_volume(
        id,
        2,
        &VolumeEvent::Placed {
            machine_id: machine,
            placed_at: at,
        },
        &mut connection,
    )
    .await?;
    let row = volume(&pool, org, app, id).await?.unwrap();
    assert_eq!(row.status, "lost");
    assert_eq!(row.lost_host_id, Some(host));
    assert_eq!(row.lost_host_name.as_deref(), Some("lost-h1"));
    assert_eq!(
        row.lost_at.map(|time| time.timestamp_micros()),
        Some(at.timestamp_micros())
    );
    assert!(row.lost_snapshot_id.is_some());
    assert_eq!(row.stream_version, 3);
    assert!(volume(&pool, other_org, app, id).await?.is_none());
    apply_volume(
        id,
        4,
        &VolumeEvent::EmptyReplacementAccepted {
            accepted_at: at,
            actor: Uuid::now_v7(),
        },
        &mut connection,
    )
    .await?;
    assert!(
        volume(&pool, org, app, id)
            .await?
            .unwrap()
            .empty_replacement_accepted
    );
    apply_volume(
        id,
        5,
        &VolumeEvent::DeleteRequested {
            machine_id: Some(machine),
            requested_at: at,
            purge_after: Some(at),
        },
        &mut connection,
    )
    .await?;
    apply_volume(
        id,
        6,
        &VolumeEvent::PurgeRequested {
            requested_at: at,
            actor: None,
            reason: None,
        },
        &mut connection,
    )
    .await?;
    apply_volume(
        id,
        7,
        &VolumeEvent::LostVolumeAbandoned { abandoned_at: at },
        &mut connection,
    )
    .await?;
    let row = any_volume(&pool, org, app, id).await?.unwrap();
    assert_eq!(row.status, "deleted");
    assert_eq!(row.lost_host_id, Some(host));
    assert!(volume(&pool, org, app, id).await?.is_none());
    Ok(())
}
