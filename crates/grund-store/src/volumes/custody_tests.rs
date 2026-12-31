use super::*;

#[sqlx::test(migrations = "./migrations")]
async fn the_custody_app_is_the_creating_app_and_never_changes(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    let (org, app, consumer, id) = (
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
    );
    let mut conn = pool.acquire().await?;
    let request = VolumeEvent::Requested {
        organisation_id: org,
        app_id: app,
        name: "data".into(),
        path: "/data".into(),
        source: None,
        backup: false,
        size_gib: Some(1),
        requested_at: Utc::now(),
    };
    apply_volume(id, 1, &request, &mut conn).await?;
    let row = volume(&mut *conn, org, app, id).await?.expect("projected");
    assert_eq!(row.custody_app_id, app);

    sqlx::query("UPDATE grund_volumes SET app_id = $2 WHERE volume_id = $1")
        .bind(id)
        .bind(consumer)
        .execute(&mut *conn)
        .await?;
    let moved = volume(&mut *conn, org, consumer, id)
        .await?
        .expect("consumer");
    assert_eq!(
        moved.custody_app_id, app,
        "the consumer changes, the custody does not"
    );
    let changed = sqlx::query("UPDATE grund_volumes SET custody_app_id = $2 WHERE volume_id = $1")
        .bind(id)
        .bind(consumer)
        .execute(&mut *conn)
        .await;
    assert!(changed.is_err());

    let fixture = Uuid::now_v7();
    sqlx::query("INSERT INTO grund_volumes (organisation_id, app_id, volume_id, name, path, status, created_at, stream_version) VALUES ($1, $2, $3, 'logs', '/logs', 'requested', clock_timestamp(), 1)")
        .bind(org)
        .bind(app)
        .bind(fixture)
        .execute(&mut *conn)
        .await?;
    let row = volume(&mut *conn, org, app, fixture)
        .await?
        .expect("inserted");
    assert_eq!(
        row.custody_app_id, app,
        "an older writer's row takes its app"
    );
    Ok(())
}
