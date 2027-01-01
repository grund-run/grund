use sqlx::PgPool;
use uuid::Uuid;

use super::*;

async fn config(pool: &PgPool) -> BackupConfig {
    let (org, app, volume) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    sqlx::query("INSERT INTO grund_volumes (organisation_id,app_id,volume_id,name,path,backup,status,created_at,stream_version) VALUES ($1,$2,$3,'data','/data',true,'attached',clock_timestamp(),1)")
        .bind(org).bind(app).bind(volume).execute(pool).await.unwrap();
    sqlx::query("INSERT INTO grund_volume_backup_configs (organisation_id,app_id,volume_id,endpoint,bucket,repo_prefix,sealed_access_key,sealed_secret,sealed_password,version,next_due_at) VALUES ($1,$2,$3,'https://s3.example','bucket','grund/x','\\x01','\\x02','\\x03',3,clock_timestamp())")
        .bind(org).bind(app).bind(volume).execute(pool).await.unwrap();
    let mut rows = sealed_under(pool, 1, 100).await.unwrap();
    assert_eq!(
        rows.len(),
        1,
        "a row written without a sealing is app-bound"
    );
    rows.remove(0)
}

#[sqlx::test(migrations = "./migrations")]
async fn a_reseal_lands_only_on_the_unchanged_row_it_read(pool: PgPool) {
    let old = config(&pool).await;
    let next = BackupConfig {
        sealed_access_key: vec![9],
        sealed_secret: vec![8],
        sealed_password: vec![7],
        sealed_session: Some(vec![6]),
        credential_seal: 2,
        ..old.clone()
    };
    let stale = BackupConfig {
        version: old.version - 1,
        ..next.clone()
    };
    assert!(
        !reseal(&pool, &stale, 1).await.unwrap(),
        "a rotated row wins"
    );
    assert!(
        !reseal(&pool, &next, 2).await.unwrap(),
        "only from its sealing"
    );
    assert!(reseal(&pool, &next, 1).await.unwrap());
    assert!(!reseal(&pool, &next, 1).await.unwrap(), "once");

    assert!(sealed_under(&pool, 1, 100).await.unwrap().is_empty());
    let now = sealed_under(&pool, 2, 100).await.unwrap().remove(0);
    assert_eq!(
        (
            now.sealed_access_key,
            now.sealed_secret,
            now.sealed_password
        ),
        (vec![9], vec![8], vec![7])
    );
    assert_eq!(now.sealed_session, Some(vec![6]));
    assert_eq!((now.version, now.app_id), (old.version, old.app_id));
}
