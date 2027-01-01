use super::*;

#[sqlx::test(migrations = "./migrations")]
async fn a_reserved_point_survives_prune_completion_until_restore_fails(pool: PgPool) {
    let (org, app, source, destination, machine, prune, restore) = (
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
    );
    let snapshot = "a".repeat(64);
    sqlx::query("INSERT INTO grund_volumes (organisation_id,app_id,volume_id,name,path,backup,machine_id,status,created_at,stream_version) VALUES ($1,$2,$3,'source','/source',true,$4,'attached',clock_timestamp(),1),($1,$2,$5,'destination','/destination',false,NULL,'requested',clock_timestamp(),1)")
        .bind(org).bind(app).bind(source).bind(machine).bind(destination)
        .execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO grund_volume_backup_points (organisation_id,app_id,volume_id,snapshot_id,archived_path,completed_at,verified_at) VALUES ($1,$2,$3,$4,'/source',clock_timestamp(),clock_timestamp())")
        .bind(org).bind(app).bind(source).bind(&snapshot).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO grund_volume_backup_attempts (organisation_id,app_id,volume_id,attempt_id,machine_id,placement_generation,operation,source_volume_id,snapshot_id,status,attempts,leased_until) VALUES ($1,$2,$3,$4,$5,1,'prune',$3,$6,'leased',1,clock_timestamp()+interval '1 hour')")
        .bind(org).bind(app).bind(source).bind(prune).bind(machine).bind(&snapshot)
        .execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO grund_volume_backup_attempts (organisation_id,app_id,volume_id,attempt_id,machine_id,placement_generation,operation,source_volume_id,destination_volume_id,snapshot_id,status) VALUES ($1,$2,$3,$4,$5,1,'restore',$3,$6,$7,'pending')")
        .bind(org).bind(app).bind(source).bind(restore).bind(machine).bind(destination).bind(&snapshot)
        .execute(&pool).await.unwrap();

    assert!(
        !complete(&pool, machine, prune, 1, true, &snapshot, "", "")
            .await
            .unwrap()
    );
    assert!(
        archived_path(&pool, org, app, source, &snapshot)
            .await
            .unwrap()
            .is_some()
    );
    sqlx::query("UPDATE grund_volume_backup_attempts SET status='failed' WHERE organisation_id=$1 AND attempt_id=$2")
        .bind(org).bind(restore).execute(&pool).await.unwrap();
    assert!(
        complete(&pool, machine, prune, 1, true, &snapshot, "", "")
            .await
            .unwrap()
    );
    assert!(
        archived_path(&pool, org, app, source, &snapshot)
            .await
            .unwrap()
            .is_none()
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn a_leased_hosted_machine_takes_the_due_backup_of_its_own_directory(pool: PgPool) {
    let (org, app, volume, machine, attempt) = (
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
    );
    sqlx::query("INSERT INTO grund_machines (machine_id,pool,name,state,public_key,pool_organisation_id,pool_name,lease_id,minted_by,registered_at,key_registered_at,stream_version) VALUES ($1,'management','hosted','leased',$3,$2,'hosted',$4,'hosted:test',clock_timestamp(),clock_timestamp(),1)")
        .bind(machine).bind(org).bind("a".repeat(64)).bind(Uuid::now_v7()).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO grund_machine_documents (machine_id,generation,key_id,payload,signature,issued_at) VALUES ($1,1,$1,'',decode(repeat('00',64),'hex'),clock_timestamp())")
        .bind(machine).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO grund_machine_presence (machine_id,last_seen_at,applied_generation) VALUES ($1,clock_timestamp(),1)")
        .bind(machine).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO grund_volumes (organisation_id,app_id,volume_id,name,path,backup,machine_id,status,created_at,stream_version) VALUES ($1,$2,$3,'data','/data',true,$4,'attached',clock_timestamp(),1)")
        .bind(org).bind(app).bind(volume).bind(machine).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO grund_volume_backup_configs (organisation_id,app_id,volume_id,endpoint,bucket,repo_prefix,sealed_access_key,sealed_secret,sealed_password,version,next_due_at) VALUES ($1,$2,$3,'https://s3.example','backup','repo',decode('00','hex'),decode('00','hex'),decode('00','hex'),1,clock_timestamp())")
        .bind(org).bind(app).bind(volume).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO grund_volume_backup_attempts (organisation_id,app_id,volume_id,attempt_id,machine_id,placement_generation,operation,source_volume_id,status) VALUES ($1,$2,$3,$4,$5,1,'backup',$3,'pending')")
        .bind(org).bind(app).bind(volume).bind(attempt).bind(machine)
        .execute(&pool).await.unwrap();

    sqlx::query("UPDATE grund_machines SET state='returning' WHERE machine_id=$1")
        .bind(machine)
        .execute(&pool)
        .await
        .unwrap();
    assert!(lease_machine(&pool, machine).await.unwrap().is_none());
    sqlx::query("UPDATE grund_machines SET state='leased' WHERE machine_id=$1")
        .bind(machine)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        lease_machine(&pool, machine)
            .await
            .unwrap()
            .map(|a| a.attempt_id),
        Some(attempt)
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn prune_waits_for_point_reservation_and_runs_after_restore_fails(pool: PgPool) {
    let (org, app, volume, machine, prune, restore) = (
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
    );
    let snapshot = "b".repeat(64);
    sqlx::query("INSERT INTO grund_machines (machine_id,pool,home_organisation_id,name,state,public_key,pool_organisation_id,pool_name,minted_by,registered_at,key_registered_at,stream_version) VALUES ($1,'organisation',$2,'own','active',$3,$2,'own','account:owner',clock_timestamp(),clock_timestamp(),1)")
        .bind(machine).bind(org).bind("a".repeat(64)).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO grund_machine_documents (machine_id,generation,key_id,payload,signature,issued_at) VALUES ($1,1,$1,'',decode(repeat('00',64),'hex'),clock_timestamp())")
        .bind(machine).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO grund_machine_presence (machine_id,last_seen_at,applied_generation) VALUES ($1,clock_timestamp(),1)")
        .bind(machine).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO grund_volumes (organisation_id,app_id,volume_id,name,path,backup,machine_id,status,created_at,stream_version) VALUES ($1,$2,$3,'source','/source',true,$4,'attached',clock_timestamp(),1)")
        .bind(org).bind(app).bind(volume).bind(machine).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO grund_volume_backup_configs (organisation_id,app_id,volume_id,endpoint,bucket,repo_prefix,sealed_access_key,sealed_secret,sealed_password,version,next_due_at) VALUES ($1,$2,$3,'https://s3.example','backup','repo',decode('00','hex'),decode('00','hex'),decode('00','hex'),1,clock_timestamp()+interval '1 day')")
        .bind(org).bind(app).bind(volume).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO grund_volume_backup_points (organisation_id,app_id,volume_id,snapshot_id,archived_path,completed_at,verified_at) VALUES ($1,$2,$3,$4,'/source',clock_timestamp(),clock_timestamp())")
        .bind(org).bind(app).bind(volume).bind(&snapshot).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO grund_volume_backup_attempts (organisation_id,app_id,volume_id,attempt_id,machine_id,placement_generation,operation,source_volume_id,snapshot_id,status) VALUES ($1,$2,$3,$4,$5,1,'prune',$3,$6,'pending')")
        .bind(org).bind(app).bind(volume).bind(prune).bind(machine).bind(&snapshot)
        .execute(&pool).await.unwrap();

    let mut reservation = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM grund_volume_backup_points WHERE organisation_id=$1 AND volume_id=$2 AND snapshot_id=$3 FOR UPDATE")
        .bind(org).bind(volume).bind(&snapshot).fetch_one(&mut *reservation).await.unwrap();
    assert!(lease_machine(&pool, machine).await.unwrap().is_none());
    sqlx::query("INSERT INTO grund_volume_backup_attempts (organisation_id,app_id,volume_id,attempt_id,machine_id,placement_generation,operation,source_volume_id,snapshot_id,status) VALUES ($1,$2,$3,$4,$5,1,'restore',$3,$6,'pending')")
        .bind(org).bind(app).bind(volume).bind(restore).bind(machine).bind(&snapshot)
        .execute(&mut *reservation).await.unwrap();
    reservation.commit().await.unwrap();
    assert!(lease_machine(&pool, machine).await.unwrap().is_none());
    sqlx::query("UPDATE grund_volume_backup_attempts SET status='failed' WHERE organisation_id=$1 AND attempt_id=$2")
        .bind(org).bind(restore).execute(&pool).await.unwrap();
    assert_eq!(
        lease_machine(&pool, machine)
            .await
            .unwrap()
            .map(|a| a.attempt_id),
        Some(prune)
    );
}
