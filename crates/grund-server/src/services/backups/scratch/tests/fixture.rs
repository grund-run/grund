use chrono::Utc;
use grund_domain::volume::{Unclaim, VolumeCommand};
use grund_store::work::Work;
use sqlx::types::Json;
use uuid::Uuid;

use crate::state::State;

pub(super) struct Source {
    pub org: Uuid,
    pub machine: Uuid,
    pub volume: Uuid,
    pub snapshot: String,
}

pub(super) async fn source(state: &State) -> anyhow::Result<Source> {
    let (org, machine, volume) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    let at = Utc::now();
    sqlx::query("INSERT INTO grund_organisations(organisation_id,slug,kind,created_at,stream_version) VALUES($1,$2,'personal',$3,1)")
        .bind(org).bind(format!("scratch-{:016x}", org.as_u128() as u64)).bind(at).execute(&state.pool).await?;
    sqlx::query(
        "INSERT INTO grund_machines (machine_id,pool,home_organisation_id,name,state,public_key, \
           pool_organisation_id,pool_name,minted_by,registered_at,key_registered_at,stream_version) \
         VALUES ($1,'organisation',$2,'box','active',repeat('c',64),$2,'box','account:test', \
           clock_timestamp(),clock_timestamp(),1)",
    )
    .bind(machine)
    .bind(org)
    .execute(&state.pool)
    .await?;
    sqlx::query(
        "INSERT INTO grund_machine_presence(machine_id,last_seen_at,capabilities) VALUES($1,$2,$3)",
    )
    .bind(machine)
    .bind(at)
    .bind(Json(
        serde_json::json!({"volumes": true, "volume_copies": true}),
    ))
    .execute(&state.pool)
    .await?;
    let mut work = Work::begin(&state.events, Uuid::now_v7(), "test").await?;
    for command in [
        VolumeCommand::Request {
            organisation_id: org,
            app_id: volume,
            name: "shop-db-data".into(),
            path: "/data".into(),
            source: None,
            backup: true,
            size_gib: None,
            at,
        },
        VolumeCommand::Name {
            name: "shop-db-data".into(),
            at,
        },
        VolumeCommand::Place {
            machine_id: machine,
            at,
        },
        VolumeCommand::Unclaim {
            reason: Unclaim::Detached,
            at,
        },
        VolumeCommand::Free { at },
    ] {
        work.volume(volume, command).await?;
    }
    work.commit().await?;
    let snapshot = "a".repeat(64);
    sqlx::query("INSERT INTO grund_volume_backup_points (organisation_id,app_id,volume_id,snapshot_id,archived_path,completed_at,verified_at) VALUES ($1,$2,$2,$3,'/srv/grund/volumes/x',$4,$4)")
        .bind(org).bind(volume).bind(&snapshot).bind(at).execute(&state.pool).await?;
    Ok(Source {
        org,
        machine,
        volume,
        snapshot,
    })
}

pub(super) async fn untouched(state: &State, s: &Source) -> anyhow::Result<serde_json::Value> {
    Ok(sqlx::query_scalar::<_, Json<serde_json::Value>>(
        "SELECT jsonb_build_object( \
         'volume',(SELECT to_jsonb(v) FROM grund_volumes v WHERE volume_id=$1), \
         'points',(SELECT jsonb_agg(to_jsonb(p)) FROM grund_volume_backup_points p WHERE volume_id=$1), \
         'events',(SELECT count(*) FROM mire_events WHERE stream_id LIKE '%' || $1::text))",
    )
    .bind(s.volume)
    .fetch_one(&state.pool)
    .await?
    .0)
}
