use sqlx::PgPool;
use uuid::Uuid;

use super::*;

async fn volume(
    pool: &PgPool,
    org: Uuid,
    name: &str,
    status: &str,
    claim: &str,
    stack: Option<Uuid>,
) {
    sqlx::query("INSERT INTO grund_volumes (organisation_id,app_id,volume_id,name,path,backup,status,created_at,stream_version,volume_name,claim_state,stack_id,service) VALUES ($1,$2,$3,'data','/data',false,$4,clock_timestamp(),1,$5,$6,$7,$8)")
        .bind(org).bind(Uuid::now_v7()).bind(Uuid::now_v7()).bind(status).bind(name).bind(claim).bind(stack).bind(stack.map(|_| "db"))
        .execute(pool).await.unwrap();
}

fn names(volumes: &[OrganisationVolume]) -> Vec<(&str, &str)> {
    volumes
        .iter()
        .map(|v| (v.row.volume_name.as_deref().unwrap(), v.lifecycle.as_str()))
        .collect()
}

#[sqlx::test(migrations = "./migrations")]
async fn an_organisation_lists_its_live_volumes_by_lifecycle_stack_and_name(pool: PgPool) {
    let (org, stack) = (Uuid::now_v7(), Uuid::now_v7());
    volume(
        &pool,
        org,
        "shop-db-data",
        "attached",
        "claimed",
        Some(stack),
    )
    .await;
    volume(&pool, org, "old-db", "available", "released", Some(stack)).await;
    volume(&pool, org, "spare", "available", "available", Some(stack)).await;
    volume(&pool, org, "going", "pending_deletion", "released", None).await;
    volume(&pool, org, "gone", "deleted", "released", None).await;
    volume(
        &pool,
        Uuid::now_v7(),
        "elsewhere",
        "attached",
        "claimed",
        None,
    )
    .await;

    let all = organisation_volumes(&pool, org, Filter::default())
        .await
        .unwrap();
    assert_eq!(
        names(&all),
        [
            ("going", "deleting"),
            ("old-db", "released"),
            ("shop-db-data", "attached"),
            ("spare", "available"),
        ]
    );
    let released = Filter {
        lifecycle: Some("released"),
        ..Filter::default()
    };
    let released = organisation_volumes(&pool, org, released).await.unwrap();
    assert_eq!(names(&released), [("old-db", "released")]);
    assert_eq!(
        released[0].claim_service.as_deref(),
        Some("db"),
        "its last claim"
    );
    let of_stack = Filter {
        stack_id: Some(stack),
        ..Filter::default()
    };
    let of_stack = organisation_volumes(&pool, org, of_stack).await.unwrap();
    assert_eq!(
        names(&of_stack),
        [("old-db", "released"), ("shop-db-data", "attached")]
    );

    let spare = organisation_volume(&pool, org, "spare")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (spare.lifecycle.as_str(), spare.app_name),
        ("available", None)
    );
    assert_eq!(
        (spare.stack_name, spare.claim_service),
        (None, None),
        "a freed volume names no claim"
    );
    assert!(
        organisation_volume(&pool, org, "gone")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        organisation_volume(&pool, org, "elsewhere")
            .await
            .unwrap()
            .is_none()
    );
}
