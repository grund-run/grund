use chrono::Utc;
use sqlx::PgPool;
use uuid::Uuid;

use super::*;
use crate::entry::route_rows;

#[sqlx::test(migrations = "./migrations")]
async fn a_stack_address_survives_public_child_changes_and_keeps_collision_precedence(
    pool: PgPool,
) -> anyhow::Result<()> {
    use grund_config::app::spec::{AppName, AppSettings};
    use grund_domain::app::AppEvent;
    let (org, other, stack, first, second, ordinary) = (
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
    );
    let at = Utc::now();
    let mut connection = pool.acquire().await?;
    for (id, slug) in [(org, "blue-one"), (other, "one")] {
        sqlx::query(
            "INSERT INTO grund_organisations(organisation_id,slug,kind,created_at,stream_version) \
            VALUES($1,$2,'personal',$3,1)",
        )
        .bind(id)
        .bind(slug)
        .bind(at)
        .execute(&mut *connection)
        .await?;
    }
    for (id, tenant, name, created_at) in [
        (first, org, "sfirst", at),
        (second, org, "ssecond", at + chrono::Duration::seconds(10)),
        (
            ordinary,
            other,
            "shop-blue",
            at + chrono::Duration::seconds(5),
        ),
    ] {
        crate::apps::apply_app(
            id,
            1,
            &AppEvent::Created {
                organisation_id: tenant,
                name: AppName::parse(name)?,
                settings: AppSettings::default(),
                created_by: Uuid::nil(),
                created_at,
            },
            &mut connection,
        )
        .await?;
    }
    let state = serde_json::json!({
        "desired_revision": 1,
        "revisions": {
            "1": {"created_at": at, "public_service": "web"},
            "2": {"created_at": at + chrono::Duration::seconds(10), "public_service": "api"}
        }
    });
    sqlx::query(
        "INSERT INTO grund_stacks(organisation_id,stack_id,name,state,status,stream_version) \
        VALUES($1,$2,'shop',$3,'deploying',1)",
    )
    .bind(org)
    .bind(stack)
    .bind(sqlx::types::Json(state))
    .execute(&mut *connection)
    .await?;
    for (app, service, name) in [(first, "web", "sfirst"), (second, "api", "ssecond")] {
        sqlx::query("INSERT INTO grund_stack_members(organisation_id,stack_id,service,app_id,app_name,exclusive) \
            VALUES($1,$2,$3,$4,$5,false)").bind(org).bind(stack).bind(service).bind(app).bind(name)
            .execute(&mut *connection).await?;
    }
    assert_eq!(public_name(&pool, first).await?.as_deref(), Some("shop"));
    assert_eq!(public_name(&pool, second).await?, None);
    assert_eq!(apps_named(&pool, "shop-blue-one").await?[0].app_id, first);
    assert!(apps_named(&pool, "sfirst-blue-one").await?.is_empty());
    sqlx::query("UPDATE grund_stacks SET state=jsonb_set(state,'{desired_revision}','2') WHERE organisation_id=$1 AND stack_id=$2")
        .bind(org).bind(stack).execute(&mut *connection).await?;
    let holders = apps_named(&pool, "shop-blue-one").await?;
    assert_eq!(
        holders.iter().map(|row| row.app_id).collect::<Vec<_>>(),
        [second, ordinary]
    );
    assert_eq!(public_name(&pool, first).await?, None);
    assert_eq!(public_name(&pool, second).await?.as_deref(), Some("shop"));
    assert_eq!(app_by_slug(&pool, "blue-one", "shop").await?, Some(second));
    assert_eq!(app_by_slug(&pool, "blue-one", "ssecond").await?, None);
    let rows = route_rows(&pool).await?;
    assert!(!rows.iter().any(|row| row.app_id == first));
    assert_eq!(
        rows.iter()
            .find(|row| row.app_id == second)
            .unwrap()
            .app_name,
        "shop"
    );
    sqlx::query(
        "UPDATE grund_stacks SET status='deleting' WHERE organisation_id=$1 AND stack_id=$2",
    )
    .bind(org)
    .bind(stack)
    .execute(&mut *connection)
    .await?;
    assert_eq!(public_name(&pool, second).await?, None);
    assert_eq!(app_by_slug(&pool, "blue-one", "shop").await?, None);
    assert_eq!(
        apps_named(&pool, "shop-blue-one")
            .await?
            .iter()
            .map(|row| row.app_id)
            .collect::<Vec<_>>(),
        [ordinary]
    );
    assert!(
        !route_rows(&pool)
            .await?
            .iter()
            .any(|row| row.app_id == second)
    );
    Ok(())
}
