use chrono::Utc;
use sqlx::{PgPool, types::Json};
use uuid::Uuid;

use super::*;
use crate::entry::{app_by_slug, apps_named, public_name};

#[sqlx::test(migrations = "./migrations")]
async fn multiple_public_members_keep_distinct_addresses_and_only_the_selected_revision_routes(
    pool: PgPool,
) -> anyhow::Result<()> {
    use grund_config::app::spec::{AppName, AppSettings};
    use grund_domain::app::AppEvent;

    let (org, stack) = (Uuid::now_v7(), Uuid::now_v7());
    let at = Utc::now();
    sqlx::query(
        "INSERT INTO grund_organisations(organisation_id,slug,kind,created_at,stream_version) \
        VALUES($1,'multi','personal',$2,1)",
    )
    .bind(org)
    .bind(at)
    .execute(&pool)
    .await?;
    let public = serde_json::json!({"release": {"spec": {"ports": [{"public": true}]}}});
    let private = serde_json::json!({"release": {"spec": {"ports": [{"public": false}]}}});
    let state = serde_json::json!({
        "desired_revision": 1,
        "revisions": {
            "1": {"created_at": at, "services": {
                "web": public, "api": public, "private": private, "removed": public
            }},
            "2": {"created_at": at, "services": {"web": private, "api": public, "private": private}}
        }
    });
    sqlx::query(
        "INSERT INTO grund_stacks(organisation_id,stack_id,name,state,status,stream_version) \
        VALUES($1,$2,'shop',$3,'deploying',1)",
    )
    .bind(org)
    .bind(stack)
    .bind(Json(state))
    .execute(&pool)
    .await?;
    let mut members = Vec::new();
    let mut connection = pool.acquire().await?;
    for service in ["web", "api", "private", "removed"] {
        let app = Uuid::now_v7();
        let name = format!("shop-{service}-abcd");
        crate::apps::apply_app(
            app,
            1,
            &AppEvent::Created {
                organisation_id: org,
                name: AppName::parse(&name)?,
                settings: AppSettings::default(),
                created_by: Uuid::nil(),
                created_at: at,
            },
            &mut connection,
        )
        .await?;
        sqlx::query("INSERT INTO grund_stack_members(organisation_id,stack_id,service,app_id,app_name,exclusive) \
            VALUES($1,$2,$3,$4,$5,false)")
            .bind(org).bind(stack).bind(service).bind(app).bind(&name)
            .execute(&mut *connection).await?;
        members.push((service, app, name));
    }
    drop(connection);
    for (service, app, name) in &members {
        let expected = (*service != "private").then_some(*app);
        assert_eq!(
            public_name(&pool, *app).await?,
            expected.map(|_| name.clone())
        );
        assert_eq!(app_by_slug(&pool, "multi", name).await?, expected);
        assert_eq!(app_by_slug(&pool, "another", name).await?, None);
        assert_eq!(
            apps_named(&pool, &format!("{name}-multi"))
                .await?
                .first()
                .map(|row| row.app_id),
            expected,
        );
    }
    assert!(apps_named(&pool, "shop-multi").await?.is_empty());
    let rows = route_rows(&pool).await?;
    assert_eq!(rows.len(), 3);
    for row in rows {
        assert!(
            members
                .iter()
                .any(|(_, app, name)| *app == row.app_id && *name == row.app_name)
        );
    }
    sqlx::query(
        "UPDATE grund_stacks SET state=jsonb_set(state,'{desired_revision}','2') \
        WHERE organisation_id=$1 AND stack_id=$2",
    )
    .bind(org)
    .bind(stack)
    .execute(&pool)
    .await?;
    for (service, app, name) in &members {
        let expected = (*service == "api").then_some(*app);
        assert_eq!(
            public_name(&pool, *app).await?,
            expected.map(|_| name.clone())
        );
        assert_eq!(app_by_slug(&pool, "multi", name).await?, expected);
        assert_eq!(
            apps_named(&pool, &format!("{name}-multi"))
                .await?
                .first()
                .map(|row| row.app_id),
            expected,
        );
    }
    let rows = route_rows(&pool).await?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].app_name, "shop-api-abcd");
    Ok(())
}

async fn state_operators_per_stack_and_per_row(
    pool: &PgPool,
    sql: &str,
) -> anyhow::Result<(usize, usize)> {
    fn walk(node: &serde_json::Value, in_cte: bool, reads: &mut (usize, usize)) {
        let in_cte = in_cte || node["Subplan Name"] == "CTE desired";
        let mut own = node.clone();
        own.as_object_mut().map(|o| o.remove("Plans"));
        let text = own.to_string();
        let count = text.matches(".state ->").count() + text.matches(".state #>").count();
        if in_cte {
            reads.0 += count
        } else {
            reads.1 += count
        }
        for child in node["Plans"].as_array().into_iter().flatten() {
            walk(child, in_cte, reads);
        }
    }
    let plan: Json<serde_json::Value> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "EXPLAIN (VERBOSE, FORMAT JSON) {sql}"
    )))
    .fetch_one(pool)
    .await?;
    let mut reads = (0, 0);
    walk(&plan.0[0]["Plan"], false, &mut reads);
    Ok(reads)
}

#[sqlx::test(migrations = "./migrations")]
async fn the_route_table_reads_each_stack_state_once_not_per_member_row(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (per_stack, per_row) = state_operators_per_stack_and_per_row(&pool, ROUTE_ROWS).await?;
    assert_eq!(per_row, 0, "no per-row state extraction");
    assert!((1..=3).contains(&per_stack), "{per_stack} per-stack reads");
    Ok(())
}
