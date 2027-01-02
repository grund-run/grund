use chrono::{Duration, Utc};
use grund_config::stack;
use grund_domain::{
    app::templates::{self, copy::PASSWORD_STEP},
    volume::{Lease, VolumeCommand},
};
use grund_store::work::Work;
use uuid::Uuid;

use super::configure;

const SERVE: &str = "GRUND_POSTGRES_SERVE";

async fn copy(pool: &sqlx::PgPool, org: Uuid, name: &str) -> anyhow::Result<()> {
    let (id, at) = (Uuid::now_v7(), Utc::now());
    let lease = Lease {
        source_volume_id: Uuid::now_v7(),
        snapshot_id: "a".repeat(64),
        stack: "rehearsal".into(),
        expires_at: at + Duration::hours(1),
        actor: Uuid::now_v7(),
    };
    let events = grund_store::eventing::Log::new(pool.clone());
    let mut work = Work::begin(&events, Uuid::now_v7(), "test").await?;
    for command in [
        VolumeCommand::Request {
            organisation_id: org,
            app_id: id,
            name: name.into(),
            path: "/var/lib/postgresql/data".into(),
            source: None,
            backup: false,
            size_gib: None,
            at,
        },
        VolumeCommand::Name {
            name: name.into(),
            at,
        },
        VolumeCommand::Lease { lease, at },
    ] {
        work.volume(id, command).await?;
    }
    work.commit().await?;
    Ok(())
}

async fn serve(pool: &sqlx::PgPool, org: Uuid, volume: &str) -> anyhow::Result<String> {
    let yaml = format!(
        "stack:\n  name: rehearsal\n  services:\n    db:\n      template: postgres-18\n      volumes:\n        data:\n          name: {volume}\n          existing: true\n"
    );
    let definition = stack::parse(&yaml)?;
    let service = &definition.services["db"];
    let template = templates::resolve("postgres-18", service.settings.as_ref()).unwrap();
    let mut spec = template.spec(false).unwrap();
    configure(
        pool,
        (org, "rehearsal", "db"),
        service,
        (template, &mut spec),
    )
    .await?;
    let env = spec.env.iter().find(|env| env.name == SERVE);
    Ok(env.map(|env| env.value.clone()).unwrap_or_default())
}

#[sqlx::test(migrations = false)]
async fn only_a_postgres_service_claiming_its_live_copy_sets_its_password(
    pool: sqlx::PgPool,
) -> anyhow::Result<()> {
    grund_store::migrate(&pool).await?;
    let org = Uuid::now_v7();
    sqlx::query("INSERT INTO grund_organisations(organisation_id,slug,kind,created_at,stream_version) VALUES($1,$2,'personal',clock_timestamp(),1)")
        .bind(org).bind(format!("copies-{:016x}", org.as_u128() as u64)).execute(&pool).await?;
    copy(&pool, org, "shop-db-copy").await?;
    assert!(
        serve(&pool, org, "shop-db-copy")
            .await?
            .starts_with(PASSWORD_STEP)
    );
    let plain = serve(&pool, org, "shop-db-data").await?;
    assert!(
        !plain.is_empty() && !plain.contains(PASSWORD_STEP),
        "an ordinary volume keeps its spec"
    );
    Ok(())
}
