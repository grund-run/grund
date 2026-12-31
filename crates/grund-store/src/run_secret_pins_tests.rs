use grund_domain::{
    app::{SecretSource, SecretVersion},
    run::Event,
};
use sqlx::PgPool;

use super::*;
use crate::{run_fixtures::request, runs::apply};

fn pin(name: &str, version: u32, source: SecretSource) -> SecretVersion {
    SecretVersion {
        name: name.into(),
        version,
        source,
    }
}

async fn app_secret(pool: &PgPool, request: &Request, name: &str) -> anyhow::Result<()> {
    sqlx::query("INSERT INTO grund_app_secrets(app_id,organisation_id,name,version,sealed,created_by) VALUES($1,$2,$3,1,$4,$5)")
        .bind(request.app_id).bind(request.organisation_id).bind(name).bind(vec![0u8; 29]).bind(Uuid::nil())
        .execute(pool).await?;
    Ok(())
}

async fn requested(pool: &PgPool, request: &Request) -> anyhow::Result<Uuid> {
    let id = Uuid::now_v7();
    let event = Event::Requested {
        request: request.clone(),
    };
    let mut tx = pool.begin().await?;
    apply(id, 1, &event, &mut tx).await?;
    tx.commit().await?;
    Ok(id)
}

#[sqlx::test(migrations = "./migrations")]
async fn a_run_pins_its_app_secrets_and_leaves_organisation_pins_to_their_store(
    pool: PgPool,
) -> anyhow::Result<()> {
    let mut request = request(&pool).await?;
    app_secret(&pool, &request, "db-password").await?;
    let pins = vec![
        pin("db-password", 1, SecretSource::App),
        pin("api-key", 3, SecretSource::Organisation),
    ];
    request.release.secret_versions = pins.clone();
    let id = requested(&pool, &request).await?;
    let org = request.organisation_id;
    assert!(complete(&pool, org, id, &pins).await?);
    let held: Vec<String> =
        sqlx::query_scalar("SELECT name FROM grund_run_secret_pins WHERE run_id=$1")
            .bind(id)
            .fetch_all(&pool)
            .await?;
    assert_eq!(held, ["db-password"]);
    assert!(!complete(&pool, Uuid::now_v7(), id, &pins).await?);
    Ok(())
}

#[sqlx::test(migrations = "./migrations")]
async fn a_run_whose_app_secret_version_is_gone_is_incomplete(pool: PgPool) -> anyhow::Result<()> {
    let mut request = request(&pool).await?;
    let pins = vec![
        pin("db-password", 1, SecretSource::App),
        pin("api-key", 3, SecretSource::Organisation),
    ];
    request.release.secret_versions = pins.clone();
    let id = requested(&pool, &request).await?;
    assert!(!complete(&pool, request.organisation_id, id, &pins).await?);
    let only_org = &pins[1..];
    assert!(complete(&pool, request.organisation_id, id, only_org).await?);
    Ok(())
}
