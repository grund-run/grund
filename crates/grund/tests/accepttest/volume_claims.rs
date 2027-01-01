use anyhow::ensure;
use serde_json::json;

use crate::accepttest::{
    declarative_files::{VOLUME, deleted, file, service, volume},
    declarative_stacks::{owner, refused, release, settled},
    release_tokens::Forest,
    stack_lifecycle::call,
};

const DELETE: &str =
    "      volumes:\n        data:\n          path: /data\n          reclaim: delete\n";
const CLAIM: &str = "      volumes:\n        data:\n          path: /data\n          name: ordered-db-data\n          existing: true\n";
const MISSING: &str = "      volumes:\n        data:\n          path: /data\n          name: nowhere\n          existing: true\n";

async fn ship(f: &Forest, extra: &str, intent: &str) -> anyhow::Result<serde_json::Value> {
    ship_as(f, "ordered", extra, intent).await
}

pub(super) async fn ship_as(
    f: &Forest,
    name: &str,
    extra: &str,
    intent: &str,
) -> anyhow::Result<serde_json::Value> {
    let yaml = file(name, &[service(f, "db", extra)]);
    f.ok("DeployStack", release(yaml, intent, owner("shop", intent)))
        .await?;
    settled(f, name).await
}

pub(super) async fn delete(
    f: &Forest,
    name: &str,
    version: &serde_json::Value,
    all: bool,
) -> anyhow::Result<()> {
    let body = json!({"organisation":f.org,"name":name,"expectedVersion":version,
        "idempotencyKey":format!("delete-{all}"),"deleteVolumes":all});
    call(&f.when, &f.then, "DeleteStack", body).await?;
    f.then.status(200)?;
    Ok(())
}

#[tokio::test]
async fn a_service_claims_its_own_volume_by_its_default_name_and_never_a_missing_one()
-> anyhow::Result<()> {
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    let first = ship(&f, VOLUME, "r-1").await?;
    let original = volume(&first, "db")?["volumeId"].clone();
    let named = ship(&f, CLAIM, "r-2").await?;
    ensure!(
        volume(&named, "db")?["volumeId"] == original,
        "ordered-db-data names the db service's volume: {named}"
    );
    let yaml = file("ordered", &[service(&f, "db", MISSING)]);
    let body = release(yaml, "r-3", owner("shop", "r-3"));
    let message = refused(&f, body, 400, "invalid_argument").await?;
    ensure!(message.contains("no volume is named nowhere"), "{message}");
    let after = settled(&f, "ordered").await?;
    ensure!(after["version"] == named["version"], "{after}");
    Ok(())
}

#[tokio::test]
async fn a_deleted_stack_releases_its_retained_volume_and_another_stack_claims_it_by_name()
-> anyhow::Result<()> {
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    let first = ship(&f, VOLUME, "r-1").await?;
    let original = volume(&first, "db")?["volumeId"].clone();
    delete(&f, "ordered", &first["version"], false).await?;
    let gone = deleted(&f, "ordered").await?;
    let kept = volume(&gone, "db")?;
    ensure!(
        kept["volumeId"] == original && kept["purgeAfter"].is_null(),
        "a retained volume is released with no deadline: {gone}"
    );
    let back = ship_as(&f, "again", CLAIM, "r-2").await?;
    ensure!(
        volume(&back, "db")?["volumeId"] == original,
        "another stack claims the released volume by name: {back}"
    );
    delete(&f, "again", &back["version"], true).await?;
    let erased = deleted(&f, "again").await?;
    ensure!(
        volume(&erased, "db")?["purgeAfter"].is_string(),
        "--delete-volumes deletes a retained volume: {erased}"
    );
    Ok(())
}

#[tokio::test]
async fn a_release_may_not_make_a_retained_volume_deletable() -> anyhow::Result<()> {
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    let first = ship(&f, VOLUME, "r-1").await?;
    let yaml = file("ordered", &[service(&f, "db", DELETE)]);
    let body = release(yaml, "r-2", owner("shop", "r-2"));
    let message = refused(&f, body, 403, "permission_denied").await?;
    ensure!(message.contains("is retained"), "{message}");
    let after = settled(&f, "ordered").await?;
    ensure!(after["version"] == first["version"], "{after}");
    Ok(())
}
