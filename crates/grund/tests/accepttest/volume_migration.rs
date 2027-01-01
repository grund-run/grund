use std::time::{Duration, Instant};

use anyhow::{Context, ensure};
use serde_json::Value;
use sqlx::{Connection, PgConnection};

use crate::accepttest::{
    declarative_files::{VOLUME, file, service, volume},
    declarative_stacks::{owner, release, settled},
    release_tokens::Forest,
};

fn mounts(f: &Forest) -> Vec<(String, String)> {
    let mut seen: Vec<(String, String)> = f
        ._agent
        .containers()
        .iter()
        .map(|c: &Value| (c["id"].to_string(), c["spec"]["volumes"].to_string()))
        .collect();
    seen.sort();
    seen
}

type Adopted = (Option<String>, String, Option<String>);

async fn adopted(database: &str, volume_id: &str) -> anyhow::Result<Adopted> {
    let mut connection = PgConnection::connect(database).await?;
    let started = Instant::now();
    loop {
        let row: Adopted = sqlx::query_as(
            "SELECT volume_name, claim_state, service FROM grund_volumes WHERE volume_id = $1::uuid",
        )
        .bind(volume_id)
        .fetch_one(&mut connection)
        .await?;
        if row.0.is_some() && row.2.is_some() {
            return Ok(row);
        }
        ensure!(
            started.elapsed() < Duration::from_secs(150),
            "never adopted: {row:?}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[tokio::test]
async fn an_existing_stack_volume_becomes_a_named_resource_in_place_without_a_restart()
-> anyhow::Result<()> {
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    let Some(database) = f.when.testcase.fixture.database_url() else {
        eprintln!("skipped: adopting a volume is read from the spawned instance's database");
        return Ok(());
    };
    let services = [service(&f, "web", ""), service(&f, "db", VOLUME)];
    let body = release(file("shop", &services), "m-1", owner("shop", "m-1"));
    f.ok("DeployStack", body).await?;
    let before = settled(&f, "shop").await?;
    let volume_id = volume(&before, "db")?["volumeId"]
        .as_str()
        .context("volume ID")?
        .to_owned();
    let marker = f._agent.dir.join("volumes").join(&volume_id).join("marker");
    std::fs::write(&marker, b"before adoption")?;
    let running = mounts(&f);
    ensure!(running.len() == 2, "two containers: {running:?}");

    let (name, claim, service) = adopted(&database, &volume_id).await?;
    ensure!(
        name.as_deref() == Some("shop-db-data")
            && claim == "claimed"
            && service.as_deref() == Some("db"),
        "{name:?} {claim} {service:?}"
    );
    tokio::time::sleep(Duration::from_secs(3)).await;
    let after = settled(&f, "shop").await?;
    ensure!(
        after["version"] == before["version"]
            && volume(&after, "db")?["volumeId"] == volume_id.as_str(),
        "the stack did not change: {after}"
    );
    ensure!(mounts(&f) == running, "no container restarted or remounted");
    ensure!(
        std::fs::read(&marker)? == b"before adoption",
        "the bytes stayed"
    );
    Ok(())
}
