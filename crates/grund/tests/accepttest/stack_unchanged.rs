use anyhow::ensure;
use serde_json::{Value, json};

use crate::accepttest::{
    declarative_stacks::{owner, release, settled},
    release_tokens::Forest,
    stack_lifecycle::call,
};

fn deploy(f: &Forest, yaml: String, key: &str, version: Option<&Value>) -> Value {
    let mut body = json!({"organisation": f.org, "yaml": yaml, "idempotencyKey": key});
    if let Some(version) = version {
        body["expectedVersion"] = version.clone();
    }
    body
}

async fn deployed(f: &Forest, body: Value) -> anyhow::Result<Value> {
    let answer = call(&f.when, &f.then, "DeployStack", body).await?;
    f.then.status(200)?;
    Ok(answer)
}

fn recorded(answer: &Value) -> bool {
    answer.get("unchanged").is_none()
}

#[tokio::test]
async fn an_unchanged_deploy_records_nothing_and_a_retry_gets_the_same_receipt()
-> anyhow::Result<()> {
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    let first = deploy(&f, f.stack("1", false), "first", None);
    let created = deployed(&f, first.clone()).await?;
    ensure!(recorded(&created), "{created}");
    let ready = settled(&f, "ordered").await?;

    let again = deploy(&f, f.stack("1", false), "again", Some(&ready["version"]));
    let unchanged = deployed(&f, again.clone()).await?;
    ensure!(unchanged["unchanged"] == true, "{unchanged}");
    ensure!(
        unchanged["stack"]["revision"] == ready["revision"]
            && unchanged["stack"]["version"] == ready["version"]
            && unchanged["stack"]["status"] == "ready",
        "the current view: {unchanged}"
    );
    let after = settled(&f, "ordered").await?;
    ensure!(
        after["version"] == ready["version"] && after["revision"] == ready["revision"],
        "an unchanged deploy recorded something: {ready} then {after}"
    );

    let retried = deployed(&f, again).await?;
    ensure!(retried == unchanged, "{unchanged} then {retried}");
    let replayed = deployed(&f, first).await?;
    ensure!(
        recorded(&replayed) && replayed["stack"]["revision"] == created["stack"]["revision"],
        "the first key keeps its own receipt: {replayed}"
    );
    let reused = deploy(&f, f.stack("2", false), "again", Some(&ready["version"]));
    call(&f.when, &f.then, "DeployStack", reused).await?;
    f.then.status(409)?.connect_code("already_exists")?;
    Ok(())
}

#[tokio::test]
async fn a_real_change_deploys_and_a_stack_mid_operation_takes_the_normal_path()
-> anyhow::Result<()> {
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    deployed(&f, deploy(&f, f.stack("1", false), "create", None)).await?;
    let ready = settled(&f, "ordered").await?;

    let change = deploy(&f, f.stack("2", false), "change", Some(&ready["version"]));
    let changed = deployed(&f, change).await?;
    let revision = ready["revision"].as_u64().unwrap_or_default();
    ensure!(
        recorded(&changed) && changed["stack"]["revision"] == revision + 1,
        "{changed}"
    );
    let version = &changed["stack"]["version"];
    let during = deploy(&f, f.stack("2", false), "during", Some(version));
    let refused = call(&f.when, &f.then, "DeployStack", during).await?;
    f.then.status(400)?.connect_code("failed_precondition")?;
    ensure!(
        refused["message"] == "another stack operation is active",
        "{refused}"
    );

    let settled_change = settled(&f, "ordered").await?;
    ensure!(settled_change["revision"] == revision + 1);
    let worker = deploy(
        &f,
        f.stack("2", true),
        "worker",
        Some(&settled_change["version"]),
    );
    let added = deployed(&f, worker).await?;
    ensure!(
        recorded(&added) && added["stack"]["revision"] == revision + 2,
        "{added}"
    );
    Ok(())
}

#[tokio::test]
async fn a_release_replays_its_rollout_while_it_runs_and_is_unchanged_once_settled()
-> anyhow::Result<()> {
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    let first = release(f.stack("1", false), "intent-1", owner("keystone", "r-1"));
    let created = f.ok("DeployStack", first).await?;
    let during = release(f.stack("1", false), "intent-2", owner("keystone", "r-2"));
    let running = f.ok("DeployStack", during).await?;
    ensure!(
        recorded(&running) && running["stack"]["revision"] == created["stack"]["revision"],
        "a rollout in flight is not unchanged: {running}"
    );

    let ready = settled(&f, "ordered").await?;
    let later = release(f.stack("1", false), "intent-3", owner("keystone", "r-3"));
    let unchanged = f.ok("DeployStack", later.clone()).await?;
    ensure!(unchanged["unchanged"] == true, "{unchanged}");
    ensure!(
        unchanged["stack"]["version"] == ready["version"]
            && unchanged["stack"]["managed"]["release"] == "r-3",
        "{unchanged}"
    );
    let retried = f.ok("DeployStack", later).await?;
    ensure!(retried["unchanged"] == true, "{retried}");
    ensure!(retried["stack"]["version"] == ready["version"], "{retried}");
    Ok(())
}
