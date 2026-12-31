use std::time::{Duration, Instant};

use anyhow::ensure;
use serde_json::{Value, json};

use crate::accepttest::{release_tokens::Forest, stack_lifecycle::call, stacks::token_call};

pub(super) fn owner(project: &str, release: &str) -> Value {
    json!({"forestOrganisation":"kjuulh","project":project,"destination":"grund-dev",
        "release":release,"commit":format!("{release}-commit")})
}

pub(super) fn release(yaml: String, intent: &str, owner: Value) -> Value {
    json!({"yaml":yaml,"idempotencyKey":intent,"owner":owner})
}

pub(super) async fn settled(f: &Forest, name: &str) -> anyhow::Result<Value> {
    let started = Instant::now();
    loop {
        let body = json!({"organisation":f.org,"name":name});
        let stack = call(&f.when, &f.then, "GetStack", body).await?["stack"].clone();
        f.then.status(200)?;
        if stack["status"] == "ready" && stack["operation"].as_str().is_none_or(str::is_empty) {
            return Ok(stack);
        }
        ensure!(started.elapsed() < Duration::from_secs(60), "{stack}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

pub(super) async fn refused(
    f: &Forest,
    body: Value,
    status: u16,
    code: &str,
) -> anyhow::Result<String> {
    let answer = token_call(&f.client, &f.result, &f.bearer, "DeployStack", body).await?;
    f.result.status(status)?.connect_code(code)?;
    Ok(answer["message"].as_str().unwrap_or_default().to_owned())
}

#[tokio::test]
async fn a_release_creates_a_missing_stack_and_the_same_release_changes_nothing()
-> anyhow::Result<()> {
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    let first = release(f.stack("1", false), "intent-1", owner("keystone", "r-1"));
    let created = f.ok("DeployStack", first.clone()).await?;
    ensure!(created["stack"]["revision"] == 1, "{created}");
    ensure!(
        created["stack"]["managed"]["project"] == "keystone",
        "{created}"
    );
    let ready = settled(&f, "ordered").await?;
    ensure!(
        ready["managed"]["destination"] == "grund-dev"
            && ready["managed"]["commit"] == "r-1-commit",
        "{ready}"
    );

    let replayed = f.ok("DeployStack", first).await?;
    ensure!(
        replayed["stack"]["id"] == created["stack"]["id"],
        "{replayed}"
    );
    let again = release(f.stack("1", false), "intent-2", owner("keystone", "r-2"));
    f.ok("DeployStack", again).await?;
    let after = settled(&f, "ordered").await?;
    ensure!(
        after["version"] == ready["version"] && after["revision"] == ready["revision"],
        "the same release changed the stack: {ready} then {after}"
    );
    ensure!(after["managed"]["release"] == "r-2", "{after}");
    let listed = f.ok("ListStacks", json!({"organisation":f.org})).await?;
    ensure!(
        listed["stacks"][0]["managed"]["project"] == "keystone",
        "{listed}"
    );
    Ok(())
}

#[tokio::test]
async fn a_release_from_another_owner_or_organisation_is_refused() -> anyhow::Result<()> {
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    let mut foreign_org = release(f.stack("1", false), "org-1", owner("keystone", "r-1"));
    foreign_org["owner"]["organisation"] = json!("someone-else");
    let message = refused(&f, foreign_org, 403, "permission_denied").await?;
    ensure!(
        message.contains("names organisation someone-else"),
        "{message}"
    );
    let mut named = release(f.stack("1", false), "org-2", owner("keystone", "r-1"));
    named["organisation"] = json!("someone-else");
    refused(&f, named, 403, "permission_denied").await?;
    let listed = f.ok("ListStacks", json!({"organisation":f.org})).await?;
    ensure!(
        listed["stacks"].as_array().is_none_or(Vec::is_empty),
        "{listed}"
    );

    let mut own = release(f.stack("1", false), "own-1", owner("keystone", "r-1"));
    own["owner"]["organisation"] = json!(f.org);
    f.ok("DeployStack", own).await?;
    let before = settled(&f, "ordered").await?;
    let intruder = release(f.stack("2", true), "intruder-1", owner("intruder", "r-9"));
    let message = refused(&f, intruder, 403, "permission_denied").await?;
    ensure!(
        message.contains("managed by Forest kjuulh/keystone"),
        "{message}"
    );
    let after = settled(&f, "ordered").await?;
    ensure!(after["version"] == before["version"] && after["yaml"] == before["yaml"]);
    Ok(())
}
