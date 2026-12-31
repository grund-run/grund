use anyhow::ensure;
use serde_json::{Value, json};

use crate::accepttest::{
    release_tokens::Forest,
    stack_lifecycle::{call, ready},
};

fn services(stack: &Value) -> usize {
    stack["services"].as_array().map_or(0, Vec::len)
}

#[tokio::test]
async fn a_release_token_creates_updates_and_prunes_services_of_a_stack() -> anyhow::Result<()> {
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    let org = f.org.as_str();
    let listed = f.ok("ListStacks", json!({"organisation":org})).await?;
    ensure!(
        listed["stacks"].as_array().is_none_or(Vec::is_empty),
        "{listed}"
    );
    let preview = json!({"organisation":org,"yaml":f.stack("1", false)});
    let preview = f.ok("PreviewStack", preview).await?;
    ensure!(preview["preview"]["name"] == "ordered", "{preview}");
    let create = json!({"organisation":org,"yaml":f.stack("1", false),"idempotencyKey":"forest:1"});
    let created = f.ok("DeployStack", create).await?;
    ensure!(created["stack"]["revision"] == 1, "{created}");
    let first = ready(&f.when, &f.then, org).await?;

    let add = json!({"organisation":org,"yaml":f.stack("2", true),
        "expectedVersion":first["version"],"idempotencyKey":"forest:2"});
    f.ok("DeployStack", add).await?;
    let second = ready(&f.when, &f.then, org).await?;
    ensure!(services(&second) == 2, "{second}");
    let prune = json!({"organisation":org,"yaml":f.stack("2", false),
        "expectedVersion":second["version"],"confirmedRemovals":["worker"],
        "idempotencyKey":"forest:3"});
    f.ok("DeployStack", prune).await?;
    let third = ready(&f.when, &f.then, org).await?;
    ensure!(services(&third) == 1, "{third}");
    let read = f
        .ok("GetStack", json!({"organisation":org,"name":"ordered"}))
        .await?;
    ensure!(read["stack"]["revision"] == third["revision"], "{read}");
    Ok(())
}

fn forbidden(org: &str, version: &Value, yaml: String) -> Vec<(String, Value)> {
    let existing =
        json!({"organisation":org,"name":"ordered","expectedVersion":version,"idempotencyKey":"k"});
    let secret = json!({"organisation":org,"yaml":yaml,"expectedVersion":version,
        "idempotencyKey":"secret","secrets":[{"service":"web","name":"api-key","value":"never-stored"}]});
    let by_org = json!({"organisation":org});
    [
        ("stack.v1.StackService/DeployStack", secret),
        ("stack.v1.StackService/DeleteStack", existing.clone()),
        ("stack.v1.StackService/RestartStack", existing),
        (
            "app.v1.AppService/SetSecret",
            json!({"organisation":org,"name":"web","secret":"api-key","value":"aGk="}),
        ),
        ("app.v1.AppService/ListApps", by_org.clone()),
        ("volume.v1.VolumeService/ListVolumes", by_org.clone()),
        (
            "organisation.v1.OrganisationService/ListMembers",
            json!({"slug":org}),
        ),
        ("domain.v1.DomainService/ListDomains", by_org.clone()),
        (
            "domain.v1.DomainService/AddDomain",
            json!({"organisation":org,"name":"shop.example.com"}),
        ),
        ("machine.v1.MachineService/ListMachines", by_org.clone()),
        ("token.v1.TokenService/ListTokens", by_org),
    ]
    .into_iter()
    .map(|(rpc, body)| (format!("/grund.{rpc}"), body))
    .collect()
}

#[tokio::test]
async fn a_release_token_is_refused_outside_stack_releases_and_its_organisation()
-> anyhow::Result<()> {
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    let org = f.org.as_str();
    let other = f.given.a_fresh_name("team");
    f.when
        .submitting("/orgs/new", "/orgs/new", &[("slug", &other)])
        .await?;
    f.then.status(303)?;
    let create = json!({"organisation":org,"yaml":f.stack("1", false),"idempotencyKey":"forest:1"});
    f.ok("DeployStack", create).await?;
    let stack = ready(&f.when, &f.then, org).await?;
    let version = &stack["version"];

    let foreign = json!({"organisation":other,"yaml":f.stack("1", false),"idempotencyKey":"x"});
    crate::accepttest::stacks::token_call(&f.client, &f.result, &f.bearer, "DeployStack", foreign)
        .await?;
    f.result.status(404)?.connect_code("not_found")?;
    for (rpc, body) in forbidden(org, version, f.stack("2", false)) {
        f.refused(&rpc, body).await?;
    }
    let after = call(
        &f.when,
        &f.then,
        "GetStack",
        json!({"organisation":org,"name":"ordered"}),
    )
    .await?;
    f.then.status(200)?;
    ensure!(
        after["stack"]["version"] == *version && after["stack"]["status"] == "ready",
        "{after}"
    );
    Ok(())
}
