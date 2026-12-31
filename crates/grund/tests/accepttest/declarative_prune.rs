use anyhow::ensure;
use serde_json::{Value, json};

use crate::accepttest::{
    declarative_files::{VOLUME, deleted, file, service, stack, volume},
    declarative_stacks::{owner, release, settled},
    release_tokens::Forest,
    stack_lifecycle::call,
};

pub(super) fn prune(stacks: &[&str], intent: &str) -> Value {
    json!({"owner":owner("shop", "r-1"),"stacks":stacks,"idempotencyKey":intent})
}

pub(super) async fn seed(f: &Forest, name: &str, project: &str, keep: bool) -> anyhow::Result<()> {
    let yaml = file(name, &[service(f, "web", VOLUME)]);
    let mut owner = owner(project, "r-1");
    if keep {
        owner["prune"] = json!(false);
    }
    f.ok("DeployStack", release(yaml, &format!("seed-{name}"), owner))
        .await?;
    settled(f, name).await?;
    Ok(())
}

async fn refused(f: &Forest, body: Value, status: u16, code: &str) -> anyhow::Result<()> {
    let rpc = "/grund.stack.v1.StackService/PruneStacks";
    f.client
        .calling_with(rpc, &body.to_string(), &[("Authorization", &f.bearer)])
        .await?;
    f.result.status(status)?.connect_code(code)?;
    Ok(())
}

#[tokio::test]
async fn a_release_prunes_only_its_own_stacks_missing_from_the_inventory() -> anyhow::Result<()> {
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    seed(&f, "ordered", "shop", false).await?;
    seed(&f, "second", "shop", false).await?;
    seed(&f, "kept", "shop", true).await?;
    seed(&f, "foreign", "other", false).await?;
    let manual = file("manual", &[service(&f, "web", "")]);
    call(
        &f.when,
        &f.then,
        "DeployStack",
        json!({"organisation":f.org,"yaml":manual,"idempotencyKey":"manual"}),
    )
    .await?;
    f.then.status(200)?;
    let manual = settled(&f, "manual").await?;

    refused(&f, prune(&[], "empty"), 400, "invalid_argument").await?;
    let mut all = prune(&[], "all");
    all["all"] = json!(true);
    refused(&f, all, 403, "permission_denied").await?;
    let first = f.ok("PruneStacks", prune(&["ordered"], "p-1")).await?;
    ensure!(
        first["deleted"] == json!(["second"]) && first["kept"] == json!(["kept"]),
        "{first}"
    );
    let gone = deleted(&f, "second").await?;
    ensure!(
        volume(&gone, "web")?["status"] == "pending_deletion",
        "volumes are retained: {gone}"
    );

    let again = f.ok("PruneStacks", prune(&["ordered"], "p-2")).await?;
    ensure!(again == first, "{again}");
    for name in ["ordered", "kept", "foreign", "manual"] {
        ensure!(
            stack(&f, name).await?["status"] == "ready",
            "{name} was pruned"
        );
    }
    ensure!(stack(&f, "manual").await?["version"] == manual["version"]);
    Ok(())
}
