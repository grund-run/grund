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
    let kept = volume(&gone, "web")?;
    ensure!(
        kept["orphaned"] == true
            && kept["purgeAfter"].is_null()
            && kept["status"] != "pending_deletion",
        "a pruned stack's volume is an orphan without a deadline: {gone}"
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

    let purge = json!({"organisation":f.org,"name":"second"});
    f.refused("/grund.stack.v1.StackService/PurgeOrphan", purge.clone())
        .await?;
    let purged = call(&f.when, &f.then, "PurgeOrphan", purge).await?;
    f.then.status(200)?;
    ensure!(
        volume(&purged["stack"], "web")?["orphaned"] != true,
        "{purged}"
    );

    let ordered = stack(&f, "ordered").await?;
    let delete = json!({"organisation":f.org,"name":"ordered","expectedVersion":ordered["version"],"idempotencyKey":"manual-delete","deleteVolumes":true});
    call(&f.when, &f.then, "DeleteStack", delete).await?;
    f.then.status(200)?;
    let manual = deleted(&f, "ordered").await?;
    let window = volume(&manual, "web")?;
    ensure!(
        window["status"] == "pending_deletion"
            && !window["purgeAfter"].is_null()
            && window["orphaned"] != true,
        "a manual delete of its volumes keeps the delete window: {manual}"
    );
    Ok(())
}
