use anyhow::ensure;
use serde_json::json;

use crate::accepttest::{
    declarative_files::{VOLUME, deleted, file, service, stack, volume},
    declarative_prune::{prune, seed},
    declarative_stacks::{owner, refused, release, settled},
    release_tokens::Forest,
    stack_lifecycle::call,
};

#[tokio::test]
async fn a_release_revives_a_pruned_stack_with_its_volumes() -> anyhow::Result<()> {
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    seed(&f, "ordered", "shop", false).await?;
    seed(&f, "second", "shop", false).await?;
    let original = volume(&settled(&f, "second").await?, "web")?["volumeId"].clone();
    f.ok("PruneStacks", prune(&["ordered"], "p-1")).await?;
    deleted(&f, "second").await?;

    let yaml = file("second", &[service(&f, "web", VOLUME)]);
    let intruder = release(yaml.clone(), "intruder-1", owner("intruder", "r-9"));
    let message = refused(&f, intruder, 403, "permission_denied").await?;
    ensure!(
        message.contains("managed by Forest kjuulh/shop"),
        "{message}"
    );

    f.ok(
        "DeployStack",
        release(yaml.clone(), "back-1", owner("shop", "r-2")),
    )
    .await?;
    let back = settled(&f, "second").await?;
    let data = volume(&back, "web")?;
    ensure!(
        data["volumeId"] == original
            && data["orphaned"] != true
            && data["retained"] != true
            && data["purgeAfter"].is_null()
            && back["managed"]["release"] == "r-2",
        "the re-added stack reattaches its volume: {back}"
    );
    f.ok(
        "DeployStack",
        release(yaml.clone(), "back-2", owner("shop", "r-3")),
    )
    .await?;
    let again = settled(&f, "second").await?;
    ensure!(again["version"] == back["version"], "{again}");

    let delete = json!({"organisation":f.org,"name":"second","expectedVersion":again["version"],"idempotencyKey":"manual-delete"});
    call(&f.when, &f.then, "DeleteStack", delete).await?;
    f.then.status(200)?;
    deleted(&f, "second").await?;
    let manual = release(yaml, "back-3", owner("shop", "r-4"));
    refused(&f, manual, 404, "not_found").await?;
    ensure!(stack(&f, "second").await?["status"] == "deleted");
    Ok(())
}
