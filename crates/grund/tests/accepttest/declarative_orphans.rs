use anyhow::ensure;
use serde_json::json;

use crate::accepttest::{
    declarative_files::{KEEP, VOLUME, file, names, service, stack, volume},
    declarative_stacks::{owner, release, settled},
    release_tokens::Forest,
    stack_lifecycle::call,
};

async fn ship(f: &Forest, services: &[String], intent: &str) -> anyhow::Result<serde_json::Value> {
    let body = release(file("ordered", services), intent, owner("shop", intent));
    f.ok("DeployStack", body).await?;
    settled(f, "ordered").await
}

#[tokio::test]
async fn a_removed_service_keeps_its_volume_orphaned_until_re_added_or_purged() -> anyhow::Result<()>
{
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    let web = service(&f, "web", "");
    let all = [
        web.clone(),
        service(&f, "db", VOLUME),
        service(&f, "cache", KEEP),
    ];
    let first = ship(&f, &all, "r-1").await?;
    let original = volume(&first, "db")?["volumeId"].clone();

    let pruned = ship(&f, std::slice::from_ref(&web), "r-2").await?;
    ensure!(
        names(&pruned) == ["cache", "web"],
        "prune: false keeps cache: {pruned}"
    );
    let orphan = volume(&pruned, "db")?;
    ensure!(
        orphan["orphaned"] == true
            && orphan["volumeId"] == original
            && orphan["purgeAfter"].is_null(),
        "{pruned}"
    );
    ship(&f, std::slice::from_ref(&web), "r-3").await?;
    let again = stack(&f, "ordered").await?;
    ensure!(
        again["version"] == pruned["version"],
        "the same release changed it: {again}"
    );

    let purge = json!({"organisation":f.org,"name":"ordered","service":"db"});
    f.refused("/grund.stack.v1.StackService/PurgeOrphan", purge.clone())
        .await?;
    let back = ship(&f, &[web.clone(), service(&f, "db", VOLUME)], "r-4").await?;
    let reattached = volume(&back, "db")?;
    ensure!(
        reattached["volumeId"] == original
            && reattached["orphaned"] != true
            && reattached["retained"] != true,
        "the re-added service reattaches its volume: {back}"
    );

    ship(&f, std::slice::from_ref(&web), "r-5").await?;
    let purged = call(&f.when, &f.then, "PurgeOrphan", purge.clone()).await?;
    f.then.status(200)?;
    let gone = volume(&purged["stack"], "db")?;
    ensure!(
        gone["orphaned"] != true && gone["volumeId"] == original,
        "{purged}"
    );
    call(&f.when, &f.then, "PurgeOrphan", purge).await?;
    f.then.status(200)?;
    Ok(())
}
