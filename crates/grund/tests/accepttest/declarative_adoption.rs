use anyhow::ensure;
use serde_json::json;

use crate::accepttest::{
    declarative_stacks::{owner, release, settled},
    release_tokens::Forest,
    stack_lifecycle::call,
    stack_pages::StackForm,
};

#[tokio::test]
async fn a_release_adopts_a_hand_made_stack_and_leaves_every_stack_unchanged() -> anyhow::Result<()>
{
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    let org = f.org.as_str();
    let other = f.stack("1", false).replace("name: ordered", "name: other");
    for (yaml, key) in [(f.stack("1", false), "hand-1"), (other, "hand-2")] {
        let body = json!({"organisation":org,"yaml":yaml,"idempotencyKey":key});
        call(&f.when, &f.then, "DeployStack", body).await?;
        f.then.status(200)?;
    }
    let before = settled(&f, "ordered").await?;
    let other_before = settled(&f, "other").await?;
    ensure!(before["managed"].is_null(), "{before}");

    let adopt = release(f.stack("1", false), "adopt-1", owner("shop", "r-1"));
    f.ok("DeployStack", adopt).await?;
    let after = settled(&f, "ordered").await?;
    ensure!(
        after["version"] == before["version"]
            && after["revision"] == before["revision"]
            && after["yaml"] == before["yaml"],
        "adoption changed the stack: {before} then {after}"
    );
    ensure!(after["managed"]["project"] == "shop", "{after}");
    let other_after = settled(&f, "other").await?;
    ensure!(
        other_after["version"] == other_before["version"] && other_after["managed"].is_null(),
        "adoption touched another stack: {other_after}"
    );
    Ok(())
}

#[tokio::test]
async fn a_dashboard_edit_of_a_managed_stack_is_overwritten_by_the_next_release()
-> anyhow::Result<()> {
    let Some(f) = Forest::start().await? else {
        return Ok(());
    };
    let org = f.org.as_str();
    let declared = f.stack("1", false);
    let first = release(declared.clone(), "release-1", owner("shop", "r-1"));
    f.ok("DeployStack", first).await?;
    settled(&f, "ordered").await?;
    f.when.visiting(&format!("/{org}/stacks/ordered")).await?;
    f.then.status(200)?.body_contains("Managed declaratively")?;
    f.then.body_contains("r-1-commit")?;
    f.when.visiting(&format!("/{org}/stacks")).await?;
    f.then.status(200)?.body_contains("Managed declaratively")?;

    let deploy = format!("/{org}/stacks/deploy");
    f.when.visiting(&format!("{deploy}?stack=ordered")).await?;
    f.then.status(200)?;
    f.then.body_contains("overwritten by the next deploy")?;
    let form = StackForm::from_page(&f.then.body()?, f.stack("2", false))?;
    form.post(&f.when, &deploy, &[]).await?;
    f.then.status(303)?;
    let edited = settled(&f, "ordered").await?;
    ensure!(edited["yaml"] == f.stack("2", false), "{edited}");
    ensure!(edited["managed"]["project"] == "shop", "{edited}");

    let mut next = release(declared.clone(), "release-2", owner("shop", "r-2"));
    next["expectedVersion"] = edited["version"].clone();
    f.ok("DeployStack", next).await?;
    let restored = settled(&f, "ordered").await?;
    ensure!(
        restored["yaml"] == declared && restored["managed"]["release"] == "r-2",
        "{restored}"
    );
    ensure!(
        restored["revision"].as_u64() > edited["revision"].as_u64(),
        "{restored}"
    );
    Ok(())
}
