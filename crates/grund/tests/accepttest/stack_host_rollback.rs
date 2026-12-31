use serde_json::json;

use crate::accepttest::{
    domains::{a_custom_name, status_of, verified},
    fixtures::random_hex,
    stack_host_steps::{app_of, call, public, release, settled, site},
    traffic::a_stack_with,
};

#[tokio::test]
async fn a_rollback_rebinds_the_hosts_of_the_revision_it_returns_to() -> anyhow::Result<()> {
    let Some(stack) = a_stack_with(&[]).await? else {
        return Ok(());
    };
    let (when, then) = (&stack.when, &stack.then);
    let org = stack.given.a_signed_in_account().await?.username;
    let _machine = stack.a_machine(&org, "box").await?;
    let parent = a_custom_name();
    verified(&stack, when, then, &org, &parent).await?;
    let (first, second) = (format!("a.{parent}"), format!("b.{parent}"));
    let image = stack.publish_image("web", "1");
    let deployed = release(when, then, &org, &site(&image, &public(Some(&[&first])))).await?;
    let app = app_of(&deployed[1])?;
    let original = settled(when, then, &org).await?;
    let deployed = release(when, then, &org, &site(&image, &public(Some(&[&second])))).await?;
    app_of(&deployed[1])?;
    let current = settled(when, then, &org).await?;
    let body = json!({
        "organisation": org,
        "name": "site",
        "revision": original["revision"],
        "expectedVersion": current["version"],
        "idempotencyKey": random_hex(8),
    });
    let rolled = call(when, then, "RollbackStack", body).await?;
    anyhow::ensure!(rolled.0 == 200, "RollbackStack: {rolled:?}");
    let restored = status_of(when, then, &org, &first).await?;
    anyhow::ensure!(restored["app"] == app.as_str(), "{restored}");
    let dropped = status_of(when, then, &org, &second).await?;
    anyhow::ensure!(
        dropped["app"].as_str().is_none_or(str::is_empty),
        "{dropped}"
    );
    Ok(())
}
