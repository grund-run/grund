use anyhow::{Context, ensure};
use serde_json::json;

use crate::accepttest::{
    fixtures::{random_hex, ready_stack, secrets},
    org_secret_case::{case, has_env, until_env},
};

#[tokio::test]
async fn a_release_pins_an_org_secret_and_a_rotation_waits_for_the_next_release()
-> anyhow::Result<()> {
    let Some(case) = case(true).await? else {
        return Ok(());
    };
    let agent = case.agent.as_ref().context("machine")?;
    let first = format!("org-{}", random_hex(8));
    case.set(&first).await?;
    case.deploy("shared", "create", json!({})).await?;
    case.then.status(200)?;
    let stack = ready_stack(&case.when, &case.then, &case.org, "shared").await?;
    until_env(agent, &first).await?;
    let pinned = json!([{"name": "api-key", "version": 1, "source": "organisation"}]);
    ensure!(case.pins("shared").await? == pinned, "the release pins v1");
    let delete = json!({"organisation": case.org, "name": "api-key"});
    let refused = secrets(&case.when, &case.then, "DeleteSecret", delete).await?;
    case.then.status(400)?.connect_code("failed_precondition")?;
    ensure!(!refused.to_string().contains(&first), "{refused}");
    let rotated = format!("rotated-{}", random_hex(8));
    case.set(&rotated).await?;
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    ensure!(
        has_env(agent, &first) && !has_env(agent, &rotated),
        "a set reached a running copy"
    );
    ensure!(case.pins("shared").await? == pinned, "a set moved the pin");
    let again = json!({"expectedVersion": stack["version"]});
    case.deploy("shared", "rotate", again).await?;
    case.then.status(200)?;
    until_env(agent, &rotated).await?;
    ensure!(
        case.pins("shared").await?[0]["version"] == 2,
        "the next release pins v2"
    );
    case.unlogged(&[&first, &rotated])
}

#[tokio::test]
async fn the_apps_own_secret_comes_before_the_organisations() -> anyhow::Result<()> {
    let Some(case) = case(true).await? else {
        return Ok(());
    };
    let agent = case.agent.as_ref().context("machine")?;
    case.set("org-value").await?;
    let own = format!("own-{}", random_hex(8));
    let launch = json!({"secrets": [{"service": "web", "name": "api-key", "value": own}]});
    case.deploy("owned", "own", launch).await?;
    case.then.status(200)?;
    let owned = ready_stack(&case.when, &case.then, &case.org, "owned").await?;
    until_env(agent, &own).await?;
    case.set("org-rotated").await?;
    let again = json!({"expectedVersion": owned["version"]});
    case.deploy("owned", "again", again).await?;
    case.then.status(200)?;
    let pins = case.pins("owned").await?;
    let own_pin = json!([{"name": "api-key", "version": 1}]);
    ensure!(pins == own_pin, "the app's own pin stays: {pins}");
    case.unlogged(&[&own])
}

#[tokio::test]
async fn a_missing_secret_is_refused_before_anything_is_created() -> anyhow::Result<()> {
    let Some(case) = case(false).await? else {
        return Ok(());
    };
    let refused = case.deploy("absent", "missing", json!({})).await?;
    case.then.status(400)?.connect_code("invalid_argument")?;
    let message = format!("org secret api-key missing in {}", case.org);
    ensure!(refused.to_string().contains(&message), "{refused}");
    let fixture = &case.given.testcase.fixture;
    let created = fixture.count("SELECT count(*) FROM grund_stacks").await?
        + fixture.count("SELECT count(*) FROM grund_apps").await?;
    ensure!(created == 0, "a refused stack created something");
    Ok(())
}
