use anyhow::{Context, ensure};
use serde_json::json;

use crate::accepttest::{
    fixtures::{random_hex, ready_stack},
    org_secret_case::{case, until_env},
};

#[tokio::test]
async fn a_stack_with_only_app_secrets_pins_and_runs_as_before() -> anyhow::Result<()> {
    let Some(case) = case(true).await? else {
        return Ok(());
    };
    let agent = case.agent.as_ref().context("machine")?;
    let own = format!("own-{}", random_hex(8));
    let launch = json!({"secrets": [{"service": "web", "name": "api-key", "value": own}]});
    case.deploy("plain", "own", launch).await?;
    case.then.status(200)?;
    let plain = ready_stack(&case.when, &case.then, &case.org, "plain").await?;
    until_env(agent, &own).await?;
    let own_pin = json!([{"name": "api-key", "version": 1}]);
    ensure!(
        case.pins("plain").await? == own_pin,
        "an app pin has no source field"
    );
    let again = json!({"expectedVersion": plain["version"]});
    case.deploy("plain", "again", again).await?;
    case.then.status(200)?;
    ready_stack(&case.when, &case.then, &case.org, "plain").await?;
    ensure!(
        case.pins("plain").await? == own_pin,
        "a redeploy keeps the app pin"
    );
    let fixture = &case.given.testcase.fixture;
    let touched = fixture
        .count("SELECT count(*) FROM grund_organisation_secret_audit")
        .await?
        + fixture
            .count("SELECT count(*) FROM grund_organisation_secrets")
            .await?;
    ensure!(
        touched == 0,
        "an app-only stack touched organisation secrets"
    );
    case.unlogged(&[&own])
}
