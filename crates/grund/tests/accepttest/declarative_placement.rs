use anyhow::ensure;
use serde_json::json;

use crate::accepttest::{
    declarative_stacks::{owner, release},
    fixtures::{FakeRegistry, testcase_configured},
    stacks::{token, token_call},
};

#[tokio::test]
async fn a_release_into_an_organisation_without_a_machine_creates_nothing() -> anyhow::Result<()> {
    let registry = FakeRegistry::start().await?;
    let Some((given, when, then)) =
        testcase_configured(&[("GRUND_INSECURE_REGISTRIES", &registry.host)]).await?
    else {
        return Ok(());
    };
    let org = given.a_signed_in_account().await?.username;
    registry.publish("acme/web", "1");
    let bearer = token(&when, &then, &org, "forest", "TOKEN_SCOPE_RELEASE", &[]).await?;
    let image = registry.image("acme/web", "1");
    let yaml = format!(
        "stack:\n  name: ordered\n  services:\n    web:\n      image: {image}\n      resources:\n        memory: 64 MiB\n        cpu: 0.1\n"
    );
    let body = release(yaml, "intent-1", owner("keystone", "r-1"));
    let answer = token_call(&when, &then, &bearer, "DeployStack", body).await?;
    then.status(400)?.connect_code("failed_precondition")?;
    ensure!(
        answer["message"] == format!("no eligible machine in org {org}"),
        "{answer}"
    );
    let listed = token_call(
        &when,
        &then,
        &bearer,
        "ListStacks",
        json!({"organisation":org}),
    )
    .await?;
    ensure!(
        listed["stacks"].as_array().is_none_or(Vec::is_empty),
        "{listed}"
    );
    Ok(())
}
