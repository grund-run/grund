use std::time::{Duration, Instant};

use anyhow::{Context, ensure};
use serde_json::{Value, json};

use crate::accepttest::{
    apps::{Agent, a_machine},
    fixtures::{FakeRegistry, Given, Then, When, secrets, set_secret, stacks, testcase_configured},
};

fn file(name: &str, image: &str) -> String {
    format!(
        "stack:\n  name: {name}\n  services:\n    web:\n      image: {image}\n      secrets:\n        API_KEY: api-key\n      resources:\n        memory: 64 MiB\n        cpu: 0.1\n      release:\n        min_ready: 0\n        ready_deadline: 30\n        drain: 1\n"
    )
}

pub(super) fn has_env(agent: &Agent, value: &str) -> bool {
    agent.containers().iter().any(|c| {
        c["spec"]["env"]
            .as_array()
            .is_some_and(|env| env.contains(&json!(["API_KEY", value])))
    })
}

pub(super) async fn until_env(agent: &Agent, value: &str) -> anyhow::Result<()> {
    let started = Instant::now();
    while !has_env(agent, value) {
        ensure!(
            started.elapsed() < Duration::from_secs(60),
            "no copy has API_KEY={value}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Ok(())
}

pub(super) struct Case {
    pub given: Given,
    pub when: When,
    pub then: Then,
    pub org: String,
    pub image: String,
    pub agent: Option<Agent>,
    _registry: FakeRegistry,
}

pub(super) async fn case(machine: bool) -> anyhow::Result<Option<Case>> {
    let registry = FakeRegistry::start().await?;
    let config = [("GRUND_INSECURE_REGISTRIES", registry.host.as_str())];
    let Some((given, when, then)) = testcase_configured(&config).await? else {
        return Ok(None);
    };
    let org = given.a_signed_in_account().await?.username;
    let agent = if machine {
        Some(a_machine(&when, &then, &org, "stack-box").await?)
    } else {
        None
    };
    registry.publish("acme/web", "1");
    let image = registry.image("acme/web", "1");
    Ok(Some(Case {
        given,
        when,
        then,
        org,
        image,
        agent,
        _registry: registry,
    }))
}

impl Case {
    pub async fn set(&self, value: &str) -> anyhow::Result<()> {
        secrets(
            &self.when,
            &self.then,
            "SetSecret",
            set_secret(&self.org, "api-key", value),
        )
        .await?;
        self.then.status(200)?;
        Ok(())
    }

    pub async fn deploy(&self, name: &str, key: &str, extra: Value) -> anyhow::Result<Value> {
        let mut body = json!({"organisation": self.org, "idempotencyKey": key, "yaml": file(name, &self.image)});
        body.as_object_mut()
            .context("request")?
            .extend(extra.as_object().cloned().unwrap_or_default());
        stacks(&self.when, &self.then, "DeployStack", body).await
    }

    pub async fn pins(&self, stack: &str) -> anyhow::Result<Value> {
        let url = self.given.testcase.fixture.database_url().context("db")?;
        let mut connection = <sqlx::PgConnection as sqlx::Connection>::connect(&url).await?;
        let state: Value = sqlx::query_scalar("SELECT state FROM grund_stacks WHERE name = $1")
            .bind(stack)
            .fetch_one(&mut connection)
            .await?;
        let revision = state["desired_revision"].to_string();
        let service = &state["revisions"][&revision]["services"]["web"];
        Ok(service["release"]["secret_versions"].clone())
    }

    pub fn unlogged(&self, values: &[&str]) -> anyhow::Result<()> {
        let server = self.given.testcase.fixture.log();
        let agent = self.agent.as_ref().map(|agent| agent.dir.join("agent.log"));
        let agent = agent.and_then(|path| std::fs::read_to_string(path).ok());
        for value in values {
            ensure!(!server.contains(value), "the server log carries a value");
            let leaked = agent.as_ref().is_some_and(|log| log.contains(value));
            ensure!(!leaked, "the agent log carries a value");
        }
        Ok(())
    }
}
