use anyhow::ensure;
use serde_json::{Value, json};

use crate::accepttest::{
    apps::{Agent, a_machine},
    fixtures::{FakeRegistry, Given, Then, When, testcase_configured},
    stacks::{token, token_call},
};

pub(super) struct Forest {
    pub(super) given: Given,
    pub(super) when: When,
    pub(super) then: Then,
    pub(super) client: When,
    pub(super) result: Then,
    pub(super) org: String,
    pub(super) bearer: String,
    pub(super) registry: FakeRegistry,
    pub(super) _agent: Agent,
}

impl Forest {
    pub(super) async fn start() -> anyhow::Result<Option<Self>> {
        let registry = FakeRegistry::start().await?;
        let Some((given, when, then)) =
            testcase_configured(&[("GRUND_INSECURE_REGISTRIES", &registry.host)]).await?
        else {
            return Ok(None);
        };
        let org = given.a_signed_in_account().await?.username;
        let _agent = a_machine(&when, &then, &org, "stack-box").await?;
        registry.publish("acme/web", "1");
        registry.publish("acme/web", "2");
        let bearer = token(&when, &then, &org, "forest", "TOKEN_SCOPE_RELEASE", &[]).await?;
        let (_, client, result) = given.testcase.another_browser();
        Ok(Some(Forest {
            given,
            when,
            then,
            client,
            result,
            org,
            bearer,
            registry,
            _agent,
        }))
    }

    pub(super) fn stack(&self, tag: &str, worker: bool) -> String {
        let image = self.registry.image("acme/web", tag);
        let service = |name: &str| {
            format!(
                "    {name}:\n      image: {image}\n      resources:\n        memory: 64 MiB\n        cpu: 0.1\n      release:\n        min_ready: 0\n        ready_deadline: 30\n        drain: 1\n"
            )
        };
        let mut yaml = format!("stack:\n  name: ordered\n  services:\n{}", service("web"));
        if worker {
            yaml.push_str(&service("worker"));
        }
        yaml
    }

    pub(super) async fn ok(&self, method: &str, body: Value) -> anyhow::Result<Value> {
        let answer = token_call(&self.client, &self.result, &self.bearer, method, body).await?;
        self.result.status(200)?;
        Ok(answer)
    }

    pub(super) async fn refused(&self, rpc: &str, body: Value) -> anyhow::Result<()> {
        self.client
            .calling_with(rpc, &body.to_string(), &[("Authorization", &self.bearer)])
            .await?;
        self.result.status(403)?.connect_code("permission_denied")?;
        Ok(())
    }
}

#[tokio::test]
async fn only_owners_and_admins_make_release_tokens() -> anyhow::Result<()> {
    let Some((given, when, then)) = testcase_configured(&[]).await? else {
        return Ok(());
    };
    let owner = given.a_signed_in_account().await?;
    let org = owner.username.as_str();
    let (guest, guest_when, guest_then) = given.testcase.another_browser();
    let member = guest.a_signed_in_account().await?;
    when.inviting(org, &member.email, "member").await?;
    then.status(303)?;
    let subject = format!("Join {org} on grund");
    let link = guest_when
        .the_mailed_link(&member.email, &subject, "/invite?token=")
        .await?;
    guest_when.visiting(&link).await?;
    guest_then.status(200)?;
    let invite = guest.last_token()?;
    guest_when
        .submitting_on_current_page("/invite", &[("token", &invite)])
        .await?;
    guest_then.status(303)?;
    let request = json!({"organisation":org,"name":"forest","scope":"TOKEN_SCOPE_RELEASE"});
    guest_when
        .calling(
            "/grund.token.v1.TokenService/CreateToken",
            &request.to_string(),
        )
        .await?;
    guest_then.status(403)?.connect_code("permission_denied")?;
    token(
        &guest_when,
        &guest_then,
        org,
        "ci",
        "TOKEN_SCOPE_DEPLOY",
        &[],
    )
    .await?;

    let forest = token(&when, &then, org, "forest", "TOKEN_SCOPE_RELEASE", &[]).await?;
    let (_, client, result) = given.testcase.another_browser();
    client
        .calling_with(
            "/grund.token.v1.TokenService/GetCurrentToken",
            "{}",
            &[("Authorization", &forest)],
        )
        .await?;
    let current = result.status(200)?.json()?;
    ensure!(
        current["token"]["scope"] == "TOKEN_SCOPE_RELEASE" && current["organisation"] == org,
        "{current}"
    );
    Ok(())
}
