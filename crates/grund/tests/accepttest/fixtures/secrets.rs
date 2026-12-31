use std::time::{Duration, Instant};

use base64::Engine;
use serde_json::{Value, json};

use super::{Given, Then, When};

pub async fn secrets(when: &When, then: &Then, method: &str, body: Value) -> anyhow::Result<Value> {
    when.calling(
        &format!("/grund.secret.v1.SecretService/{method}"),
        &body.to_string(),
    )
    .await?;
    then.json()
}

pub async fn stacks(when: &When, then: &Then, method: &str, body: Value) -> anyhow::Result<Value> {
    when.calling(
        &format!("/grund.stack.v1.StackService/{method}"),
        &body.to_string(),
    )
    .await?;
    then.json()
}

pub fn set_secret(org: &str, name: &str, value: &str) -> Value {
    let value = base64::engine::general_purpose::STANDARD.encode(value);
    json!({"organisation": org, "name": name, "value": value})
}

pub async fn ready_stack(when: &When, then: &Then, org: &str, name: &str) -> anyhow::Result<Value> {
    let started = Instant::now();
    loop {
        let value = stacks(
            when,
            then,
            "GetStack",
            json!({"organisation": org, "name": name}),
        )
        .await?;
        let stack = &value["stack"];
        if stack["status"] == "ready" && stack["operation"].as_str().is_none_or(str::is_empty) {
            return Ok(stack.clone());
        }
        anyhow::ensure!(
            stack["status"] != "halted" && started.elapsed() < Duration::from_secs(60),
            "{stack}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

impl Given {
    pub async fn a_member_of(&self, when: &When, org: &str) -> anyhow::Result<(When, Then)> {
        let (guest, guest_when, guest_then) = self.testcase.another_browser();
        let member = guest.a_signed_in_account().await?;
        when.inviting(org, &member.email, "member").await?;
        let subject = format!("Join {org} on grund");
        let link = guest_when
            .the_mailed_link(&member.email, &subject, "/invite?token=")
            .await?;
        guest_when.visiting(&link).await?;
        let token = guest.last_token()?;
        guest_when
            .submitting_on_current_page("/invite", &[("token", &token)])
            .await?;
        guest_then.redirects_to(&format!("/{org}"))?;
        Ok((guest_when, guest_then))
    }
}
