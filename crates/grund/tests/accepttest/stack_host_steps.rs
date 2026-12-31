use serde_json::{Value, json};

use std::time::{Duration, Instant};

use crate::accepttest::{
    domains::domain_call,
    fixtures::{Then, When, random_hex},
};

pub(super) fn site(image: &str, public: &str) -> String {
    format!(
        "stack:\n  name: site\n{public}  services:\n    web:\n      image: {image}\n      ports: [{{name: http, port: 8080, protocol: http}}]\n      env: {{PORT: '8080'}}\n      resources: {{memory: 64 MiB, cpu: 0.1}}\n      release: {{min_ready: 0, ready_deadline: 30, drain: 1}}\n"
    )
}

pub(super) fn public(hosts: Option<&[&str]>) -> String {
    match hosts {
        Some(hosts) => format!(
            "  public: {{service: web, port: http, hosts: [{}]}}\n",
            hosts.join(", ")
        ),
        None => "  public: {service: web, port: http}\n".into(),
    }
}

pub(super) async fn call(
    when: &When,
    then: &Then,
    method: &str,
    body: Value,
) -> anyhow::Result<Answer> {
    when.calling(
        &format!("/grund.stack.v1.StackService/{method}"),
        &body.to_string(),
    )
    .await?;
    let status = (200..600).find(|code| then.status(*code).is_ok());
    Ok((status.unwrap_or(0), then.json().unwrap_or_default()))
}

pub(super) type Answer = (u16, Value);

pub(super) async fn release(
    when: &When,
    then: &Then,
    org: &str,
    yaml: &str,
) -> anyhow::Result<[Answer; 2]> {
    let preview = call(
        when,
        then,
        "PreviewStack",
        json!({"organisation": org, "yaml": yaml}),
    )
    .await?;
    let mut body = json!({"organisation": org, "yaml": yaml, "idempotencyKey": random_hex(8)});
    if let Some(version) = preview.1["preview"]["expectedVersion"].as_str() {
        body["expectedVersion"] = json!(version);
    }
    Ok([preview, call(when, then, "DeployStack", body).await?])
}

pub(super) fn refused(answer: &Answer, words: &str) -> anyhow::Result<()> {
    let message = answer.1["message"].as_str().unwrap_or_default();
    anyhow::ensure!(
        answer.0 == 400 && message.contains(words),
        "wanted 400 {words}: {answer:?}"
    );
    Ok(())
}

pub(super) fn app_of(deployed: &Answer) -> anyhow::Result<String> {
    anyhow::ensure!(deployed.0 == 200, "deploy: {deployed:?}");
    let app = deployed.1["stack"]["services"][0]["appName"].as_str();
    Ok(app.unwrap_or_default().to_owned())
}

pub(super) async fn settled(when: &When, then: &Then, org: &str) -> anyhow::Result<Value> {
    let started = Instant::now();
    loop {
        let body = json!({"organisation": org, "name": "site"});
        let state = call(when, then, "GetStack", body).await?.1;
        let operation = state["stack"]["operation"].as_str();
        if state["stack"]["status"] == "ready" && operation.is_none_or(str::is_empty) {
            return Ok(state["stack"].clone());
        }
        anyhow::ensure!(
            state["stack"]["status"] != "halted" && started.elapsed() < Duration::from_secs(90),
            "the stack did not settle: {state}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

pub(super) async fn bound_by_hand(when: &When, then: &Then, body: Value) -> anyhow::Result<()> {
    for _ in 0..40 {
        let answer = domain_call(when, then, "BindDomain", body.clone()).await?;
        if answer.0 == 200 {
            return Ok(());
        }
        anyhow::ensure!(answer.0 == 409, "BindDomain: {answer:?}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    anyhow::bail!("BindDomain kept reporting a placement change")
}
