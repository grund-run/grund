use std::time::{Duration, Instant};

use anyhow::{Context, ensure};
use serde_json::{Value, json};

use crate::accepttest::{release_tokens::Forest, stack_lifecycle::call};

pub(super) const VOLUME: &str = "      volumes:\n        data:\n          path: /data\n";
pub(super) const KEEP: &str = "      prune: false\n";

pub(super) fn service(f: &Forest, name: &str, extra: &str) -> String {
    let image = f.registry.image("acme/web", "1");
    format!(
        "    {name}:\n      image: {image}\n{extra}      resources:\n        memory: 64 MiB\n        cpu: 0.1\n      release:\n        min_ready: 0\n        ready_deadline: 30\n        drain: 1\n"
    )
}

pub(super) fn file(name: &str, services: &[String]) -> String {
    format!("stack:\n  name: {name}\n  services:\n{}", services.concat())
}

pub(super) async fn stack(f: &Forest, name: &str) -> anyhow::Result<Value> {
    let body = json!({"organisation":f.org,"name":name});
    let value = call(&f.when, &f.then, "GetStack", body).await?;
    f.then.status(200)?;
    Ok(value["stack"].clone())
}

pub(super) async fn deleted(f: &Forest, name: &str) -> anyhow::Result<Value> {
    let started = Instant::now();
    loop {
        let stack = stack(f, name).await?;
        if stack["status"] == "deleted" {
            return Ok(stack);
        }
        ensure!(started.elapsed() < Duration::from_secs(60), "{stack}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

pub(super) fn volume<'a>(stack: &'a Value, service: &str) -> anyhow::Result<&'a Value> {
    stack["volumes"]
        .as_array()
        .and_then(|volumes| volumes.iter().find(|v| v["service"] == service))
        .with_context(|| format!("no {service} volume: {stack}"))
}

pub(super) fn names(stack: &Value) -> Vec<String> {
    let services = stack["services"].as_array().cloned().unwrap_or_default();
    let mut names: Vec<String> = services
        .iter()
        .filter_map(|s| s["name"].as_str().map(str::to_owned))
        .collect();
    names.sort();
    names
}
