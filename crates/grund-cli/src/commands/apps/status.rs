use serde_json::{Value, json};

use super::*;
use crate::{api::Api, context::set_if, error::CliResult};

pub(super) async fn releases(api: &Api, org: &str, app: &str) -> CliResult<Vec<Value>> {
    let answer = api
        .call(
            &format!("{SERVICE}/ListReleases"),
            json!({"organisation": org, "name": app}),
        )
        .await?;
    Ok(answer["releases"].as_array().cloned().unwrap_or_default())
}

/// `grund.cli.v1.AppStatus` for an app as GetApp answers it.
pub fn status(app: &Value) -> Value {
    let current = app["currentRelease"].as_u64().unwrap_or(0);
    let wanted = app["settings"]["copies"].as_u64().unwrap_or(1);
    let replicas = app["replicas"].as_array().cloned().unwrap_or_default();
    let ready = replicas
        .iter()
        .filter(|r| {
            r["release"].as_u64() == Some(current)
                && r["state"].as_str().unwrap_or("REPLICA_STATE_RUNNING") == "REPLICA_STATE_RUNNING"
                && r["observed"]["ready"].as_bool() == Some(true)
        })
        .count() as u64;
    let rollout = app["rollout"].clone();
    let rollout_state = rollout["state"].as_str().unwrap_or_default();
    let health = if app["halted"].as_bool() == Some(true) {
        "halted"
    } else if rollout_state == "ROLLOUT_STATE_IN_PROGRESS" {
        "rolling_out"
    } else if rollout_state == "ROLLOUT_STATE_FAILED" {
        "failed"
    } else if current == 0 {
        "no_release"
    } else if ready < wanted {
        "degraded"
    } else {
        "live"
    };
    let mut status = json!({
        "app": app["name"].clone(),
        "health": health,
        "copiesWanted": wanted,
        "copiesReady": ready,
    });
    set_if(
        &mut status,
        "currentRelease",
        if current > 0 {
            json!(current)
        } else {
            Value::Null
        },
    );
    set_if(&mut status, "rollout", rollout);
    set_if(&mut status, "waiting", app["waiting"].clone());
    set_if(&mut status, "replicas", app["replicas"].clone());
    status
}
