use std::time::Duration;

use serde_json::Value;

use super::*;
use crate::{
    api::Api,
    context::Ctx,
    error::{CliError, CliResult, Code},
    output,
};

pub(super) async fn wait(
    ctx: &Ctx,
    api: &Api,
    org: &str,
    app: &str,
    release: &Value,
    timeout: u64,
) -> CliResult<Value> {
    let number = release["number"].as_u64().unwrap_or(0);
    let deadline = std::time::Instant::now() + Duration::from_secs(timeout);
    let mut last = String::new();
    let mut live = if ctx.interactive {
        crate::attended::Live::start(6)
    } else {
        None
    };
    loop {
        let answer = get_app(api, org, app).await?;
        let app_now = &answer["app"];
        let rollout = &app_now["rollout"];
        let state = rollout["state"].as_str().unwrap_or_default();
        let to = rollout["toRelease"].as_u64().unwrap_or(0);
        let now = status(app_now);
        let line = format!(
            "{app}: release {number} {} ({} of {} copies ready)",
            match (to == number, state) {
                (true, "ROLLOUT_STATE_IN_PROGRESS") => "rolling out",
                (true, "ROLLOUT_STATE_SUCCEEDED") => "live",
                (true, "ROLLOUT_STATE_FAILED") => "failed",
                (true, "ROLLOUT_STATE_SUPERSEDED") => "superseded",
                _ => "waiting",
            },
            now["copiesReady"],
            now["copiesWanted"]
        );
        if let Some(view) = live.as_mut() {
            let copies: Vec<String> = app_now["replicas"]
                .as_array()
                .into_iter()
                .flatten()
                .take(6)
                .map(|copy| {
                    let observed = &copy["observed"];
                    format!(
                        "  {:<16} release {:<3} {}{}",
                        copy["machineName"].as_str().unwrap_or("unplaced"),
                        copy["release"].as_u64().unwrap_or(0),
                        observed["state"]
                            .as_str()
                            .unwrap_or("waiting for its machine")
                            .trim_start_matches("OBSERVED_STATE_")
                            .to_lowercase(),
                        if observed["ready"] == true {
                            ", ready"
                        } else {
                            ""
                        }
                    )
                })
                .collect();
            view.show(
                &line,
                now["copiesReady"].as_u64().unwrap_or(0),
                now["copiesWanted"].as_u64().unwrap_or(0),
                &copies,
            );
        } else if line != last {
            output::progress(ctx.format, &line);
        }
        last = line;
        if to == number {
            match state {
                "ROLLOUT_STATE_SUCCEEDED" => return Ok(rollout.clone()),
                "ROLLOUT_STATE_FAILED" | "ROLLOUT_STATE_SUPERSEDED" => {
                    let reason = rollout["reason"].as_str().unwrap_or("it did not go live");
                    let mut error = CliError::new(
                        Code::RolloutFailed,
                        format!("release {number} of {app} did not go live: {reason}"),
                    )
                    .hint(format!("grund app status {app} --json shows each copy"));
                    error.reason = state
                        .trim_start_matches("ROLLOUT_STATE_")
                        .to_ascii_lowercase();
                    return Err(error);
                }
                _ => {}
            }
        } else if app_now["currentRelease"].as_u64().unwrap_or(0) >= number
            && state != "ROLLOUT_STATE_IN_PROGRESS"
        {
            return Ok(rollout.clone());
        }
        if std::time::Instant::now() > deadline {
            return Err(CliError::new(
                Code::Unavailable,
                format!("release {number} of {app} was not live after {timeout} s"),
            )
            .hint("it is still rolling out; grund app status shows where it is"));
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}
