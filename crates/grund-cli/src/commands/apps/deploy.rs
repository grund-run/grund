use std::path::PathBuf;

use serde_json::{Value, json};

use super::*;
use crate::{
    api::Api,
    context::Ctx,
    error::{CliError, CliResult, Code},
    output::Output,
};

pub(super) async fn exists(api: &Api, org: &str, app: &str) -> CliResult<bool> {
    match get_app(api, org, app).await {
        Ok(_) => Ok(true),
        Err(error) if error.code == Code::NotFound => {
            api.call(&format!("{SERVICE}/ListApps"), json!({"organisation": org}))
                .await?;
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

pub(super) async fn deploy(ctx: &Ctx, api: &Api, org: &str, args: DeployArgs) -> CliResult<Output> {
    let targets = sources(&args)?;
    if args.expected_version.is_some() && (targets.len() != 1 || args.copies.is_some()) {
        return Err(CliError::usage(
            "--expected-version needs one app and cannot be combined with --copies",
        )
        .field("expected_version"));
    }
    let mut results = Vec::new();
    for (app, source) in targets {
        results.push(release(ctx, api, org, &args, (&app, &source)).await?);
    }
    if args.follow.wait && !args.dry_run {
        follow(ctx, api, org, &mut results, args.follow.timeout).await?;
    }
    Ok(Output::table(
        json!({"apps": results}),
        "/apps",
        &[
            ("APP", "/app"),
            ("RELEASE", "/release/number"),
            ("IMAGE", "/release/spec/image"),
            ("CREATED", "/created"),
            ("ROLLOUT", "/rollout/state"),
        ],
    ))
}

/// Each app to deploy with what it deploys: a spec from flags, or the file
/// as written, for the instance to validate.
fn sources(args: &DeployArgs) -> CliResult<Vec<(String, Value)>> {
    if let Some(image) = &args.image {
        let app = args.app.clone().ok_or_else(|| {
            CliError::usage("with --image, name the app: grund app deploy APP --image REF")
                .field("app")
        })?;
        return Ok(vec![(app, json!({"spec": spec_from_flags(args, image)?}))]);
    }
    let path = args
        .file
        .clone()
        .unwrap_or_else(|| PathBuf::from("grund.yaml"));
    let text = file::read(&path)?;
    let apps = file::targets(&path, &text, args.app.as_deref())?;
    Ok(apps
        .into_iter()
        .map(|app| (app, json!({"grundYaml": text})))
        .collect())
}

async fn follow(
    ctx: &Ctx,
    api: &Api,
    org: &str,
    results: &mut [Value],
    timeout: u64,
) -> CliResult<()> {
    let mut failed = None;
    for entry in results {
        let app = entry["app"].as_str().unwrap_or_default().to_string();
        match wait(ctx, api, org, &app, &entry["release"], timeout).await {
            Ok(rollout) => entry["rollout"] = rollout,
            Err(error) => {
                failed.get_or_insert(error);
            }
        }
    }
    failed.map_or(Ok(()), Err)
}
