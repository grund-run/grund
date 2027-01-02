//! One app's part of `grund app deploy`: create or scale it if asked, then
//! make the release. A file is previewed by the instance first, so a file the
//! instance refuses creates and scales nothing.

use serde_json::{Value, json};

use super::*;
use crate::{
    api::Api,
    context::{Ctx, set_if},
    error::{CliError, CliResult, Code},
    output,
};

pub(super) async fn release(
    ctx: &Ctx,
    api: &Api,
    org: &str,
    args: &DeployArgs,
    (app, source): (&str, &Value),
) -> CliResult<Value> {
    let present = exists(api, org, app).await?;
    refuse_absent(args, org, app, present)?;
    let mut request = merged(json!({"organisation": org, "name": app}), source);
    set_if(&mut request, "note", args.note.clone().unwrap_or_default());
    if let Some(expected) = args.expected_version {
        request["expectedVersion"] = json!(expected.to_string());
    }
    let mut calls = setup_calls(org, app, present, args.copies);
    if args.dry_run || source.get("grundYaml").is_some() {
        let preview = preview(api, org, (app, source), !args.no_create).await?;
        if args.dry_run {
            calls.push((format!("{SERVICE}/Deploy"), request));
            return Ok(dry_run_entry(app, present, calls, &preview));
        }
    }
    for (rpc, call) in calls {
        api.call(&rpc, call).await?;
    }
    let answer = api.call(&format!("{SERVICE}/Deploy"), request).await?;
    let number = answer["release"]["number"].as_u64().unwrap_or(0);
    output::progress(ctx.format, &format!("{app}: release {number} made"));
    let mut entry = json!({"app": app, "release": answer["release"].clone()});
    if !present {
        entry["created"] = json!(true);
    }
    Ok(entry)
}

fn refuse_absent(args: &DeployArgs, org: &str, app: &str, present: bool) -> CliResult<()> {
    if present {
        return Ok(());
    }
    if args.expected_version.is_some() {
        return Err(CliError::new(
            Code::NotFound,
            format!("no existing app {app} in {org} for --expected-version"),
        )
        .field("expected_version"));
    }
    if args.no_create {
        return Err(
            CliError::new(Code::NotFound, format!("no app {app} in {org}"))
                .hint("leave out --no-create to make it"),
        );
    }
    Ok(())
}

fn merged(mut request: Value, source: &Value) -> Value {
    for (key, value) in source.as_object().into_iter().flatten() {
        request[key] = value.clone();
    }
    request
}

/// CreateApp for a new app, or Scale for an existing one given --copies.
fn setup_calls(org: &str, app: &str, present: bool, copies: Option<u32>) -> Vec<(String, Value)> {
    let mut create = json!({"organisation": org, "name": app});
    if let Some(copies) = copies {
        create["settings"] = json!({"copies": copies});
    }
    match (present, copies) {
        (false, _) => vec![(format!("{SERVICE}/CreateApp"), create)],
        (true, Some(copies)) => vec![(
            format!("{SERVICE}/Scale"),
            json!({"organisation": org, "name": app, "copies": copies}),
        )],
        (true, None) => Vec::new(),
    }
}

async fn preview(
    api: &Api,
    org: &str,
    (app, source): (&str, &Value),
    create: bool,
) -> CliResult<Value> {
    let request = json!({"organisation": org, "name": app, "createIfMissing": create});
    api.call(&format!("{SERVICE}/PreviewDeploy"), merged(request, source))
        .await
}

fn dry_run_entry(app: &str, present: bool, calls: Vec<(String, Value)>, answer: &Value) -> Value {
    let mut entry = json!({"app": app, "dryRun": true});
    if !present {
        entry["created"] = json!(true);
    }
    entry["release"] = answer["release"].clone();
    entry["expectedVersion"] = answer["expectedVersion"].clone();
    entry["changes"] = answer["changes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|change| {
            let value = |key: &str| {
                change[key]
                    .as_str()
                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
            };
            json!({
                "path": format!("/{}", change["field"].as_str().unwrap_or_default()),
                "before": value("beforeJson"),
                "after": value("afterJson"),
            })
        })
        .collect();
    entry["calls"] = calls
        .into_iter()
        .map(|(rpc, request)| json!({"rpc": rpc, "request": request}))
        .collect();
    entry
}
