use std::path::PathBuf;

use serde_json::{Value, json};

use super::*;
use crate::{
    api::Api,
    context::{Ctx, set_if},
    error::{CliError, CliResult, Code},
    output::{self, Output},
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
    let note = args.note.clone().unwrap_or_default();
    let mut targets: Vec<(String, Value)> = Vec::new();
    if let Some(image) = &args.image {
        let app = args.app.clone().ok_or_else(|| {
            CliError::usage("with --image, name the app: grund app deploy APP --image REF")
                .field("app")
        })?;
        let spec = spec_from_flags(&args, image)?;
        targets.push((app, json!({"spec": spec})));
    } else {
        let path = args
            .file
            .clone()
            .unwrap_or_else(|| PathBuf::from("grund.yaml"));
        let text = std::fs::read_to_string(&path).map_err(|e| {
            CliError::usage(format!("cannot read {}: {e}", path.display()))
                .field("file")
                .hint("give the file with -f, or deploy from flags with --image")
        })?;
        let names = grund_config::app::file::declared_names(&text);
        let chosen = match &args.app {
            Some(app) => vec![app.clone()],
            None if names.is_empty() => {
                let problem = grund_config::app::file::parse_app(&text, "")
                    .err()
                    .map(|e| (e.field, e.problem))
                    .unwrap_or_else(|| ("grund.yaml".into(), "declares no apps".into()));
                return Err(CliError::new(
                    Code::Invalid,
                    format!("{}: {}", path.display(), problem.1),
                )
                .field(problem.0));
            }
            None => names,
        };
        for app in chosen {
            if let Err(e) = grund_config::app::file::parse_app(&text, &app) {
                return Err(CliError::new(
                    Code::Invalid,
                    format!("{}: {}", path.display(), e.problem),
                )
                .field(e.field));
            }
            targets.push((app, json!({"grundYaml": text})));
        }
    }
    if args.expected_version.is_some() && (targets.len() != 1 || args.copies.is_some()) {
        return Err(CliError::usage(
            "--expected-version needs one app and cannot be combined with --copies",
        )
        .field("expected_version"));
    }
    let mut results = Vec::new();
    for (app, source) in targets {
        let present = exists(api, org, &app).await?;
        if args.expected_version.is_some() && !present {
            return Err(CliError::new(
                Code::NotFound,
                format!("no existing app {app} in {org} for --expected-version"),
            )
            .field("expected_version"));
        }
        if !present && args.no_create {
            return Err(
                CliError::new(Code::NotFound, format!("no app {app} in {org}"))
                    .hint("leave out --no-create to make it"),
            );
        }
        let mut request = json!({"organisation": org, "name": app});
        for (key, value) in source.as_object().into_iter().flatten() {
            request[key] = value.clone();
        }
        set_if(&mut request, "note", note.clone());
        if let Some(expected) = args.expected_version {
            request["expectedVersion"] = json!(expected.to_string());
        }
        let mut create = json!({"organisation": org, "name": app});
        if let Some(copies) = args.copies {
            create["settings"] = json!({"copies": copies});
        }
        if args.dry_run {
            let mut calls = Vec::new();
            let mut entry = json!({"app": app, "dryRun": true});
            if !present {
                entry["created"] = json!(true);
                calls.push((format!("{SERVICE}/CreateApp"), create));
            } else if let Some(copies) = args.copies {
                calls.push((
                    format!("{SERVICE}/Scale"),
                    json!({"organisation": org, "name": app, "copies": copies}),
                ));
            }
            let mut preview = json!({
                "organisation": org,
                "name": app,
                "createIfMissing": !args.no_create,
            });
            for (key, value) in source.as_object().into_iter().flatten() {
                preview[key] = value.clone();
            }
            let answer = api
                .call(&format!("{SERVICE}/PreviewDeploy"), preview)
                .await?;
            entry["release"] = answer["release"].clone();
            entry["expectedVersion"] = answer["expectedVersion"].clone();
            entry["changes"] = json!(answer["changes"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|change| {
                    json!({
                        "path": format!("/{}", change["field"].as_str().unwrap_or_default()),
                        "before": change["beforeJson"].as_str().and_then(|s| serde_json::from_str::<Value>(s).ok()),
                        "after": change["afterJson"].as_str().and_then(|s| serde_json::from_str::<Value>(s).ok()),
                    })
                })
                .collect::<Vec<_>>());
            calls.push((format!("{SERVICE}/Deploy"), request));
            entry["calls"] = calls
                .into_iter()
                .map(|(rpc, request)| json!({"rpc": rpc, "request": request}))
                .collect();
            results.push(entry);
            continue;
        }
        if !present {
            api.call(&format!("{SERVICE}/CreateApp"), create).await?;
        } else if let Some(copies) = args.copies {
            api.call(
                &format!("{SERVICE}/Scale"),
                json!({"organisation": org, "name": app, "copies": copies}),
            )
            .await?;
        }
        let answer = api.call(&format!("{SERVICE}/Deploy"), request).await?;
        output::progress(
            ctx.format,
            &format!(
                "{app}: release {} made",
                answer["release"]["number"].as_u64().unwrap_or(0)
            ),
        );
        let mut entry = json!({"app": app, "release": answer["release"].clone()});
        if !present {
            entry["created"] = json!(true);
        }
        results.push(entry);
    }
    if args.follow.wait && !args.dry_run {
        let mut failed = None;
        for entry in &mut results {
            let app = entry["app"].as_str().unwrap_or_default().to_string();
            match wait(ctx, api, org, &app, &entry["release"], args.follow.timeout).await {
                Ok(rollout) => entry["rollout"] = rollout,
                Err(error) => {
                    failed.get_or_insert(error);
                }
            }
        }
        if let Some(error) = failed {
            return Err(error);
        }
    }
    let value = json!({"apps": results});
    Ok(Output::table(
        value,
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
