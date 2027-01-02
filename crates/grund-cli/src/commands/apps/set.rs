use serde_json::json;

use super::*;
use crate::{
    api::Api,
    commands::{changes, dry_run},
    context::{Ctx, set_if},
    error::{CliError, CliResult, Code},
    output::Output,
};

pub(super) async fn set(ctx: &Ctx, api: &Api, org: &str, args: SetArgs) -> CliResult<Output> {
    let app = args.app.clone();
    match &args.item {
        SetItem::Copies { copies } => {
            let request = json!({"organisation": org, "name": app, "copies": copies});
            if args.dry_run {
                let current = get_app(api, org, &app).await?;
                return Ok(dry_run(
                    &[(format!("{SERVICE}/Scale"), request)],
                    changes(
                        "/settings/copies",
                        &current["app"]["settings"]["copies"],
                        &json!(copies),
                    ),
                ));
            }
            let answer = api.call(&format!("{SERVICE}/Scale"), request).await?;
            Ok(Output::fields(answer))
        }
        SetItem::Placement { .. } | SetItem::AutoRollback { .. } => {
            let current = get_app(api, org, &app).await?;
            let before = current["app"]["settings"].clone();
            let mut settings = before.clone();
            edit_settings(&mut settings, &args.item)?;
            let request = json!({"organisation": org, "name": app, "settings": settings});
            if args.dry_run {
                return Ok(dry_run(
                    &[(format!("{SERVICE}/ConfigureApp"), request)],
                    changes("/settings", &before, &settings),
                ));
            }
            let answer = api
                .call(&format!("{SERVICE}/ConfigureApp"), request)
                .await?;
            Ok(Output::fields(answer))
        }
        item => {
            let newest = releases(api, org, &app)
                .await?
                .into_iter()
                .next()
                .ok_or_else(|| {
                    CliError::new(
                        Code::Conflict,
                        format!("{app} has no release to change yet"),
                    )
                    .hint(format!(
                        "deploy it first: grund app deploy {app} --image REF"
                    ))
                })?;
            let before = newest["spec"].clone();
            let mut spec = before.clone();
            edit_spec(&mut spec, item)?;
            let mut request = json!({"organisation": org, "name": app, "spec": spec});
            set_if(&mut request, "note", args.note.clone().unwrap_or_default());
            if args.dry_run {
                let mut preview = request.clone();
                preview["dryRun"] = json!(true);
                let answer = api.call(&format!("{SERVICE}/Deploy"), preview).await?;
                let mut result = dry_run(
                    &[(format!("{SERVICE}/Deploy"), request)],
                    changes("/spec", &before, &answer["release"]["spec"]),
                );
                result.value["release"] = answer["release"].clone();
                return Ok(result);
            }
            let answer = api.call(&format!("{SERVICE}/Deploy"), request).await?;
            let mut result = json!({"app": app, "release": answer["release"].clone()});
            if args.wait {
                result["rollout"] =
                    wait(ctx, api, org, &app, &answer["release"], args.timeout).await?;
            }
            Ok(Output::fields(result))
        }
    }
}
