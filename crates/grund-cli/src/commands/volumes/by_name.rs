use serde_json::{Value, json};

use super::{SERVICE, VolumesAction};
use crate::{api::Api, commands::dry_run, context::Ctx, error::CliResult, output::Output};

const VOLUMES: &[(&str, &str)] = &[
    ("NAME", "/volumeName"),
    ("STATE", "/lifecycle"),
    ("STACK", "/stack"),
    ("SERVICE", "/service"),
    ("APP", "/app"),
    ("MOUNT", "/name"),
    ("RECLAIM", "/reclaim"),
    ("MACHINE", "/machineId"),
    ("BACKUP", "/backup"),
    ("RESTORABLE UNTIL", "/purgeAfter"),
];

async fn named(api: &Api, org: &str, volume: &str) -> CliResult<Value> {
    let answer = api
        .call(
            &format!("{SERVICE}/GetVolume"),
            json!({"organisation": org, "volume": volume}),
        )
        .await?;
    Ok(answer["volume"].clone())
}

async fn change(
    api: &Api,
    (org, volume): (&str, &str),
    method: &str,
    extra: Value,
    preview: bool,
) -> CliResult<Result<Output, (String, Value)>> {
    let row = named(api, org, volume).await?;
    let mut request = json!({
        "organisation": org,
        "volume": volume,
        "expectedVersion": row["version"],
    });
    if let (Some(request), Some(extra)) = (request.as_object_mut(), extra.as_object()) {
        request.extend(extra.clone());
    }
    let procedure = format!("{SERVICE}/{method}");
    if preview {
        return Ok(Ok(dry_run(&[(procedure, request)], vec![])));
    }
    Ok(Err((procedure, request)))
}

async fn send(api: &Api, (procedure, request): (String, Value)) -> CliResult<Output> {
    let answer = api.call(&procedure, request).await?;
    Ok(Output::fields(answer["volume"].clone()))
}

pub(super) async fn route(
    ctx: &Ctx,
    api: &Api,
    org: &str,
    action: VolumesAction,
) -> CliResult<Result<Output, VolumesAction>> {
    let (volume, method, extra, preview) = match action {
        VolumesAction::List {
            app: None,
            lifecycle,
            stack,
        } => {
            let request = json!({"organisation": org, "lifecycle": lifecycle.unwrap_or_default(), "stack": stack.unwrap_or_default()});
            let answer = api.call(&format!("{SERVICE}/ListVolumes"), request).await?;
            return Ok(Ok(Output::table(answer, "/volumes", VOLUMES)));
        }
        VolumesAction::Show {
            target,
            volume: None,
        } => return Ok(Ok(Output::fields(named(api, org, &target).await?))),
        VolumesAction::Delete {
            target,
            volume: None,
            yes,
            dry_run,
        } => {
            let call = change(api, (org, &target), "DeleteVolume", json!({}), dry_run).await?;
            let call = match call {
                Ok(preview) => return Ok(Ok(preview)),
                Err(call) => call,
            };
            ctx.confirm(yes, &format!("Delete volume {target}; its data stays restorable until the configured deadline (seven days by default)"))?;
            return send(api, call).await.map(Ok);
        }
        VolumesAction::Undelete {
            target,
            volume: None,
            dry_run,
        } => (target, "RestoreVolume", json!({}), dry_run),
        VolumesAction::Free { volume, dry_run } => (volume, "FreeVolume", json!({}), dry_run),
        VolumesAction::Reclaim {
            volume,
            policy,
            dry_run,
        } => (
            volume,
            "SetVolumeReclaim",
            json!({"reclaim": policy}),
            dry_run,
        ),
        other => return Ok(Err(other)),
    };
    match change(api, (org, &volume), method, extra, preview).await? {
        Ok(preview) => Ok(Ok(preview)),
        Err(call) => send(api, call).await.map(Ok),
    }
}
