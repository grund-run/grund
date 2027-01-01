use clap::Args;
use serde_json::{Value, json};
use uuid::Uuid;

use super::create::{refused, send};
use crate::{api::Api, error::CliResult, output::Output};

#[derive(Debug, Args)]
pub struct AttachArgs {
    #[arg(help = "Volume name, or the app for the app-owned form")]
    target: String,
    #[arg(help = "App volume; omit to attach an organisation volume to a stack")]
    volume: Option<String>,
    #[arg(help = "Machine ID for the app-owned form")]
    machine: Option<String>,
    #[arg(long, help = "Stack whose file gains the claim")]
    stack: Option<String>,
    #[arg(long, help = "Service of that stack that mounts the volume")]
    service: Option<String>,
    #[arg(long, help = "Mount key under the service's volumes")]
    mount: Option<String>,
    #[arg(long, help = "Container path; defaults to the volume's own path")]
    path: Option<String>,
    #[arg(long, help = "Show the request instead of sending it")]
    dry_run: bool,
    #[arg(long, help = "Reuse this key to retry the same change safely")]
    idempotency_key: Option<String>,
}

#[derive(Debug, Args)]
pub struct DetachArgs {
    #[arg(help = "Volume name, or the app for the app-owned form")]
    target: String,
    #[arg(help = "App volume; omit to detach an organisation volume from its stack")]
    volume: Option<String>,
    #[arg(long, help = "Show the request instead of sending it")]
    dry_run: bool,
    #[arg(long, help = "Reuse this key to retry the same change safely")]
    idempotency_key: Option<String>,
}

fn key(key: Option<String>) -> String {
    key.unwrap_or_else(|| Uuid::now_v7().to_string())
}

pub(super) fn attach_request(org: &str, args: AttachArgs) -> CliResult<Value> {
    let needed = |value: Option<String>, flag: &str| {
        value.ok_or_else(|| refused(&format!("attaching to a stack needs --{flag}")))
    };
    Ok(json!({
        "organisation": org,
        "volume": args.target,
        "stack": needed(args.stack, "stack")?,
        "service": needed(args.service, "service")?,
        "mount": needed(args.mount, "mount")?,
        "path": args.path.unwrap_or_default(),
        "idempotencyKey": key(args.idempotency_key),
    }))
}

async fn by_app(
    api: &Api,
    org: &str,
    (app, volume): (&str, &str),
    extra: Value,
) -> CliResult<Value> {
    let row = super::find(api, org, app, volume).await?;
    let mut request = json!({
        "organisation": org,
        "app": app,
        "volumeId": row["volumeId"],
        "expectedVersion": row["version"],
    });
    if let (Some(request), Some(extra)) = (request.as_object_mut(), extra.as_object()) {
        request.extend(extra.clone());
    }
    Ok(request)
}

pub(super) async fn attach(api: &Api, org: &str, args: AttachArgs) -> CliResult<Output> {
    let preview = args.dry_run;
    let shown = if args.volume.is_some() { "/volume" } else { "" };
    let request = match (&args.volume, &args.machine) {
        (None, None) => attach_request(org, args)?,
        (Some(volume), Some(machine)) => {
            if args.stack.is_some() || args.service.is_some() || args.mount.is_some() {
                return Err(refused(
                    "--stack, --service and --mount attach an organisation volume: grund volume attach NAME --stack S --service SVC --mount KEY",
                ));
            }
            let machine = json!({"machineId": machine});
            by_app(api, org, (&args.target, volume), machine).await?
        }
        _ => return Err(refused("the app form names APP VOLUME MACHINE")),
    };
    send(api, "AttachVolume", request, (preview, shown)).await
}

pub(super) async fn detach(api: &Api, org: &str, args: DetachArgs) -> CliResult<Output> {
    let preview = args.dry_run;
    let (request, shown) = match &args.volume {
        None => {
            let key = key(args.idempotency_key);
            let request =
                json!({"organisation": org, "volume": args.target, "idempotencyKey": key});
            (request, "")
        }
        Some(volume) => (
            by_app(api, org, (&args.target, volume), json!({})).await?,
            "/volume",
        ),
    };
    send(api, "DetachVolume", request, (preview, shown)).await
}

#[cfg(test)]
mod tests;
