use clap::Args;
use serde_json::{Value, json};
use uuid::Uuid;

use super::SERVICE;
use crate::{
    api::Api,
    commands::dry_run,
    error::{CliError, CliResult, Code},
    output::Output,
};

#[derive(Debug, Args)]
pub struct CreateArgs {
    #[arg(help = "Volume name, or the app for the app-owned form")]
    target: String,
    #[arg(help = "App volume name; omit to create an organisation volume")]
    name: Option<String>,
    #[arg(
        long,
        help = "Mount path inside the app; required by the app-owned form"
    )]
    path: Option<String>,
    #[arg(long, help = "Own machine that holds an organisation volume")]
    machine: Option<String>,
    #[arg(long, value_parser = ["retain", "delete"], help = "What happens when the claim ends")]
    reclaim: Option<String>,
    #[arg(
        long,
        help = "Existing absolute host directory; requires the machine owner's local allowlist"
    )]
    source: Option<String>,
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=4096), help = "Hosted block volume capacity in GiB (1 to 4096); omit for an own-machine directory")]
    size_gib: Option<u64>,
    #[arg(long, help = "Show the request instead of sending it")]
    dry_run: bool,
    #[arg(
        long,
        help = "Request daily backup; not protected until an S3 destination and verified recovery point exist"
    )]
    backup: bool,
    #[arg(long, help = "Reuse this key to retry the same creation safely")]
    idempotency_key: Option<String>,
}

pub(super) fn refused(message: &str) -> CliError {
    CliError::new(Code::Usage, message.to_owned())
}

pub(super) fn request(org: &str, args: CreateArgs) -> CliResult<Value> {
    let key = args
        .idempotency_key
        .unwrap_or_else(|| Uuid::now_v7().to_string());
    let shared = json!({
        "organisation": org,
        "source": args.source.unwrap_or_default(),
        "idempotencyKey": key,
        "backup": args.backup,
    });
    let extra = match args.name {
        None => {
            if args.path.is_some() || args.size_gib.is_some() {
                return Err(refused(
                    "--path and --size-gib belong to the app form: grund volume create APP NAME --path PATH",
                ));
            }
            let machine = args
                .machine
                .ok_or_else(|| refused("an organisation volume needs --machine"))?;
            json!({"volume": args.target, "machine": machine, "reclaim": args.reclaim.unwrap_or_default()})
        }
        Some(name) => {
            if args.machine.is_some() || args.reclaim.is_some() {
                return Err(refused(
                    "--machine and --reclaim belong to the organisation form: grund volume create NAME --machine M",
                ));
            }
            let path = args
                .path
                .ok_or_else(|| refused("an app volume needs --path"))?;
            json!({"app": args.target, "name": name, "path": path, "sizeGib": args.size_gib.unwrap_or_default()})
        }
    };
    let mut request = shared;
    if let (Some(request), Some(extra)) = (request.as_object_mut(), extra.as_object()) {
        request.extend(extra.clone());
    }
    Ok(request)
}

pub(super) async fn send(
    api: &Api,
    method: &str,
    request: Value,
    (preview, shown): (bool, &str),
) -> CliResult<Output> {
    let procedure = format!("{SERVICE}/{method}");
    if preview {
        return Ok(dry_run(&[(procedure, request)], vec![]));
    }
    let answer = api.call(&procedure, request).await?;
    Ok(Output::fields(
        answer.pointer(shown).cloned().unwrap_or(answer),
    ))
}

pub(super) async fn run(api: &Api, org: &str, args: CreateArgs) -> CliResult<Output> {
    let preview = args.dry_run;
    let request = request(org, args)?;
    send(api, "CreateVolume", request, (preview, "/volume")).await
}

#[cfg(test)]
mod tests;
