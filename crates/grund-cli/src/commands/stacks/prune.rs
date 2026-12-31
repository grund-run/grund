use clap::Args;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{api::Api, commands::dry_run, context::Ctx, error::CliResult, output::Output};

#[derive(Debug, Args)]
pub struct PruneArgs {
    #[arg(
        long,
        value_name = "PROJECT",
        help = "The Forest project that owns the stacks"
    )]
    pub owner: String,
    #[arg(
        long,
        value_name = "DESTINATION",
        help = "The Forest destination it deploys them to"
    )]
    pub destination: String,
    #[arg(
        long,
        value_name = "ORG",
        help = "Only this Forest organisation's project; default any"
    )]
    pub forest_org: Option<String>,
    #[arg(long, help = "Do not ask; required without an interactive terminal")]
    pub yes: bool,
    #[arg(long, help = "Show the request without sending it")]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct PurgeOrphanArgs {
    #[arg(value_name = "STACK")]
    pub stack: String,
    #[arg(
        value_name = "SERVICE",
        help = "One orphaned service; default every orphan of the stack"
    )]
    pub service: Option<String>,
    #[arg(long, help = "Do not ask; required without an interactive terminal")]
    pub yes: bool,
    #[arg(long, help = "Show the request without sending it")]
    pub dry_run: bool,
}

pub fn prune_request(org: &str, args: &PruneArgs, key: &str) -> Value {
    json!({
        "organisation": org,
        "owner": {
            "forestOrganisation": args.forest_org.as_deref().unwrap_or_default(),
            "project": args.owner,
            "destination": args.destination,
        },
        "all": true,
        "idempotencyKey": key,
    })
}

pub async fn prune(ctx: &Ctx, api: &Api, org: &str, args: PruneArgs) -> CliResult<Output> {
    let input = prune_request(org, &args, &Uuid::now_v7().to_string());
    let rpc = super::rpc("PruneStacks");
    if args.dry_run {
        return Ok(dry_run(&[(rpc, input)], vec![]));
    }
    let question = format!(
        "Delete every stack {} deploys to {}; their volumes are kept as orphans",
        args.owner, args.destination
    );
    ctx.confirm(args.yes, &question)?;
    Ok(Output::fields(api.call(&rpc, input).await?))
}

pub async fn purge_orphan(
    ctx: &Ctx,
    api: &Api,
    org: &str,
    args: PurgeOrphanArgs,
) -> CliResult<Output> {
    let service = args.service.as_deref().unwrap_or_default();
    let input = json!({"organisation": org, "name": args.stack, "service": service});
    let rpc = super::rpc("PurgeOrphan");
    if args.dry_run {
        return Ok(dry_run(&[(rpc, input)], vec![]));
    }
    let what = args.service.as_deref().map_or("every orphan".into(), |s| {
        format!("the orphaned service {s}")
    });
    let question = format!("Erase {what} of stack {} and its volumes", args.stack);
    ctx.confirm(args.yes, &question)?;
    Ok(Output::fields(api.call(&rpc, input).await?))
}
