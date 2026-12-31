use serde_json::json;
use uuid::Uuid;

use super::{DeployArgs, finish, launch_secrets, read_definition, rpc, version};
use crate::{api::Api, context::Ctx, error::CliResult, output::Output};

pub(super) async fn deploy(
    ctx: &Ctx,
    api: &Api,
    org: &str,
    mut args: DeployArgs,
) -> CliResult<Output> {
    let (yaml, definition) = read_definition(&args.file)?;
    let preview_request = json!({"organisation": org, "yaml": yaml, "service": args.service.as_deref().unwrap_or_default(), "refreshTemplate": args.refresh_template.as_deref().unwrap_or_default()});
    let preview = api
        .call(&rpc("PreviewStack"), preview_request.clone())
        .await?;
    if args.mutation.dry_run {
        return Ok(Output::fields(preview));
    }
    let expected = match args.mutation.expected_version {
        Some(expected) => expected,
        None if preview["preview"].is_object()
            && preview["preview"]["expectedVersion"].is_null() =>
        {
            0
        }
        None => version(&preview["preview"]["expectedVersion"])?,
    };
    if expected == 0 && !args.secrets_stdin {
        for (service, definition) in &definition.services {
            for name in definition.app.secrets.values() {
                let target = format!("{service}/{name}");
                if !args.secrets.contains(&target) {
                    args.secrets.push(target);
                }
            }
        }
    }
    let secrets = launch_secrets(ctx, &args)?;
    let mut input = preview_request;
    input["idempotencyKey"] = json!(
        args.mutation
            .idempotency_key
            .clone()
            .unwrap_or_else(|| Uuid::now_v7().to_string())
    );
    if expected > 0 || args.mutation.expected_version.is_some() {
        input["expectedVersion"] = json!(expected.to_string());
    }
    input["secrets"] = json!(secrets);
    input["confirmedRemovals"] = json!(args.confirmed_removals);
    let answer = api.call(&rpc("DeployStack"), input).await?;
    finish(ctx, &api, &org, answer, &args.mutation, false).await
}
