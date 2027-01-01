use serde_json::{Value, json};

use super::{Mutation, StacksAction, finish, get, request, rpc, version};
use crate::{api::Api, commands::dry_run, context::Ctx, error::CliResult, output::Output};

struct Call {
    name: String,
    options: Mutation,
    method: &'static str,
    extra: Value,
    yes: bool,
}

pub(super) async fn mutate(
    ctx: &Ctx,
    api: &Api,
    org: &str,
    action: StacksAction,
) -> CliResult<Output> {
    let Call {
        name,
        options,
        method,
        extra,
        yes,
    } = call(action);
    let expected = match options.expected_version {
        Some(expected) => expected,
        None => version(&get(api, org, &name).await?["stack"]["version"])?,
    };
    let mut input = request(org, &name, expected, &options);
    if let (Some(input), Value::Object(extra)) = (input.as_object_mut(), extra) {
        input.extend(extra.into_iter().filter(|(_, value)| !value.is_null()));
    }
    if options.dry_run {
        return Ok(dry_run(&[(rpc(method), input)], vec![]));
    }
    let deleting = method == "DeleteStack";
    if deleting {
        ctx.confirm(yes, &delete_prompt(&name, input["deleteVolumes"] == true))?;
    }
    let answer = api.call(&rpc(method), input).await?;
    finish(ctx, api, org, answer, &options, deleting).await
}

fn call(action: StacksAction) -> Call {
    let (name, options, method, extra, yes) = match action {
        StacksAction::Restart {
            stack,
            service,
            mutation,
        } => (
            stack,
            mutation,
            "RestartStack",
            json!({"service": service}),
            false,
        ),
        StacksAction::Rollback {
            stack,
            revision,
            mutation,
        } => (
            stack,
            mutation,
            "RollbackStack",
            json!({"revision": revision}),
            false,
        ),
        StacksAction::Delete {
            stack,
            yes,
            delete_volumes,
            mutation,
        } => {
            let extra = json!({"deleteVolumes": delete_volumes.then_some(true)});
            (stack, mutation, "DeleteStack", extra, yes)
        }
        StacksAction::Restore { stack, mutation } => {
            (stack, mutation, "RestoreStack", json!({}), false)
        }
        _ => unreachable!(),
    };
    Call {
        name,
        options,
        method,
        extra,
        yes,
    }
}

fn delete_prompt(name: &str, all: bool) -> String {
    if all {
        format!("Delete stack {name}, stop all its services and delete its volumes")
    } else {
        format!("Delete stack {name} and stop all its services; retained volumes are kept")
    }
}
