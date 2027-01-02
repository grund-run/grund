use serde_json::json;

use super::*;
use crate::{
    api::Api,
    commands::dry_run,
    context::Ctx,
    error::{CliError, CliResult},
    output::Output,
};

pub(super) async fn secret(
    ctx: &Ctx,
    api: &Api,
    org: &str,
    action: SecretsAction,
) -> CliResult<Output> {
    match action {
        SecretsAction::List { app } => {
            let answer = get_app(api, org, &app).await?;
            let secrets = answer["app"]["secrets"].clone();
            Ok(Output::table(
                json!({"secrets": if secrets.is_null() { json!([]) } else { secrets }}),
                "/secrets",
                SECRETS,
            ))
        }
        SecretsAction::Set {
            app,
            secret,
            keep_newline,
            dry_run: preview,
        } => {
            let value = secret_value(ctx, keep_newline)?;
            let request = json!({
                "organisation": org,
                "name": app,
                "secret": secret,
                "value": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, value.as_bytes()),
            });
            if preview {
                let mut shown = request.clone();
                shown["value"] = json!("<redacted>");
                return Ok(dry_run(&[(format!("{SERVICE}/SetSecret"), shown)], vec![]));
            }
            let answer = api.call(&format!("{SERVICE}/SetSecret"), request).await?;
            Ok(Output::fields(answer))
        }
    }
}

fn secret_value(ctx: &Ctx, keep_newline: bool) -> CliResult<String> {
    let mut value = ctx.read_stdin("The secret's value")?;
    if !keep_newline && value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }
    if value.is_empty() {
        return Err(
            CliError::usage("stdin is empty: give the secret's value on stdin").field("stdin"),
        );
    }
    Ok(value)
}
