//! The calls behind `grund secret`: a value read from stdin or a file and
//! sent base64-encoded, never shown back, and a preview that redacts it.

use std::path::PathBuf;

use serde_json::{Value, json};

use crate::{
    api::Api,
    commands::{done, dry_run},
    context::Ctx,
    error::{CliError, CliResult},
    output::Output,
};

const SERVICE: &str = "grund.secret.v1.SecretService";

fn value(ctx: &Ctx, from_file: Option<&std::path::Path>, keep_newline: bool) -> CliResult<String> {
    let mut value = match from_file {
        Some(path) => std::fs::read_to_string(path).map_err(|error| {
            CliError::usage(format!("read {}: {error}", path.display())).field("from-file")
        })?,
        None => ctx.read_stdin("The secret's value")?,
    };
    if !keep_newline && value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }
    if value.is_empty() {
        return Err(
            CliError::usage("the value is empty: give it on stdin or with --from-file")
                .field("stdin"),
        );
    }
    Ok(value)
}

fn preview(method: &str, request: Value) -> Output {
    dry_run(&[(format!("{SERVICE}/{method}"), request)], vec![])
}

/// The secret service, for one organisation.
pub struct Client {
    pub api: Api,
    pub org: String,
}

impl Client {
    /// One procedure of the service.
    pub async fn call(&self, method: &str, request: Value) -> CliResult<Value> {
        self.api.call(&format!("{SERVICE}/{method}"), request).await
    }

    /// `grund secret set`.
    pub async fn set(
        &self,
        ctx: &Ctx,
        name: String,
        from_file: Option<PathBuf>,
        keep_newline: bool,
        dry_run: bool,
    ) -> CliResult<Output> {
        let value = value(ctx, from_file.as_deref(), keep_newline)?;
        let encoded =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, value.as_bytes());
        let mut request = json!({"organisation": self.org, "name": name, "value": "<redacted>"});
        if dry_run {
            return Ok(preview("SetSecret", request));
        }
        request["value"] = json!(encoded);
        Ok(Output::fields(self.call("SetSecret", request).await?))
    }

    /// `grund secret rename`.
    pub async fn rename(&self, name: String, new_name: String, dry_run: bool) -> CliResult<Output> {
        let request = json!({"organisation": self.org, "name": name, "newName": new_name});
        if dry_run {
            return Ok(preview("RenameSecret", request));
        }
        self.call("RenameSecret", request).await?;
        Ok(done(format!("Renamed the secret {name} to {new_name}.")))
    }

    /// `grund secret delete`.
    pub async fn delete(
        &self,
        ctx: &Ctx,
        name: String,
        yes: bool,
        dry_run: bool,
    ) -> CliResult<Output> {
        let request = json!({"organisation": self.org, "name": name});
        if dry_run {
            return Ok(preview("DeleteSecret", request));
        }
        ctx.confirm(
            yes,
            &format!("Delete the secret {name} and every version of it"),
        )?;
        self.call("DeleteSecret", request).await?;
        Ok(done(format!("Deleted the secret {name}.")))
    }

    /// `grund secret prune`.
    pub async fn prune(
        &self,
        ctx: &Ctx,
        name: String,
        keep: u32,
        yes: bool,
        dry_run: bool,
    ) -> CliResult<Output> {
        let request = json!({"organisation": self.org, "name": name, "keep": keep});
        if dry_run {
            return Ok(preview("PruneSecret", request));
        }
        ctx.confirm(
            yes,
            &format!("Remove versions of {name} older than the newest {keep}"),
        )?;
        Ok(Output::fields(self.call("PruneSecret", request).await?))
    }
}
