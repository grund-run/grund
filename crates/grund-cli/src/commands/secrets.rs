//! `grund secret`: the organisation's secrets, which its stacks' services
//! take by name, over `grund.secret.v1.SecretService`. A value is read from
//! stdin or `--from-file`, never from an argument, and never printed.

use std::path::PathBuf;

use clap::Subcommand;
use serde_json::json;

use crate::{
    commands::{Noun, secret_calls::Client},
    context::Ctx,
    error::CliResult,
    output::Output,
};

/// `grund secret`.
pub type SecretsCommand = Noun<SecretsAction>;

/// What `grund secret` does.
#[derive(Debug, Subcommand)]
pub enum SecretsAction {
    #[command(about = "The organisation's secrets: names and versions, never values")]
    List,
    #[command(about = "Store a new version of a secret, read from stdin or a file")]
    Set {
        #[arg(value_name = "NAME", help = "[a-z0-9][a-z0-9-]{0,62}")]
        name: String,
        #[arg(
            long,
            value_name = "PATH",
            help = "Read the value from this file, not stdin"
        )]
        from_file: Option<PathBuf>,
        #[arg(long, help = "Keep a final newline; by default one is dropped")]
        keep_newline: bool,
        #[arg(
            long,
            help = "Show the request (the value redacted) instead of sending it"
        )]
        dry_run: bool,
    },
    #[command(about = "Give a secret no live release uses a new name")]
    Rename {
        #[arg(value_name = "NAME")]
        name: String,
        #[arg(value_name = "NEW_NAME")]
        new_name: String,
        #[arg(long, help = "Show the request instead of sending it")]
        dry_run: bool,
    },
    #[command(about = "Delete a secret no live release uses, with every version")]
    Delete {
        #[arg(value_name = "NAME")]
        name: String,
        #[arg(long, help = "Do not ask; needed when nobody can be asked")]
        yes: bool,
        #[arg(long, help = "Show the request instead of sending it")]
        dry_run: bool,
    },
    #[command(about = "Remove older versions no live release pins")]
    Prune {
        #[arg(value_name = "NAME")]
        name: String,
        #[arg(
            long,
            value_name = "N",
            default_value_t = 5,
            help = "How many of the newest versions to keep"
        )]
        keep: u32,
        #[arg(long, help = "Do not ask; needed when nobody can be asked")]
        yes: bool,
        #[arg(long, help = "Show the request instead of sending it")]
        dry_run: bool,
    },
}

const SECRETS: &[(&str, &str)] = &[
    ("NAME", "/name"),
    ("VERSION", "/version"),
    ("BY", "/updatedBy"),
    ("UPDATED", "/updatedAt"),
];

/// Runs a `grund secret` verb.
pub async fn run(ctx: &Ctx, action: SecretsAction) -> CliResult<Output> {
    let api = ctx.api()?;
    let org = ctx.org(&api).await?;
    let client = Client { api, org };
    match action {
        SecretsAction::List => {
            let answer = client
                .call("ListSecrets", json!({"organisation": client.org}))
                .await?;
            Ok(Output::table(answer, "/secrets", SECRETS))
        }
        SecretsAction::Set {
            name,
            from_file,
            keep_newline,
            dry_run,
        } => {
            client
                .set(ctx, name, from_file, keep_newline, dry_run)
                .await
        }
        SecretsAction::Rename {
            name,
            new_name,
            dry_run,
        } => client.rename(name, new_name, dry_run).await,
        SecretsAction::Delete { name, yes, dry_run } => {
            client.delete(ctx, name, yes, dry_run).await
        }
        SecretsAction::Prune {
            name,
            keep,
            yes,
            dry_run,
        } => client.prune(ctx, name, keep, yes, dry_run).await,
    }
}
