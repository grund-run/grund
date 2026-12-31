//! `grund forest connect`: connects an organisation to Forest once per
//! environment (grund-docs design/declarative-stacks.md §1). It makes a
//! `release` token and prints the `forest destination create` command for
//! the `forest/generic@1` destination that holds it as sensitive metadata.
//! The token appears only in that command (with --output json, only in
//! `grundToken`), never on stderr.

use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::{
    commands::{Noun, dry_run},
    context::Ctx,
    error::{CliError, CliResult},
    output::{Output, progress},
};

#[cfg(test)]
mod tests;

const CREATE_TOKEN: &str = "grund.token.v1.TokenService/CreateToken";

/// `grund forest`.
pub type ForestCommand = Noun<ForestAction>;

/// What `grund forest` does.
#[derive(Debug, Subcommand)]
pub enum ForestAction {
    #[command(
        about = "Make a release token for --org and print the forest destination create command that holds it"
    )]
    Connect(ConnectArgs),
}

/// `grund forest connect`.
#[derive(Debug, Args)]
pub struct ConnectArgs {
    /// The Forest environment, such as dev or prod
    #[arg(long, value_name = "ENV")]
    pub env: String,
    /// The destination's name. Default: grund-<org>
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
    /// The release token's lifetime.
    #[arg(long, value_name = "DAYS", value_parser = ["7", "30", "90", "365"], default_value = "365")]
    pub days: String,
    /// The Forest organisation. Default: $FOREST_ORG
    #[arg(long, value_name = "ORG")]
    pub forest_org: Option<String>,
    /// Show the request instead of sending it.
    #[arg(long)]
    pub dry_run: bool,
    /// The provider_url. Default: $GRUND_PROVIDER_URL
    #[arg(long, value_name = "URL")]
    pub provider_url: Option<String>,
}

/// Runs `grund forest connect`.
pub async fn run(ctx: &Ctx, action: ForestAction) -> CliResult<Output> {
    let ForestAction::Connect(args) = action;
    let org = ctx
        .global
        .org
        .as_deref()
        .map(|org| org.trim().to_ascii_lowercase())
        .filter(|org| !org.is_empty())
        .ok_or_else(|| {
            CliError::usage("pass --org <slug>, the organisation Forest releases into").field("org")
        })?;
    let name = args.name.clone().unwrap_or_else(|| format!("grund-{org}"));
    let request = json!({
        "organisation": org,
        "name": format!("forest {name} {}", args.env),
        "lifetimeDays": args.days.parse::<u32>().unwrap_or(365),
        "scope": "TOKEN_SCOPE_RELEASE",
    });
    if args.dry_run {
        return Ok(dry_run(&[(CREATE_TOKEN.to_string(), request)], vec![]));
    }
    let api = ctx.api()?;
    let answer = api.call(CREATE_TOKEN, request).await?;
    let connection = json!({
        "organisation": org,
        "environment": args.env,
        "name": name,
        "instanceUrl": api.origin(),
        "tokenId": answer["token"]["tokenId"],
        "expiresAt": answer["token"]["expiresAt"],
        "grundToken": answer["secret"],
    });
    if args.forest_org.is_none() || args.provider_url.is_none() {
        progress(
            ctx.format,
            "Set FOREST_ORG and GRUND_PROVIDER_URL before running it, or pass --forest-org and --provider-url.",
        );
    }
    let text = command(&args, &connection);
    Ok(Output::with_text(connection, text))
}

/// The `forest destination create` command for `connection`, one flag a line.
pub fn command(args: &ConnectArgs, connection: &Value) -> String {
    let field = |key: &str| connection[key].as_str().unwrap_or_default().to_string();
    let forest_org = args
        .forest_org
        .as_deref()
        .map_or_else(|| "\"$FOREST_ORG\"".to_string(), quote);
    let provider = args.provider_url.as_deref().map_or_else(
        || "\"provider_url=$GRUND_PROVIDER_URL\"".to_string(),
        |url| quote(&format!("provider_url={url}")),
    );
    let lines = [
        "forest destination create".to_string(),
        format!("--organisation {forest_org}"),
        format!("--name {}", quote(&field("name"))),
        format!("--environment {}", quote(&field("environment"))),
        "--type forest/generic@1".to_string(),
        format!("--metadata {provider}"),
        format!(
            "--metadata {}",
            quote(&format!("instance_url={}", field("instanceUrl")))
        ),
        format!(
            "--metadata {}",
            quote(&format!("grund_org={}", field("organisation")))
        ),
        format!(
            "--metadata {}",
            quote(&format!("grund_token={}", field("grundToken")))
        ),
        "--sensitive grund_token".to_string(),
    ];
    format!("{}\n", lines.join(" \\\n  "))
}

/// `text` as one POSIX shell word: as is when it is plain, else single-quoted.
pub fn quote(text: &str) -> String {
    let plain = !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&b));
    if plain {
        return text.to_string();
    }
    format!("'{}'", text.replace('\'', r"'\''"))
}
