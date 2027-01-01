use clap::Subcommand;
use serde_json::json;
use uuid::Uuid;

mod export;

use super::{POINTS, SERVICE, find};
use crate::{
    api::Api,
    commands::dry_run,
    context::Ctx,
    error::{CliError, CliResult},
    output::Output,
};

#[derive(Debug, Subcommand)]
pub enum BackupsAction {
    #[command(
        about = "Show the S3 destination and latest successful verification (never credentials)"
    )]
    Status,
    #[command(
        about = "Set an app volume's S3-compatible destination; read the secret access key from stdin"
    )]
    Set {
        #[arg(long, required = true)]
        endpoint: String,
        #[arg(long, required = true)]
        bucket: String,
        #[arg(long, required = true)]
        access_key_id: String,
        #[arg(long, help = "Reuse this key for a safe retry")]
        idempotency_key: Option<String>,
        #[arg(
            long,
            help = "Show a redacted request without reading the secret or changing anything"
        )]
        dry_run: bool,
    },
    #[command(about = "List only completed and verified recovery points")]
    Points,
    #[command(
        about = "Export the repository password to a new private file for independent recovery"
    )]
    ExportKey {
        #[arg(long, required = true, value_name = "PATH")]
        file: std::path::PathBuf,
        #[arg(long, help = "Do not ask; needed when nobody can be asked")]
        yes: bool,
        #[arg(
            long,
            help = "Show the redacted request without reading or writing the key"
        )]
        dry_run: bool,
    },
}

pub(super) async fn run(
    ctx: &Ctx,
    api: &Api,
    org: &str,
    (app, volume): (String, String),
    action: BackupsAction,
) -> CliResult<Output> {
    let row = find(api, org, &app, &volume).await?;
    let id = &row["volumeId"];
    match action {
        BackupsAction::Status => {
            let answer = api
                .call(
                    &format!("{SERVICE}/GetBackupDestination"),
                    json!({"organisation": org, "app": app, "volumeId": id}),
                )
                .await?;
            Ok(Output::fields(answer["destination"].clone()))
        }
        BackupsAction::Set {
            endpoint,
            bucket,
            access_key_id,
            idempotency_key,
            dry_run: preview,
        } => {
            let current = api
                .call(
                    &format!("{SERVICE}/GetBackupDestination"),
                    json!({"organisation": org, "app": app, "volumeId": id}),
                )
                .await?;
            let mut request = json!({
                "organisation": org,
                "app": app,
                "volumeId": id,
                "expectedVersion": current["destination"]["version"],
                "idempotencyKey": idempotency_key.unwrap_or_else(|| Uuid::now_v7().to_string()),
                "endpoint": endpoint,
                "bucket": bucket,
                "accessKeyId": access_key_id,
            });
            if preview {
                request["secretAccessKey"] = json!("<read from stdin; redacted>");
                return Ok(dry_run(
                    &[(format!("{SERVICE}/SetBackupDestination"), request)],
                    vec![],
                ));
            }
            let secret = ctx.read_stdin("S3 secret access key")?;
            let secret = secret.trim_end_matches(['\r', '\n']);
            if secret.is_empty() {
                return Err(CliError::usage(
                    "the S3 secret access key on stdin is empty",
                ));
            }
            request["secretAccessKey"] = json!(secret);
            let answer = api
                .call(&format!("{SERVICE}/SetBackupDestination"), request)
                .await?;
            Ok(Output::fields(answer["destination"].clone()))
        }
        BackupsAction::Points => {
            let answer = api
                .call(
                    &format!("{SERVICE}/ListRecoveryPoints"),
                    json!({"organisation": org, "app": app, "volumeId": id}),
                )
                .await?;
            Ok(Output::table(answer, "/points", POINTS))
        }
        BackupsAction::ExportKey {
            file,
            yes,
            dry_run: preview,
        } => export::run(ctx, api, (org, &app, &volume, id), (file, yes, preview)).await,
    }
}
