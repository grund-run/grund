use std::{io::Write, os::unix::fs::OpenOptionsExt, path::PathBuf};

use serde_json::{Value, json};

use super::super::SERVICE;
use crate::{
    api::Api,
    commands::{done, dry_run},
    context::Ctx,
    error::{CliError, CliResult, Code},
    output::Output,
};

pub(super) async fn run(
    ctx: &Ctx,
    api: &Api,
    (org, app, volume, id): (&str, &str, &str, &Value),
    (file, yes, preview): (PathBuf, bool, bool),
) -> CliResult<Output> {
    if preview {
        return Ok(dry_run(
            &[(
                format!("{SERVICE}/ExportBackupKey"),
                json!({"organisation": org, "app": app, "volumeId": id}),
            )],
            vec![
                json!({"path": file.display().to_string(), "before": "absent", "after": "private key file (mode 0600)"}),
            ],
        ));
    }
    ctx.confirm(
        yes,
        &format!(
            "Export {app}/{volume}'s backup decryption password to {}",
            file.display()
        ),
    )?;
    let answer = api
        .call(
            &format!("{SERVICE}/ExportBackupKey"),
            json!({"organisation": org, "app": app, "volumeId": id}),
        )
        .await?;
    let key = answer["repositoryPassword"]
        .as_str()
        .ok_or_else(|| CliError::new(Code::Failed, "the instance returned no backup key"))?;
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&file)?;
    out.write_all(key.as_bytes())?;
    out.sync_all()?;
    Ok(done(format!(
        "Saved the backup key to {} (mode 0600).",
        file.display()
    )))
}
