//! App-owned, own-machine volumes over `grund.volume.v1.VolumeService`.
//! A volume's identity survives releases and machine detachment. Deleting
//! an app stops its volumes immediately; managed data is erased after the
//! recovery window, never customer-owned host paths.

use std::fmt::Write as _;

use clap::Subcommand;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    api::Api,
    commands::{Noun, dry_run},
    context::Ctx,
    error::{CliError, CliResult, Code},
    output::Output,
};

mod backups;
mod by_name;
mod create;

pub use backups::BackupsAction;

const SERVICE: &str = "grund.volume.v1.VolumeService";

pub type VolumesCommand = Noun<VolumesAction>;

#[derive(Debug, Subcommand)]
pub enum VolumesAction {
    #[command(about = "List the organisation's volumes by name, or an app's volumes")]
    List {
        #[arg(help = "An app, for its volumes including detached ones")]
        app: Option<String>,
        #[arg(long, conflicts_with = "app", value_parser = ["available", "attached", "released", "deleting"])]
        lifecycle: Option<String>,
        #[arg(
            long,
            conflicts_with = "app",
            help = "Only the volumes this stack claims or last claimed"
        )]
        stack: Option<String>,
    },
    #[command(about = "Show a volume by name, or an app's volume and its measured usage")]
    Show {
        #[arg(value_name = "VOLUME|APP")]
        target: String,
        #[arg(help = "After an app, that app's volume")]
        volume: Option<String>,
    },
    #[command(about = "Forget a released volume's last claim; it becomes available to any stack")]
    Free {
        volume: String,
        #[arg(long)]
        dry_run: bool,
    },
    #[command(about = "Set whether a volume is kept (retain) or deleted when its claim ends")]
    Reclaim {
        volume: String,
        #[arg(value_parser = ["retain", "delete"])]
        policy: String,
        #[arg(long)]
        dry_run: bool,
    },
    #[command(
        about = "Create an organisation volume on an own machine, or an app-owned directory or hosted block volume"
    )]
    Create(create::CreateArgs),
    #[command(
        about = "Attach a detached app volume to an eligible machine after fencing the former writer"
    )]
    Attach {
        app: String,
        volume: String,
        machine: String,
        #[arg(long)]
        dry_run: bool,
    },
    #[command(about = "Detach an app volume; the app waits rather than moving automatically")]
    Detach {
        app: String,
        volume: String,
        #[arg(long)]
        dry_run: bool,
    },
    #[command(about = "S3 destination and verified recovery points for one app volume")]
    Backups {
        app: String,
        volume: String,
        #[command(subcommand)]
        action: BackupsAction,
    },
    #[command(
        about = "Request an asynchronous restore into a NEW app-owned directory or hosted block volume"
    )]
    Restore {
        app: String,
        volume: String,
        snapshot: String,
        #[arg(
            long,
            required = true,
            help = "New volume name, distinct from the source"
        )]
        name: String,
        #[arg(long, required = true, help = "Container path of the new volume")]
        path: String,
        #[arg(
            long,
            required = true,
            help = "Eligible target machine ID; hosted restores stay on the snapshot's physical host"
        )]
        machine: String,
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        dry_run: bool,
    },
    #[command(
        about = "Accept losing a hosted volume's bytes; replacement uses a NEW volume name and ID"
    )]
    AcceptEmpty {
        app: String,
        volume: String,
        #[arg(long, help = "Do not ask for confirmation")]
        yes: bool,
        #[arg(long)]
        dry_run: bool,
    },
    #[command(about = "Restore the SAME pending-deletion volume before its purge deadline")]
    Undelete {
        #[arg(value_name = "VOLUME|APP")]
        target: String,
        #[arg(help = "After an app, that app's volume")]
        volume: Option<String>,
        #[arg(long)]
        dry_run: bool,
    },
    #[command(
        about = "Stop an unused volume now; recoverable until its configured deadline (seven days by default)"
    )]
    Delete {
        #[arg(value_name = "VOLUME|APP")]
        target: String,
        #[arg(help = "After an app, that app's volume")]
        volume: Option<String>,
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        dry_run: bool,
    },
    #[command(
        about = "Permanently purge an already deleted volume now, without waiting seven days"
    )]
    Purge {
        app: String,
        volume: String,
        #[arg(long, required = true, help = "Audit reason (1-512 bytes)")]
        reason: String,
        #[arg(long, help = "Do not ask for confirmation")]
        yes: bool,
        #[arg(long)]
        dry_run: bool,
    },
}

const VOLUMES: &[(&str, &str)] = &[
    ("NAME", "/name"),
    ("ID", "/volumeId"),
    ("PATH", "/path"),
    ("SIZE GiB (0=directory)", "/sizeGib"),
    ("STATE", "/status"),
    ("MACHINE", "/machineId"),
    ("MEASURED BYTES", "/measuredBytes"),
    ("RESTORABLE UNTIL", "/purgeAfter"),
    ("LOST HOST", "/lostHostName"),
    ("LOST AT", "/lostAt"),
    ("COMPLETED SNAPSHOT", "/lostSnapshotId"),
];

const POINTS: &[(&str, &str)] = &[
    ("SNAPSHOT", "/snapshotId"),
    ("COMPLETED", "/completedAt"),
    ("RESTORE VERIFIED", "/verifiedAt"),
];

async fn find(api: &Api, org: &str, app: &str, volume: &str) -> CliResult<Value> {
    let answer = api
        .call(
            &format!("{SERVICE}/ListVolumes"),
            json!({"organisation": org, "app": app}),
        )
        .await?;
    answer["volumes"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|row| row["name"] == volume || row["volumeId"] == volume)
        .cloned()
        .ok_or_else(|| {
            CliError::new(Code::NotFound, format!("no volume {volume} in {org}/{app}"))
                .hint(format!("grund volume list {app}"))
        })
}

fn volume_status_output(volume: Value) -> Output {
    let output = Output::fields(volume);
    let row = &output.value;
    let name = row["name"].as_str().unwrap_or_default();
    if row["restoreStatus"] != "completed"
        || !matches!(row["status"].as_str(), Some("available" | "attached"))
        || !row["lostHostName"].as_str().unwrap_or_default().is_empty()
        || name.is_empty()
    {
        return output;
    }
    let selection = grund_config::stack::data_volume_yaml_line(name);
    let mut text = output.render(crate::output::Format::Text);
    writeln!(
        text,
        "\nRestore completed; the app is not switched automatically.\nFor a template service, set this line under that service in its stack YAML:\n  {selection}\nSave the stack file, then deploy it with grund stacks deploy -f <stack-file>."
    )
    .expect("write cutover guidance");
    Output::with_text(output.value, text)
}

pub async fn run(ctx: &Ctx, action: VolumesAction) -> CliResult<Output> {
    let api = ctx.api()?;
    let org = ctx.org(&api).await?;
    let action = match by_name::route(ctx, &api, &org, action).await? {
        Ok(output) => return Ok(output),
        Err(action) => action,
    };
    match action {
        VolumesAction::List { app: Some(app), .. } => {
            let answer = api
                .call(
                    &format!("{SERVICE}/ListVolumes"),
                    json!({"organisation": org, "app": app}),
                )
                .await?;
            Ok(Output::table(answer, "/volumes", VOLUMES))
        }
        VolumesAction::Show {
            target: app,
            volume: Some(volume),
        } => {
            let row = find(&api, &org, &app, &volume).await?;
            let answer = api
                .call(
                    &format!("{SERVICE}/GetVolumeStatus"),
                    json!({"organisation": org, "app": app, "volumeId": row["volumeId"]}),
                )
                .await?;
            Ok(volume_status_output(answer["volume"].clone()))
        }
        VolumesAction::Create(args) => create::run(&api, &org, args).await,
        VolumesAction::Attach {
            app,
            volume,
            machine,
            dry_run: preview,
        } => {
            let row = find(&api, &org, &app, &volume).await?;
            let request = json!({
                "organisation": org,
                "app": app,
                "volumeId": row["volumeId"],
                "machineId": machine,
                "expectedVersion": row["version"],
            });
            if preview {
                return Ok(dry_run(
                    &[(format!("{SERVICE}/AttachVolume"), request)],
                    vec![],
                ));
            }
            let answer = api
                .call(&format!("{SERVICE}/AttachVolume"), request)
                .await?;
            Ok(Output::fields(answer["volume"].clone()))
        }
        VolumesAction::Detach {
            app,
            volume,
            dry_run: preview,
        } => {
            let row = find(&api, &org, &app, &volume).await?;
            let request = json!({
                "organisation": org,
                "app": app,
                "volumeId": row["volumeId"],
                "expectedVersion": row["version"],
            });
            if preview {
                return Ok(dry_run(
                    &[(format!("{SERVICE}/DetachVolume"), request)],
                    vec![],
                ));
            }
            let answer = api
                .call(&format!("{SERVICE}/DetachVolume"), request)
                .await?;
            Ok(Output::fields(answer["volume"].clone()))
        }
        VolumesAction::Backups {
            app,
            volume,
            action,
        } => backups::run(ctx, &api, &org, (app, volume), action).await,
        VolumesAction::Restore {
            app,
            volume,
            snapshot,
            name,
            path,
            machine,
            yes,
            dry_run: preview,
        } => {
            let source = find(&api, &org, &app, &volume).await?;
            let request = json!({
                "organisation": org,
                "app": app,
                "sourceVolumeId": source["volumeId"],
                "snapshotId": snapshot,
                "newVolumeName": name,
                "targetContainerPath": path,
                "targetMachineId": machine,
                "confirmNewVolume": true,
                "expectedVersion": source["version"],
                "idempotencyKey": Uuid::now_v7().to_string(),
            });
            if preview {
                return Ok(dry_run(
                    &[(format!("{SERVICE}/RestoreRecoveryPoint"), request)],
                    vec![],
                ));
            }
            ctx.confirm(
                yes,
                &format!(
                    "Restore verified point {snapshot} for {app}/{volume} to a NEW app-owned volume {name} on machine {machine}; the source remains untouched"
                ),
            )?;
            let answer = api
                .call(&format!("{SERVICE}/RestoreRecoveryPoint"), request)
                .await?;
            let output = Output::fields(answer);
            let mut text = output.render(crate::output::Format::Text);
            text.push_str(&format!(
                "\nRestore requested; completion is asynchronous. Check the new volume with grund volumes show {app} {name} before changing the app. The source is unchanged; the app is not switched automatically.\n"
            ));
            Ok(Output::with_text(output.value, text))
        }
        VolumesAction::AcceptEmpty {
            app,
            volume,
            yes,
            dry_run: preview,
        } => {
            let row = find(&api, &org, &app, &volume).await?;
            if row["status"] != "lost" {
                return Err(CliError::new(
                    Code::Failed,
                    "only a declared lost hosted volume can be accepted empty",
                ));
            }
            let name = row["name"].as_str().unwrap_or_default();
            let request = json!({
                "organisation": org, "app": app,
                "volumeId": row["volumeId"],
                "expectedVersion": row["version"],
                "confirmVolumeName": name,
            });
            if preview {
                return Ok(dry_run(
                    &[(format!("{SERVICE}/AcceptEmptyLostVolume"), request)],
                    vec![],
                ));
            }
            ctx.confirm(
                yes,
                &format!("Accept that {app}/{name} on lost host {} cannot supply its old bytes; create a NEW app-owned volume and redeploy explicitly", row["lostHostName"].as_str().unwrap_or("unknown")),
            )?;
            let answer = api
                .call(&format!("{SERVICE}/AcceptEmptyLostVolume"), request)
                .await?;
            Ok(Output::fields(answer["volume"].clone()))
        }
        VolumesAction::Undelete {
            target: app,
            volume: Some(volume),
            dry_run: preview,
        } => {
            let row = find(&api, &org, &app, &volume).await?;
            let request = json!({
                "organisation": org,
                "app": app,
                "volumeId": row["volumeId"],
                "expectedVersion": row["version"],
            });
            if preview {
                return Ok(dry_run(
                    &[(format!("{SERVICE}/RestoreVolume"), request)],
                    vec![],
                ));
            }
            let answer = api
                .call(&format!("{SERVICE}/RestoreVolume"), request)
                .await?;
            Ok(Output::fields(answer["volume"].clone()))
        }
        VolumesAction::Purge {
            app,
            volume,
            reason,
            yes,
            dry_run: preview,
        } => {
            let row = find(&api, &org, &app, &volume).await?;
            if row["status"] != "pending_deletion"
                && !(row["status"] == "lost" && !row["purgeAfter"].is_null())
            {
                return Err(CliError::new(
                    Code::Failed,
                    "only an already deleted volume pending purge can be purged now",
                ));
            }
            let request = json!({
                "organisation": org,
                "app": app,
                "volumeId": row["volumeId"],
                "expectedVersion": row["version"],
                "reason": reason,
            });
            if preview {
                return Ok(dry_run(
                    &[(format!("{SERVICE}/PurgeVolumeNow"), request)],
                    vec![],
                ));
            }
            ctx.confirm(
                yes,
                &if row["lostHostName"].as_str().is_some_and(|host| !host.is_empty()) {
                    format!("Permanently abandon {app}/{volume} on lost host {}; this records loss, not physical erasure", row["lostHostName"].as_str().unwrap_or_default())
                } else {
                    format!("Permanently purge {app}/{volume} now; managed data is erased only after physical confirmation")
                },
            )?;
            let answer = api
                .call(&format!("{SERVICE}/PurgeVolumeNow"), request)
                .await?;
            Ok(Output::fields(answer["volume"].clone()))
        }
        VolumesAction::Delete {
            target: app,
            volume: Some(volume),
            yes,
            dry_run: preview,
        } => {
            let row = find(&api, &org, &app, &volume).await?;
            let request = json!({
                "organisation": org,
                "app": app,
                "volumeId": row["volumeId"],
                "expectedVersion": row["version"],
            });
            if preview {
                return Ok(dry_run(
                    &[(format!("{SERVICE}/DeleteVolume"), request)],
                    vec![],
                ));
            }
            let effect = if row["source"].as_str().is_some_and(|path| !path.is_empty()) {
                "its access is removed now; your original host files remain untouched"
            } else {
                "it stops now; its managed directory and data remain restorable until the configured deadline (seven days by default)"
            };
            ctx.confirm(yes, &format!("Delete {app}/{volume}; {effect}"))?;
            let answer = api
                .call(&format!("{SERVICE}/DeleteVolume"), request)
                .await?;
            Ok(Output::fields(answer["volume"].clone()))
        }
        VolumesAction::List { app: None, .. }
        | VolumesAction::Show { volume: None, .. }
        | VolumesAction::Delete { volume: None, .. }
        | VolumesAction::Undelete { volume: None, .. }
        | VolumesAction::Free { .. }
        | VolumesAction::Reclaim { .. } => {
            unreachable!("by_name::route runs the organisation-scoped forms")
        }
    }
}

#[cfg(test)]
mod tests;
