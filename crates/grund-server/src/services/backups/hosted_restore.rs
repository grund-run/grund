use chrono::{DateTime, Utc};
use grund_config::app::spec::VolumeSpec;
use grund_domain::volume::{Claim, VolumeCommand};
use grund_store::{volumes::VolumeRow, work::Work};
use uuid::Uuid;

use super::error::BackupError;

pub(super) fn restorable(source: &VolumeRow, snapshot: Option<Uuid>) -> Result<Uuid, BackupError> {
    let snapshot = snapshot.ok_or_else(|| {
        BackupError::Invalid("a hosted recovery-point ID must be a snapshot UUID".into())
    })?;
    if !source.backup || !matches!(source.status.as_str(), "attached" | "available" | "lost") {
        return Err(BackupError::Ineligible);
    }
    if source.status == "lost" && source.lost_snapshot_id.is_none() {
        return Err(BackupError::Ineligible);
    }
    Ok(snapshot)
}

pub(super) fn target(
    app: Uuid,
    source: &VolumeRow,
    spec: &VolumeSpec,
    at: DateTime<Utc>,
) -> Vec<VolumeCommand> {
    let custody = source.custody_app_id;
    let request = VolumeCommand::Request {
        organisation_id: source.organisation_id,
        app_id: custody,
        name: spec.name.clone(),
        path: spec.path.clone(),
        source: None,
        backup: false,
        size_gib: spec.size_gib,
        at,
    };
    if custody == app {
        return vec![request];
    }
    let claim = Claim {
        app_id: app,
        stack_id: None,
        service: None,
        mount: spec.name.clone(),
        path: spec.path.clone(),
    };
    vec![request, VolumeCommand::Claim { claim, at }]
}

pub(super) async fn request(
    work: &mut Work<'_>,
    volume: Uuid,
    commands: Vec<VolumeCommand>,
) -> Result<(), BackupError> {
    for command in commands {
        let requested = work.volume(volume, command).await;
        requested.map_err(|e| BackupError::Internal(e.into()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
