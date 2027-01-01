use grund_store::volumes::VolumeRow;
use uuid::Uuid;

use super::error::BackupError;

pub(super) fn restorable(
    source: &VolumeRow,
    app: Uuid,
    snapshot: Option<Uuid>,
) -> Result<Uuid, BackupError> {
    let snapshot = snapshot.ok_or_else(|| {
        BackupError::Invalid("a hosted recovery-point ID must be a snapshot UUID".into())
    })?;
    if !source.backup || !matches!(source.status.as_str(), "attached" | "available" | "lost") {
        return Err(BackupError::Ineligible);
    }
    if source.status == "lost" && source.lost_snapshot_id.is_none() {
        return Err(BackupError::Ineligible);
    }
    if source.custody_app_id != app {
        return Err(BackupError::Invalid(
            "a hosted volume another app created cannot be restored into this app yet".into(),
        ));
    }
    Ok(snapshot)
}

#[cfg(test)]
mod tests;
