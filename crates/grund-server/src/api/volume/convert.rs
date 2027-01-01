use buffa::MessageField;
use buffa_types::google::protobuf::Timestamp;
use chrono::{DateTime, Utc};
use connectrpc::ConnectError;
use grund_proto::grund::volume::v1 as proto;
use grund_store::volumes::VolumeRow;

use crate::services::{
    backups::{BackupError, BackupView},
    volumes::VolumesError,
};

pub(super) fn failed(error: VolumesError) -> ConnectError {
    let message = error.to_string();
    match error {
        VolumesError::NotFound => ConnectError::not_found(message),
        VolumesError::StackOwned { .. } => ConnectError::failed_precondition(message).with_detail(
            connectrpc::ErrorDetail::from_message(
                "grund.app.v1.ErrorReason",
                &grund_proto::grund::app::v1::ErrorReason {
                    reason: "stack_owned".into(),
                    ..Default::default()
                },
            ),
        ),
        VolumesError::Conflict => ConnectError::aborted(message),
        VolumesError::NotPendingDeletion => ConnectError::failed_precondition(message),
        VolumesError::Invalid(_) | VolumesError::SourceChanged(_) => {
            ConnectError::invalid_argument(message)
        }
        VolumesError::MachineChanged
        | VolumesError::InvalidMachine
        | VolumesError::WriterPresent
        | VolumesError::RestoreNotReady
        | VolumesError::Lost
        | VolumesError::Claimed { .. } => ConnectError::failed_precondition(message),
        VolumesError::Internal(cause) => {
            tracing::error!(error = %format!("{cause:#}"), "volume operation failed");
            ConnectError::internal("volume operation failed")
        }
    }
}
pub(super) fn backup_failed(error: BackupError) -> ConnectError {
    let message = error.to_string();
    match error {
        BackupError::NotFound => ConnectError::not_found(message),
        BackupError::Conflict => ConnectError::aborted(message),
        BackupError::Ineligible => ConnectError::failed_precondition(message),
        BackupError::Invalid(_) => ConnectError::invalid_argument(message),
        BackupError::Internal(cause) => {
            tracing::error!(error = %format!("{cause:#}"), "backup operation failed");
            ConnectError::internal("backup operation failed")
        }
    }
}
pub(super) fn timestamp<P: buffa::ProtoBox<Timestamp>>(
    at: DateTime<Utc>,
) -> MessageField<Timestamp, P> {
    Timestamp::from_unix(at.timestamp(), at.timestamp_subsec_nanos() as i32).into()
}
pub(super) fn message(row: &VolumeRow) -> proto::Volume {
    proto::Volume {
        volume_id: row.volume_id.to_string(),
        app_id: row.app_id.to_string(),
        name: row.name.clone(),
        path: row.path.clone(),
        source: row.source.clone().unwrap_or_default(),
        backup: row.backup,
        machine_id: row.machine_id.map_or_else(String::new, |id| id.to_string()),
        status: row.status.clone(),
        measured_bytes: row.measured_bytes.map(|n| n as u64),
        measured_at: row.measured_at.map(timestamp).unwrap_or_default(),
        purge_after: row.purge_after.map(timestamp).unwrap_or_default(),
        version: row.stream_version,
        size_gib: row
            .size_gib
            .map(|size| u64::try_from(size).expect("stored volume capacity is non-negative"))
            .unwrap_or_default(),
        lost_host_name: row.lost_host_name.clone().unwrap_or_default(),
        lost_at: row.lost_at.map(timestamp).unwrap_or_default(),
        lost_snapshot_id: row.lost_snapshot_id.clone().unwrap_or_default(),
        empty_replacement_accepted: row.empty_replacement_accepted,
        volume_name: row.volume_name.clone().unwrap_or_default(),
        reclaim: row.reclaim.clone(),
        ..Default::default()
    }
}
pub(super) fn destination(view: BackupView) -> proto::BackupDestination {
    proto::BackupDestination {
        enabled: view.enabled,
        endpoint: view.endpoint,
        bucket: view.bucket,
        retention_count: 7,
        last_verified_at: view.last_verified.map(timestamp).unwrap_or_default(),
        next_due_at: view.next_due.map(timestamp).unwrap_or_default(),
        version: view.version,
        last_error: view.last_error.unwrap_or_default(),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests;
