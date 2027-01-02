use buffa::MessageField;
use buffa_types::google::protobuf::Timestamp;
use chrono::{DateTime, Utc};
use connectrpc::{ConnectError, RequestContext};
use grund_proto::grund::volume::v1::{ScratchCopy, ScratchCopyAudit};
use grund_store::volume_copies::{Copy, audit::Entry};
use uuid::Uuid;

use crate::{
    api::principal,
    services::{OrganisationsState, backups::scratch::ScratchError},
    state::State,
};

pub async fn manager(
    state: &State,
    ctx: &RequestContext,
    slug: &str,
) -> Result<(Uuid, Uuid), ConnectError> {
    let caller = principal(ctx)?;
    if caller.apps.is_some() {
        return Err(ConnectError::permission_denied(
            "an app-limited token cannot manage scratch copies",
        ));
    }
    let membership = state
        .organisations()
        .membership(slug, caller.account_id)
        .await;
    let membership = membership
        .map_err(|e| internal(anyhow::anyhow!(e)))?
        .filter(|m| caller.reaches(m.organisation_id))
        .ok_or_else(|| ConnectError::not_found("no such organisation"))?;
    if !matches!(membership.role.as_str(), "owner" | "admin") {
        return Err(ConnectError::permission_denied(
            "only owners and admins manage scratch copies",
        ));
    }
    Ok((caller.account_id, membership.organisation_id))
}

fn internal(cause: anyhow::Error) -> ConnectError {
    tracing::error!(error = %format!("{cause:#}"), "scratch copy operation failed");
    ConnectError::internal("scratch copy operation failed")
}

pub fn refused(error: ScratchError) -> ConnectError {
    let message = error.to_string();
    match error {
        ScratchError::NotFound(_) => ConnectError::not_found(message),
        ScratchError::Invalid(_) => ConnectError::invalid_argument(message),
        ScratchError::Refused(_) => ConnectError::failed_precondition(message),
        ScratchError::Conflict => ConnectError::aborted(message),
        ScratchError::Internal(cause) => internal(cause),
    }
}

fn timestamp<P: buffa::ProtoBox<Timestamp>>(at: DateTime<Utc>) -> MessageField<Timestamp, P> {
    Timestamp::from_unix(at.timestamp(), at.timestamp_subsec_nanos() as i32).into()
}

pub fn copy_message(copy: Copy) -> ScratchCopy {
    ScratchCopy {
        volume: copy.copy_name,
        volume_id: copy.volume_id.to_string(),
        source: copy.source_name,
        source_volume_id: copy.source_volume_id.to_string(),
        snapshot_id: copy.snapshot_id,
        stack: copy.stack_name,
        expires_at: timestamp(copy.expires_at),
        leased_by: copy.leased_by.to_string(),
        leased_at: timestamp(copy.leased_at),
        status: copy.status,
        restore_status: copy.restore_status.unwrap_or_default(),
        machine_id: copy.machine_id.map(|m| m.to_string()).unwrap_or_default(),
        ..Default::default()
    }
}

pub fn audit_message(entry: Entry) -> ScratchCopyAudit {
    let actor = entry
        .actor_name
        .or_else(|| entry.actor.map(|id| id.to_string()))
        .unwrap_or_default();
    ScratchCopyAudit {
        actor,
        action: entry.action,
        volume: entry.copy_name,
        source: entry.source_name,
        snapshot_id: entry.snapshot_id,
        stack: entry.stack_name,
        expires_at: timestamp(entry.expires_at),
        occurred_at: timestamp(entry.occurred_at),
        ..Default::default()
    }
}
