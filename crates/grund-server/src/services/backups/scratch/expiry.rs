use chrono::{DateTime, Utc};
use grund_domain::volume::VolumeCommand;
use grund_store::{
    backup::restore,
    volume_copies::{self, Copy, audit},
    work::Work,
};
use uuid::Uuid;

use super::error::ScratchError;
use crate::services::{
    StacksState,
    agents::AgentsState,
    backups::Backups,
    deletion::{Deletion, StackDeletion},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Removed,
    Waiting,
}

impl Backups {
    pub async fn expire_scratch_copies(&self) -> anyhow::Result<usize> {
        let at: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&self.state.pool)
            .await?;
        if let Err(error) = self.rename_copy_cleanups().await {
            tracing::warn!(error = %error, "renaming scratch copy erasures waits for the next pass");
        }
        let mut removed = 0;
        for copy in volume_copies::due(&self.state.pool, at).await? {
            match self.expire(&copy).await {
                Ok(Step::Removed) => removed += 1,
                Ok(Step::Waiting) => {}
                Err(error) => {
                    tracing::warn!(error = %error, volume = %copy.volume_id, "scratch copy expiry waits for the next pass");
                }
            }
        }
        Ok(removed)
    }

    pub(super) async fn expire(&self, copy: &Copy) -> Result<Step, ScratchError> {
        match copy.claim_stack_id {
            Some(stack) if copy.claim_state == "claimed" => self.delete_stack(copy, stack).await,
            _ => self.delete_copy(copy).await,
        }
    }

    async fn delete_stack(&self, copy: &Copy, stack: Uuid) -> Result<Step, ScratchError> {
        let org = copy.organisation_id;
        let named = grund_store::stacks::by_name(&self.state.pool, org, &copy.stack_name).await?;
        let Some(row) = named.filter(|row| row.stack_id == stack) else {
            tracing::warn!(volume = %copy.volume_id, "a scratch copy is claimed outside its scratch stack");
            return Ok(Step::Waiting);
        };
        let view = self.state.stacks().get(org, &copy.stack_name, None).await;
        let view = view.map_err(|e| ScratchError::Internal(anyhow::anyhow!("{e}")))?;
        if matches!(view.status.as_str(), "deleting" | "deleted") {
            return Ok(Step::Waiting);
        }
        let key = expiry_key(copy.volume_id, row.stream_version);
        let deletion = StackDeletion {
            actor: copy.leased_by,
            org,
            name: &copy.stack_name,
            expected: Some(row.stream_version),
            request_key: &key,
        };
        let deleted = self.state.stacks().delete(deletion).await;
        deleted.map_err(|e| ScratchError::Internal(anyhow::anyhow!("{e}")))?;
        Ok(Step::Waiting)
    }

    async fn delete_copy(&self, copy: &Copy) -> Result<Step, ScratchError> {
        let org = copy.organisation_id;
        let mut work =
            Work::begin(&self.state.events, Uuid::now_v7(), "grund/scratch-expiry").await?;
        if restore::cancel_pending(work.sql(), org, copy.volume_id).await? {
            return Ok(Step::Waiting);
        }
        let at: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut **work.sql())
            .await?;
        let command = VolumeCommand::Delete {
            at,
            purge_after: at,
        };
        work.volume(copy.volume_id, command).await?;
        audit::record(&mut **work.sql(), (None, "expire"), copy, copy.expires_at).await?;
        if let Some(machine) = copy.machine_id {
            self.state.agents().publish_in(work.sql(), machine).await?;
        }
        work.commit().await?;
        self.state.wakes.documents_changed();
        Ok(Step::Removed)
    }
}

fn expiry_key(copy: Uuid, version: i64) -> String {
    format!("scratch-copy-expiry:{copy}:{version}")
}
