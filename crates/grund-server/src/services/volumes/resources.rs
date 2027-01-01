//! Volumes as organisation resources, addressed by name (grund-docs
//! design/volumes.md §7): listing, and the changes an owner makes to a volume
//! no declaration decides: freeing it, its reclaim policy, deleting it and
//! cancelling its deletion.

use chrono::{DateTime, Duration, Utc};
use grund_domain::volume::{Reclaim, VolumeCommand};
use grund_store::{
    volume_resources::{self, Filter, OrganisationVolume},
    work::Work,
};
use uuid::Uuid;

use super::{Volumes, VolumesError, volume_work};
use crate::services::agents::AgentsState;

/// A change to a volume by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// Forget a released volume's last claim, so it becomes available.
    Free,
    Reclaim(Reclaim),
    /// Start the deletion window of a volume nothing claims.
    Delete,
    /// Cancel a pending deletion.
    Restore,
}

impl Volumes {
    pub async fn organisation(
        &self,
        org: Uuid,
        filter: Filter<'_>,
    ) -> Result<Vec<OrganisationVolume>, VolumesError> {
        Ok(
            volume_resources::organisation_volumes(&self.state.pool, org, filter)
                .await
                .map_err(anyhow::Error::from)?,
        )
    }

    pub async fn named(&self, org: Uuid, name: &str) -> Result<OrganisationVolume, VolumesError> {
        volume_resources::organisation_volume(&self.state.pool, org, name)
            .await
            .map_err(anyhow::Error::from)?
            .ok_or(VolumesError::NotFound)
    }

    /// Applies `change` to the volume named `name` at `version`.
    pub async fn change(
        &self,
        actor: Uuid,
        org: Uuid,
        name: &str,
        version: i64,
        change: Change,
    ) -> Result<OrganisationVolume, VolumesError> {
        let mut work = Work::begin(&self.state.events, Uuid::now_v7(), &actor.to_string())
            .await
            .map_err(volume_work)?;
        let current = volume_resources::organisation_volume(&mut **work.sql(), org, name)
            .await
            .map_err(anyhow::Error::from)?
            .ok_or(VolumesError::NotFound)?;
        if current.row.stream_version != version {
            return Err(VolumesError::Conflict);
        }
        let at: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut **work.sql())
            .await
            .map_err(anyhow::Error::from)?;
        let window = Duration::from_std(self.state.config.volume_delete_window)
            .map_err(anyhow::Error::from)?;
        let command = command(&current, change, at, window)?;
        let volume = current.row.volume_id;
        if change == Change::Delete {
            sqlx::query("DELETE FROM grund_volume_backup_attempts WHERE organisation_id = $1 AND volume_id = $2 AND status IN ('pending','leased')")
                .bind(org).bind(volume).execute(&mut **work.sql()).await.map_err(anyhow::Error::from)?;
        }
        work.volume(volume, command).await.map_err(volume_work)?;
        if let Some(machine) = current.row.machine_id {
            self.state.agents().publish_in(work.sql(), machine).await?;
        }
        work.commit().await.map_err(volume_work)?;
        self.state.wakes.documents_changed();
        self.named(org, name).await
    }
}

/// The refusal for changing the attached volume `current`, naming its claim.
pub fn claimed(current: &OrganisationVolume) -> VolumesError {
    let holder = match (&current.stack_name, &current.claim_service) {
        (Some(stack), Some(service)) => format!("service {service} of stack {stack}"),
        _ => format!("app {}", current.app_name.as_deref().unwrap_or("unknown")),
    };
    VolumesError::Claimed { holder }
}

fn command(
    current: &OrganisationVolume,
    change: Change,
    at: DateTime<Utc>,
    window: Duration,
) -> Result<VolumeCommand, VolumesError> {
    if matches!(change, Change::Free | Change::Delete) && current.lifecycle == "attached" {
        return Err(claimed(current));
    }
    Ok(match change {
        Change::Free => VolumeCommand::Free { at },
        Change::Reclaim(reclaim) => VolumeCommand::SetReclaim { reclaim, at },
        Change::Delete => VolumeCommand::Delete {
            at,
            purge_after: at + window,
        },
        Change::Restore => VolumeCommand::Restore { at },
    })
}

#[cfg(test)]
pub(crate) mod tests;
