use super::*;
use grund_domain::volume::{Reclaim, Unclaim};
use grund_store::work::Work;

#[derive(Debug, Clone, Copy)]
pub struct Ending {
    pub reason: Unclaim,
    pub purge_after: chrono::DateTime<Utc>,
    pub delete_all: bool,
}

impl Volumes {
    /// Ends the claims `service` of stack `stack` holds through `app` on
    /// mounts `specs` no longer declares: dropping a mount from a running
    /// service detaches its volume, which is released and never deleted
    /// (grund-docs design/volumes.md §3). Called once the release without
    /// the mount is live, so nothing writes the volume any more.
    pub async fn end_dropped_in(
        &self,
        work: &mut Work<'_>,
        (org, app): (Uuid, Uuid),
        (stack, service): (Uuid, &str),
        specs: &[VolumeSpec],
    ) -> Result<(), VolumesError> {
        let rows = volumes::app_volumes(&mut **work.sql(), org, app)
            .await
            .map_err(anyhow::Error::from)?;
        let dropped = rows.into_iter().filter(|row| {
            row.stack_id == Some(stack)
                && row.service.as_deref() == Some(service)
                && !specs.iter().any(|spec| spec.name == row.name)
        });
        for row in dropped {
            let (reason, at) = (Unclaim::Detached, Utc::now());
            work.volume(row.volume_id, VolumeCommand::Unclaim { reason, at })
                .await
                .map_err(volume_work)?;
        }
        Ok(())
    }

    pub async fn end_claims_in(
        &self,
        work: &mut Work<'_>,
        org: Uuid,
        app: Uuid,
        ending: Ending,
    ) -> Result<Vec<Uuid>, VolumesError> {
        let rows = volumes::app_volumes(&mut **work.sql(), org, app)
            .await
            .map_err(anyhow::Error::from)?;
        let mut machines = Vec::new();
        for row in rows {
            let at = Utc::now();
            let delete = ending.delete_all || row.reclaim == Reclaim::Delete.as_str();
            let command = if delete || row.status == "lost" {
                let purge_after = ending.purge_after;
                VolumeCommand::Delete { at, purge_after }
            } else {
                let reason = ending.reason;
                VolumeCommand::Unclaim { reason, at }
            };
            work.volume(row.volume_id, command)
                .await
                .map_err(volume_work)?;
            machines.extend(row.machine_id);
        }
        Ok(machines)
    }

    pub async fn delete_app_in(
        &self,
        work: &mut Work<'_>,
        org: Uuid,
        app: Uuid,
        purge_after: chrono::DateTime<Utc>,
    ) -> Result<Vec<Uuid>, VolumesError> {
        let reason = Unclaim::AppDeleted;
        let ending = Ending {
            reason,
            purge_after,
            delete_all: true,
        };
        self.end_claims_in(work, org, app, ending).await
    }

    pub async fn delete_released_in(
        &self,
        work: &mut Work<'_>,
        org: Uuid,
        app: Uuid,
        purge_after: chrono::DateTime<Utc>,
    ) -> Result<Vec<Uuid>, VolumesError> {
        let rows = volumes::all_app_volumes(&mut **work.sql(), org, app)
            .await
            .map_err(anyhow::Error::from)?;
        let mut machines = Vec::new();
        for row in rows.into_iter().filter(|row| {
            row.claim_state == "released"
                && !matches!(
                    row.status.as_str(),
                    "pending_deletion" | "deleting" | "deleted"
                )
        }) {
            let at = Utc::now();
            work.volume(row.volume_id, VolumeCommand::Delete { at, purge_after })
                .await
                .map_err(volume_work)?;
            machines.extend(row.machine_id);
        }
        Ok(machines)
    }
}
