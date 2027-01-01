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
