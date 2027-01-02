use chrono::Utc;
use grund_domain::volume::{Unclaim, VolumeCommand};
use grund_store::{
    backup::{self, BackupAttempt},
    work::Work,
};
use uuid::Uuid;

use super::Backups;

impl Backups {
    pub(super) async fn place_restores(&self) -> anyhow::Result<()> {
        for attempt in backup::completed_restores(&self.state.pool).await? {
            if let Some(destination) = attempt.destination_volume_id {
                self.place(&attempt, destination).await?;
            }
        }
        Ok(())
    }

    async fn place(&self, attempt: &BackupAttempt, destination: Uuid) -> anyhow::Result<()> {
        let mut work = Work::begin(&self.state.events, attempt.attempt_id, "grund/restore").await?;
        let target = work.load_volume(destination).await?;
        let own_custody = target.custody_app_id == Some(destination);
        if !own_custody && !app_live(&mut work, attempt).await? {
            return Ok(());
        }
        let at = Utc::now();
        let machine_id = attempt.machine_id;
        work.volume(destination, VolumeCommand::Place { machine_id, at })
            .await?;
        if own_custody {
            let reason = Unclaim::Detached;
            work.volume(destination, VolumeCommand::Unclaim { reason, at })
                .await?;
            work.volume(destination, VolumeCommand::Free { at }).await?;
        }
        work.commit().await?;
        Ok(())
    }
}

async fn app_live(work: &mut Work<'_>, attempt: &BackupAttempt) -> anyhow::Result<bool> {
    let org = attempt.organisation_id;
    let decided = work.app_decide(attempt.app_id, |current| {
        let live = current.exists && !current.deleted && current.organisation_id == org;
        Ok((vec![], live))
    });
    Ok(decided.await?.1)
}
