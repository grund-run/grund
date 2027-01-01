use super::*;
use grund_domain::volume::{Claim, Lifecycle, default_name};
use grund_store::volume_claims::{self, Unnamed};
use grund_store::work::Work;

const BATCH: i64 = 100;

impl Volumes {
    pub async fn adopt_names(&self) -> Result<usize, VolumesError> {
        let mut named = 0;
        let mut failed = std::collections::HashSet::new();
        loop {
            let batch = volume_claims::unnamed(&self.state.pool, BATCH + failed.len() as i64)
                .await
                .map_err(anyhow::Error::from)?;
            let pending: Vec<_> = batch
                .into_iter()
                .filter(|row| !failed.contains(&row.volume_id))
                .collect();
            if pending.is_empty() {
                return Ok(named);
            }
            for row in pending {
                match self.adopt(&row).await {
                    Ok(()) => named += 1,
                    Err(error) => {
                        tracing::warn!(volume = %row.volume_id, error = %error, "could not name a volume");
                        failed.insert(row.volume_id);
                    }
                }
            }
        }
    }

    async fn adopt(&self, row: &Unnamed) -> Result<(), VolumesError> {
        let mut work = Work::begin(&self.state.events, Uuid::now_v7(), "grund/volume-names")
            .await
            .map_err(volume_work)?;
        let base = match (&row.stack_name, &row.service) {
            (Some(stack), Some(service)) => default_name(&[stack, service, &row.mount]),
            _ => default_name(&[&row.app_name, &row.mount]),
        };
        let taken = volume_claims::by_volume_name(&mut **work.sql(), row.organisation_id, &base)
            .await
            .map_err(anyhow::Error::from)?
            .is_some_and(|other| other.volume_id != row.volume_id);
        let name = if taken {
            default_name(&[&base, &row.volume_id.simple().to_string()[..8]])
        } else {
            base
        };
        let at = Utc::now();
        work.volume(row.volume_id, VolumeCommand::Name { name, at })
            .await
            .map_err(volume_work)?;
        let state = work.load_volume(row.volume_id).await.map_err(volume_work)?;
        let claimable = state.lifecycle() == Lifecycle::Attached && state.lost_host_id.is_none();
        if let (true, Some(stack_id), Some(service)) = (claimable, row.stack_id, &row.service) {
            let claim = Claim {
                app_id: row.app_id,
                stack_id: Some(stack_id),
                service: Some(service.clone()),
                mount: row.mount.clone(),
                path: row.path.clone(),
            };
            work.volume(row.volume_id, VolumeCommand::Claim { claim, at })
                .await
                .map_err(volume_work)?;
        }
        work.commit().await.map_err(volume_work)?;
        Ok(())
    }
}
