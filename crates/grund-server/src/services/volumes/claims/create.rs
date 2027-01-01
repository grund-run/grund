use super::super::*;
use super::mount::{Mount, same_kind};
use grund_domain::volume::Reclaim;
use grund_store::work::Work;

impl Volumes {
    pub(super) async fn create_claimed(
        &self,
        work: &mut Work<'_>,
        m: &Mount<'_>,
    ) -> Result<Uuid, VolumesError> {
        if m.spec.existing {
            return Err(VolumesError::Invalid(format!(
                "no volume is named {}",
                m.name
            )));
        }
        let derived = Uuid::new_v5(&m.app, m.spec.name.as_bytes());
        let taken = volumes::any_volume(&mut **work.sql(), m.org, m.app, derived)
            .await
            .map_err(anyhow::Error::from)?
            .is_some()
            || work
                .load_volume(derived)
                .await
                .map_err(volume_work)?
                .status
                .is_some();
        let id = if taken { Uuid::now_v7() } else { derived };
        let at = Utc::now();
        let request = self.request_command(m, at);
        work.volume(id, request).await.map_err(volume_work)?;
        let name = m.name.clone();
        work.volume(id, VolumeCommand::Name { name, at })
            .await
            .map_err(volume_work)?;
        if m.spec.reclaim == Some(Reclaim::Delete) {
            let reclaim = Reclaim::Delete;
            work.volume(id, VolumeCommand::SetReclaim { reclaim, at })
                .await
                .map_err(volume_work)?;
        }
        Ok(id)
    }

    fn request_command(&self, m: &Mount<'_>, at: chrono::DateTime<Utc>) -> VolumeCommand {
        VolumeCommand::Request {
            organisation_id: m.org,
            app_id: m.app,
            name: m.spec.name.clone(),
            path: m.spec.path.clone(),
            source: m.spec.source.clone(),
            backup: m.spec.backup,
            size_gib: m.spec.size_gib,
            at,
        }
    }

    pub(super) async fn request(
        &self,
        work: &mut Work<'_>,
        m: &Mount<'_>,
        id: Uuid,
    ) -> Result<(), VolumesError> {
        let row = volumes::volume(&mut **work.sql(), m.org, m.app, id)
            .await
            .map_err(anyhow::Error::from)?
            .ok_or(VolumesError::NotFound)?;
        same_kind(&row, m.spec)?;
        self.restore_ready(work.sql(), m.org, m.app, &row).await?;
        let at = Utc::now();
        let request = self.request_command(m, at);
        work.volume(id, request).await.map_err(volume_work)?;
        let claim = m.claim();
        work.volume(id, VolumeCommand::Claim { claim, at })
            .await
            .map_err(volume_work)?;
        if let Some(reclaim) = m.spec.reclaim {
            work.volume(id, VolumeCommand::SetReclaim { reclaim, at })
                .await
                .map_err(volume_work)?;
        }
        Ok(())
    }
}
