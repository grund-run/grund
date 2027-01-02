mod create;
mod mount;
mod scratch;

use super::*;
use grund_domain::volume::Unclaim;
use grund_store::volume_claims;
use grund_store::work::Work;
pub use mount::Member;
use mount::{Mount, default_for, same_kind};

impl Volumes {
    pub async fn resolve_release_in(
        &self,
        work: &mut Work<'_>,
        (org, app): (Uuid, Uuid),
        member: Option<Member<'_>>,
        specs: &[VolumeSpec],
    ) -> Result<(), VolumesError> {
        if specs.iter().any(|spec| spec.size_gib.is_some()) && self.state.volume_backend().is_none()
        {
            return Err(VolumesError::Invalid(
                "hosted block volumes require an installed storage backend".into(),
            ));
        }
        let consumer = match member {
            Some(member) => member.consumer(),
            None => volume_claims::consumer(&mut **work.sql(), org, app)
                .await
                .map_err(anyhow::Error::from)?
                .ok_or(VolumesError::NotFound)?,
        };
        for spec in specs {
            let name = spec
                .claim
                .clone()
                .unwrap_or_else(|| default_for(&consumer, &spec.name));
            let mount = Mount {
                org,
                app,
                consumer: &consumer,
                spec,
                name,
            };
            let volume = match self.claimed(work, &mount).await? {
                Some(volume) => volume,
                None => self.create_claimed(work, &mount).await?,
            };
            self.request(work, &mount, volume).await?;
        }
        Ok(())
    }

    async fn claimed(
        &self,
        work: &mut Work<'_>,
        m: &Mount<'_>,
    ) -> Result<Option<Uuid>, VolumesError> {
        let at = Utc::now();
        let mounted = volumes::by_name(&mut **work.sql(), m.org, m.app, &m.spec.name)
            .await
            .map_err(anyhow::Error::from)?
            .filter(|row| row.claim_state == "claimed" && row.status != "deleted");
        if let Some(row) = mounted {
            match row.volume_name.as_deref() {
                None => {
                    let name = m.name.clone();
                    work.volume(row.volume_id, VolumeCommand::Name { name, at })
                        .await
                        .map_err(volume_work)?;
                    return Ok(Some(row.volume_id));
                }
                Some(name) if name == m.name => return Ok(Some(row.volume_id)),
                Some(_) => {
                    let reason = Unclaim::Detached;
                    work.volume(row.volume_id, VolumeCommand::Unclaim { reason, at })
                        .await
                        .map_err(volume_work)?;
                }
            }
        }
        let Some(row) = volume_claims::by_volume_name(&mut **work.sql(), m.org, &m.name)
            .await
            .map_err(anyhow::Error::from)?
        else {
            return Ok(None);
        };
        same_kind(&row, m.spec)?;
        scratch::admits(work.sql(), (m.org, row.volume_id), m.consumer).await?;
        let claim = m.claim();
        work.volume(row.volume_id, VolumeCommand::Claim { claim, at })
            .await
            .map_err(volume_work)?;
        Ok(Some(row.volume_id))
    }
}
