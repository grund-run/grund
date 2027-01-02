use grund_config::app::spec::VolumeSpec;
use grund_domain::volume::VolumeCommand;

use super::*;

impl Stacks {
    pub(in crate::services::stacks) async fn restore_child(
        &self,
        work: &mut Work<'_>,
        org: Uuid,
        app_id: Uuid,
        actor: Uuid,
        now: DateTime<Utc>,
        declared: &[VolumeSpec],
    ) -> Result<(), Error> {
        let app = work.load_app(app_id).await?;
        if !app.deleted {
            return Ok(());
        }
        for volume in grund_store::volumes::app_volumes(&mut **work.sql(), org, app_id).await? {
            if volume.status == "pending_deletion" && volume.purge_after == app.purge_after {
                work.volume(volume.volume_id, VolumeCommand::Restore { at: now })
                    .await?;
            }
        }
        work.app(app_id, AppCommand::Restore { actor, at: now })
            .await?;
        self.state
            .volumes()
            .request_purged_in(work, org, app_id, declared)
            .await
            .map_err(anyhow::Error::from)?;
        Ok(())
    }

    pub(in crate::services::stacks) async fn delete_child(
        &self,
        work: &mut Work<'_>,
        org: Uuid,
        app_id: Uuid,
        now: DateTime<Utc>,
        ending: crate::services::volumes::reclaim::Ending,
    ) -> Result<(), Error> {
        let deadline = ending.purge_after;
        let app = work.load_app(app_id).await?;
        if !app.replicas.is_empty() {
            return Err(Error::Conflict);
        }
        if app.deleted {
            if app.purge_after.is_none() {
                return Ok(());
            }
            work.app_decide(app_id, |app| {
                Ok((
                    if app.purge_after.is_some_and(|due| due < deadline) {
                        vec![grund_domain::app::AppEvent::Deleted {
                            deleted_by: Uuid::nil(),
                            deleted_at: now,
                            purge_after: Some(deadline),
                        }]
                    } else {
                        Vec::new()
                    },
                    (),
                ))
            })
            .await?;
        } else {
            work.app(
                app_id,
                AppCommand::Delete {
                    actor: Uuid::nil(),
                    at: now,
                    purge_after: deadline,
                },
            )
            .await?;
        }
        self.state
            .volumes()
            .end_claims_in(work, org, app_id, ending)
            .await
            .map_err(anyhow::Error::from)?;
        sqlx::query("DELETE FROM grund_volume_backup_attempts WHERE organisation_id=$1 AND app_id=$2 AND status IN ('pending','leased')")
            .bind(org).bind(app_id).execute(&mut **work.sql()).await?;
        self.state
            .domains()
            .unbind_app_in(work, Uuid::nil(), app_id)
            .await?;
        Ok(())
    }
}
