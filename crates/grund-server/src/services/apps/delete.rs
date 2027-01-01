use super::*;
use crate::services::deletion::{AppDeletion, Deletion};

impl Deletion for Apps {
    type Target<'a> = AppDeletion<'a>;
    type Done = DateTime<Utc>;
    type Error = AppsError;

    async fn delete_with(
        &self,
        target: Self::Target<'_>,
        delete_volumes: bool,
    ) -> Result<DateTime<Utc>, AppsError> {
        let AppDeletion {
            actor,
            organisation_id,
            name,
            confirm_volume_count,
        } = target;
        let row = self.live(organisation_id, name).await?;
        let mut work = Work::begin(&self.state.events, Uuid::now_v7(), &actor.to_string()).await?;
        domains::lock_hierarchy_policy(&mut **work.sql()).await?;
        lock_app_domain_policy(work.sql(), row.app_id).await?;
        let before = apps::app_machines(&mut **work.sql(), row.app_id).await?;
        let app = work.load_app(row.app_id).await?;
        if app.deleted || app.organisation_id != organisation_id {
            return Err(AppsError::NotFound);
        }
        let volumes = (organisation_id, row.app_id);
        confirm_volumes(work.sql(), volumes, confirm_volume_count).await?;
        let (at, purge_after) = self.deadline(work.sql()).await?;
        work.app(
            row.app_id,
            AppCommand::Delete {
                actor,
                at,
                purge_after,
            },
        )
        .await?;
        let volume_machines = self
            .state
            .volumes()
            .end_claims_in(
                &mut work,
                organisation_id,
                row.app_id,
                crate::services::volumes::reclaim::Ending {
                    reason: grund_domain::volume::Unclaim::AppDeleted,
                    purge_after,
                    delete_all: delete_volumes,
                },
            )
            .await?;
        sqlx::query("DELETE FROM grund_volume_backup_attempts WHERE organisation_id = $1 AND app_id = $2 AND status IN ('pending','leased')")
            .bind(organisation_id).bind(row.app_id).execute(&mut **work.sql()).await?;
        self.state
            .domains()
            .unbind_app_in(&mut work, actor, row.app_id)
            .await?;
        let mut touched = before;
        touched.extend(volume_machines);
        self.publish_machines(work.sql(), touched).await?;
        work.commit().await?;
        self.state.wakes.documents_changed();
        Ok(purge_after)
    }
}

impl Apps {
    async fn deadline(
        &self,
        sql: &mut PgConnection,
    ) -> Result<(DateTime<Utc>, DateTime<Utc>), AppsError> {
        let at: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut *sql)
            .await?;
        let window = chrono::Duration::from_std(self.state.config.volume_delete_window)
            .map_err(anyhow::Error::from)?;
        Ok((at, at + window))
    }
}

async fn confirm_volumes(
    sql: &mut PgConnection,
    (organisation_id, app_id): (Uuid, Uuid),
    confirmed: Option<u32>,
) -> Result<(), AppsError> {
    let owned = grund_store::volumes::app_volumes(&mut *sql, organisation_id, app_id).await?;
    if !owned.is_empty() && confirmed != u32::try_from(owned.len()).ok() {
        return Err(AppsError::VolumeConfirmationRequired {
            actual: owned.len(),
        });
    }
    Ok(())
}
