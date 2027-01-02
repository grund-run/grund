use super::*;

impl Apps {
    pub async fn rollback(
        &self,
        actor: Uuid,
        organisation_id: Uuid,
        name: &str,
        number: u32,
    ) -> Result<ReleaseRow, AppsError> {
        let row = self.live(organisation_id, name).await?;
        let number_sql = i32::try_from(number).map_err(|_| AppsError::ReleaseNotFound)?;
        let earlier = apps::release(&self.state.pool, row.app_id, number_sql)
            .await?
            .ok_or(AppsError::ReleaseNotFound)?;
        let spec = earlier.spec.0.clone();
        let secret_versions = self.secret_versions(row.app_id, &spec).await?;
        self.record_release(
            actor,
            row.app_id,
            AppCommand::Release {
                actor,
                spec,
                image_digest: earlier.image_digest.clone(),
                platforms: earlier.platforms.0.clone(),
                exposed_ports: earlier.exposed_ports.map(|ports| ports.0),
                secret_versions,
                source: ReleaseSource::Rollback,
                external_release: None,
                request: None,
                rollback_of: Some(number),
                note: String::new(),
                rollout_id: Uuid::now_v7(),
                at: Utc::now(),
            },
            None,
        )
        .await
    }
}

#[cfg(test)]
#[path = "rollback_tests.rs"]
mod tests;
