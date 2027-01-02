use super::*;

impl Apps {
    pub async fn apply_update(
        &self,
        actor: Uuid,
        organisation_id: Uuid,
        name: &str,
        input: ApplyImageUpdate,
    ) -> Result<ReleaseRow, AppsError> {
        let row = self.live(organisation_id, name).await?;
        let request = input.identity()?;
        {
            let mut work =
                Work::begin(&self.state.events, Uuid::now_v7(), &actor.to_string()).await?;
            lock_app_domain_policy(work.sql(), row.app_id).await?;
            let app = work.load_app(row.app_id).await?;
            if app.organisation_id != organisation_id || app.deleted {
                return Err(AppsError::NotFound);
            }
            if let Some(number) = retained_request(&app, &request)? {
                return apps::release(&mut **work.sql(), row.app_id, number as i32)
                    .await?
                    .ok_or(AppsError::ReleaseNotFound);
            }
            input.validate_base(&app)?;
        }
        let update = apps::update_check(&self.state.pool, organisation_id, row.app_id)
            .await?
            .ok_or(AppsError::UpdateNotOffered)?;
        let candidate = input.candidate(&update.0)?;
        let base = apps::release(&self.state.pool, row.app_id, input.base_release as i32)
            .await?
            .ok_or(AppsError::ReleaseNotFound)?;
        let spec = updated_spec(&base.spec.0, candidate)?;
        let reference = ImageReference::parse(&candidate.reference)?;
        let pinned = reference.pinned(&candidate.digest);
        let inspection = tokio::time::timeout(
            std::time::Duration::from_secs(25),
            self.inspect(organisation_id, &pinned),
        )
        .await
        .map_err(|_| {
            AppsError::ImageUnresolved("the image registry did not answer in time".into())
        })??;
        if inspection.resolved.digest != input.target_digest {
            return Err(AppsError::UpdateStale);
        }
        let secret_versions = self.secret_versions(row.app_id, &spec).await?;
        let command = AppCommand::Release {
            actor,
            spec,
            image_digest: input.target_digest.clone(),
            platforms: inspection.resolved.platforms,
            exposed_ports: Some(inspection.exposed_ports),
            secret_versions,
            source: input.source,
            external_release: None,
            request: Some(request),
            rollback_of: None,
            note: "Image update".into(),
            rollout_id: Uuid::now_v7(),
            at: Utc::now(),
        };
        self.record_release_checked(actor, row.app_id, command, None, None, Some(&input))
            .await
    }
}
