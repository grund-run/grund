use super::*;

impl Apps {
    pub async fn get_update(
        &self,
        organisation_id: Uuid,
        name: &str,
    ) -> Result<ImageUpdate, AppsError> {
        let row = self.live(organisation_id, name).await?;
        if let Some(update) =
            apps::update_check(&self.state.pool, organisation_id, row.app_id).await?
        {
            return Ok(update.0);
        }
        let Some(number) = row.current_release else {
            return Ok(ImageUpdate::not_checked(0, String::new(), String::new()));
        };
        let base = apps::release(&self.state.pool, row.app_id, number)
            .await?
            .ok_or(AppsError::ReleaseNotFound)?;
        Ok(ImageUpdate::not_checked(
            number as u32,
            base.spec.0.image,
            base.image_digest,
        ))
    }

    pub async fn check_update(
        &self,
        organisation_id: Uuid,
        name: &str,
    ) -> Result<ImageUpdate, AppsError> {
        let row = self.live(organisation_id, name).await?;
        let number = row.current_release.ok_or(AppsError::UpdateNoBase)?;
        let base = apps::release(&self.state.pool, row.app_id, number)
            .await?
            .ok_or(AppsError::ReleaseNotFound)?;
        let references = discovery_references(&base.spec.0.image)?;
        let mut update = ImageUpdate::not_checked(
            number as u32,
            base.spec.0.image.clone(),
            base.image_digest.clone(),
        );
        update.checked_at = Some(Utc::now());
        let pinned = ImageReference::parse(&base.spec.0.image)?.tag.is_none();
        let discovery = async {
            let mut failed = false;
            for (reference, kind, label) in references {
                let resolved = self
                    .registry(organisation_id, &reference)
                    .await?
                    .resolve(&reference)
                    .await;
                match resolved {
                    Ok(resolved) if resolved.digest != base.image_digest => {
                        let candidate = UpdateCandidate {
                            reference: reference.to_string(),
                            digest: resolved.digest,
                            kind,
                            label,
                        };
                        if !update.candidates.iter().any(|old| {
                            old.reference == candidate.reference && old.digest == candidate.digest
                        }) {
                            update.candidates.push(candidate);
                        }
                    }
                    Ok(_) => {}
                    Err(_) => failed = true,
                }
            }
            Ok::<bool, AppsError>(failed)
        };
        let failed = match tokio::time::timeout(std::time::Duration::from_secs(25), discovery).await
        {
            Ok(Ok(failed)) => failed,
            Ok(Err(error)) => return Err(error),
            Err(_) => true,
        };
        let (state, reason) = if failed {
            (UpdateState::Error, "image_unresolved")
        } else if !update.candidates.is_empty() {
            (UpdateState::Available, "update_available")
        } else if pinned {
            (UpdateState::Pinned, "image_pinned")
        } else {
            (UpdateState::Current, "current")
        };
        update.state = state;
        update.reason = reason.into();
        if !apps::save_update_check(&self.state.pool, organisation_id, row.app_id, &update).await? {
            return Err(AppsError::UpdateStale);
        }
        Ok(update)
    }
}
