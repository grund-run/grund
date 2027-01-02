use super::*;
use grund_domain::app::{
    ReleaseRequest,
    updates::{UpdateCandidate, UpdateState, discovery_references, updated_spec},
};

pub use grund_domain::app::updates::ImageUpdate;

#[derive(Debug, Clone)]
pub struct ApplyImageUpdate {
    pub base_release: u32,
    pub base_digest: String,
    pub target_reference: String,
    pub target_digest: String,
    pub request_id: String,
    pub source: ReleaseSource,
}

impl ApplyImageUpdate {
    fn identity(&self) -> Result<ReleaseRequest, AppsError> {
        if self.request_id.is_empty()
            || self.request_id.len() > 128
            || !self
                .request_id
                .bytes()
                .all(|byte| (0x21..=0x7e).contains(&byte))
        {
            return Err(AppsError::Spec(SpecError {
                field: "idempotency_key".into(),
                problem: "use 1 to 128 printable non-space ASCII characters".into(),
            }));
        }
        if !grund_config::app::spec::is_digest(&self.base_digest)
            || !grund_config::app::spec::is_digest(&self.target_digest)
        {
            return Err(AppsError::Spec(SpecError {
                field: "digest".into(),
                problem: "use sha256: and 64 lowercase hexadecimal digits".into(),
            }));
        }
        ImageReference::parse(&self.target_reference)?;
        let mut context = ring::digest::Context::new(&ring::digest::SHA256);
        context.update(b"grund-app-image-update-v1\n");
        context.update(&self.base_release.to_be_bytes());
        for value in [
            self.base_digest.as_str(),
            self.target_reference.as_str(),
            self.target_digest.as_str(),
            self.source.as_str(),
        ] {
            context.update(&(value.len() as u64).to_be_bytes());
            context.update(value.as_bytes());
        }
        let digest = context.finish();
        let mut fingerprint = [0; 32];
        fingerprint.copy_from_slice(digest.as_ref());
        Ok(ReleaseRequest {
            id: self.request_id.clone(),
            fingerprint,
        })
    }

    pub(super) fn validate_base(&self, app: &App) -> Result<(), AppsError> {
        if !app.exists || app.deleted {
            return Err(AppsError::NotFound);
        }
        if app.rollout.is_some() {
            return Err(AppsError::UpdateRollout);
        }
        if app.current_release != Some(self.base_release)
            || app
                .release(self.base_release)
                .is_none_or(|release| release.image_digest != self.base_digest)
        {
            return Err(AppsError::UpdateStale);
        }
        Ok(())
    }

    pub(super) fn candidate<'a>(
        &self,
        update: &'a ImageUpdate,
    ) -> Result<&'a UpdateCandidate, AppsError> {
        if update.state != UpdateState::Available {
            return Err(AppsError::UpdateNotOffered);
        }
        if update.base_release != self.base_release || update.current_digest != self.base_digest {
            return Err(AppsError::UpdateStale);
        }
        update
            .candidates
            .iter()
            .find(|candidate| {
                candidate.reference == self.target_reference
                    && candidate.digest == self.target_digest
            })
            .ok_or(AppsError::UpdateNotOffered)
    }
}

pub(super) fn retained_request(
    app: &App,
    request: &ReleaseRequest,
) -> Result<Option<u32>, AppsError> {
    match app.update_requests.get(&request.id) {
        None => Ok(None),
        Some(made) if made.fingerprint == request.fingerprint => Ok(Some(made.release)),
        Some(_) => Err(AppsError::UpdateRequestConflict),
    }
}

mod apply;
mod check;
#[cfg(test)]
mod tests;
