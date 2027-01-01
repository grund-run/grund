//! Declarative stack releases (grund-docs design/declarative-stacks.md §4): a
//! deploy carrying owner fields creates the stack when it is missing and
//! updates it otherwise, keyed `forest:<destination>:<intent>`. The first
//! release records its owner; another owner is refused; a hand-made stack is
//! adopted. Dashboard edits stay allowed and the next release overwrites them.

mod apply;
pub mod claims;
pub mod managed;
pub mod owner;
pub mod placement;
pub mod prune;
#[cfg(test)]
mod tests;

use grund_config::stack;
use uuid::Uuid;

pub use managed::{owner_of, owners_of};
pub use owner::ReleaseOwner;

use crate::{
    services::stacks::{Error, InputSecret, StackView, StacksState},
    state::State,
};

/// Why a release was refused, beyond the stack service's own failures.
#[derive(Debug, thiserror::Error)]
pub enum ReleaseError {
    #[error(transparent)]
    Stack(#[from] Error),
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    ForeignOwner(String),
    #[error("{0}")]
    NoMachine(String),
}

impl From<anyhow::Error> for ReleaseError {
    fn from(error: anyhow::Error) -> Self {
        Self::Stack(Error::Internal(error))
    }
}

/// One declarative deploy into `org` (whose slug is `slug`).
pub struct Release<'a> {
    pub actor: Uuid,
    pub org: Uuid,
    pub slug: &'a str,
    pub owner: &'a ReleaseOwner,
    pub intent: &'a str,
    /// The version an update expects; `None` takes the current one.
    pub expected: Option<i64>,
    pub yaml: &'a str,
    pub service: Option<&'a str>,
    pub refresh: Option<&'a str>,
    pub secrets: Vec<InputSecret>,
    pub confirmed_removals: Vec<String>,
    /// A release token deploys: it may not claim another owner's volumes.
    pub release_token: bool,
}

impl Release<'_> {
    fn unchanged(&self, view: &StackView, yaml: &str) -> bool {
        view.yaml == yaml
            && self.service.is_none()
            && self.refresh.is_none()
            && self.secrets.is_empty()
            && (view.status == "ready" || view.operation.is_some())
    }

    async fn deploy(
        &self,
        state: &State,
        key: &str,
        expected: Option<i64>,
        (yaml, removals): (&str, Vec<String>),
    ) -> Result<StackView, Error> {
        let secrets = self.secrets.clone();
        state
            .stacks()
            .deploy(
                self.actor,
                self.org,
                yaml,
                self.service,
                self.refresh,
                expected,
                key,
                secrets,
                removals,
                None,
            )
            .await
    }
}

/// Creates or updates the stack `release` declares and records its owner.
pub async fn release(state: &State, release: Release<'_>) -> Result<StackView, ReleaseError> {
    let key = release.owner.request_key(release.intent)?;
    let name = stack::parse(release.yaml).map_err(Error::from)?.name;
    if let Some(view) = apply::replay(state, &release, &key).await? {
        return Ok(view);
    }
    if release.release_token {
        let claimant = claims::Claimant {
            org: release.org,
            yaml: release.yaml,
            service: release.service,
            refresh: release.refresh,
            owner: Some(release.owner),
        };
        claims::admit(state, &claimant).await?;
    }
    let (view, adopted) = match state.stacks().get(release.org, &name, None).await {
        Ok(current) => apply::update(state, &release, &key, current).await?,
        Err(Error::NotFound) => apply::create(state, &release, &key, &name).await?,
        Err(error) => return Err(error.into()),
    };
    apply::record(state, &release, &view, adopted).await?;
    Ok(view)
}
