use grund_config::stack::{self, keep};
use grund_store::stack_owners;

use super::{Release, ReleaseError, owner_of, placement};
use crate::{
    services::stacks::{Error, StackView, StacksState},
    state::State,
};

pub(super) async fn replay(
    state: &State,
    release: &Release<'_>,
    key: &str,
) -> Result<Option<StackView>, ReleaseError> {
    let Some(stored) = stack_owners::deploy_receipt(&state.pool, release.org, key)
        .await
        .map_err(Error::from)?
    else {
        return Ok(None);
    };
    let view: StackView = serde_json::from_value(stored).map_err(anyhow::Error::from)?;
    let planned = keep::plan(&view.yaml, release.yaml).map(|plan| plan.yaml);
    if planned.ok().as_deref() != Some(view.yaml.as_str()) {
        return Err(Error::IdempotencyConflict.into());
    }
    owned(state, release, &view).await?;
    Ok(Some(
        state.stacks().public_receipt(release.org, view).await?,
    ))
}

async fn owned(
    state: &State,
    release: &Release<'_>,
    view: &StackView,
) -> Result<Option<stack_owners::Owner>, ReleaseError> {
    let owner = owner_of(state, release.org, view.id).await?;
    release.owner.admit(&view.name, owner.as_ref())?;
    Ok(owner)
}

pub(super) async fn update(
    state: &State,
    release: &Release<'_>,
    key: &str,
    current: StackView,
) -> Result<(StackView, bool), ReleaseError> {
    let adopted = owned(state, release, &current).await?.is_none();
    let plan = keep::plan(&current.yaml, release.yaml).map_err(Error::from)?;
    if release.in_flight(&current, &plan.yaml) {
        return Ok((current, adopted));
    }
    let removals = if release.confirmed_removals.is_empty() {
        plan.removed
    } else {
        release.confirmed_removals.clone()
    };
    let expected = match release.expected {
        Some(version) if plan.yaml != current.yaml => version,
        _ => current.version,
    };
    let file = (plan.yaml.as_str(), removals);
    let view = release.deploy(state, key, Some(expected), file).await?;
    Ok((view, adopted))
}

pub(super) async fn create(
    state: &State,
    release: &Release<'_>,
    key: &str,
    name: &str,
) -> Result<(StackView, bool), ReleaseError> {
    let definition = stack::parse(release.yaml).map_err(Error::from)?;
    placement::require_machine(state, release.org, release.slug, &definition).await?;
    let file = (release.yaml, release.confirmed_removals.clone());
    match release.deploy(state, key, release.expected, file).await {
        Ok(view) => Ok((view, false)),
        Err(Error::Conflict) if release.expected.is_none() => {
            let current = state.stacks().get(release.org, name, None).await?;
            update(state, release, key, current).await
        }
        Err(error) => Err(error.into()),
    }
}

pub(super) async fn record(
    state: &State,
    release: &Release<'_>,
    view: &StackView,
    adopted: bool,
) -> Result<(), ReleaseError> {
    let row = release.owner.row(view.id, adopted);
    if stack_owners::record(&state.pool, release.org, &row)
        .await
        .map_err(Error::from)?
    {
        return Ok(());
    }
    let owner = owner_of(state, release.org, view.id).await?;
    release.owner.admit(&view.name, owner.as_ref())
}
