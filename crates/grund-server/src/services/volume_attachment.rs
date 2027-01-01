//! Attaching a volume to a stack service, or detaching it, by editing the
//! stack's stored file and deploying it like a dashboard edit (grund-docs
//! design/volumes.md §7, decision 6). A declaratively managed stack is
//! never edited: the next release from Git would undo it.

use grund_config::stack::volume_edit::{self, EditError, Mount};
use grund_store::volume_resources::OrganisationVolume;
use uuid::Uuid;

use crate::{
    services::{
        VolumesState, stack_release,
        stacks::{Error, StackView, StacksState},
        volumes::{VolumesError, resources::claimed},
    },
    state::State,
};

/// Where to attach a volume: a stack service's mount, at `path` or the
/// volume's own path.
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    pub stack: &'a str,
    pub service: &'a str,
    pub mount: &'a str,
    pub path: Option<&'a str>,
}

/// The refusal for a stack a declarative release manages.
pub const MANAGED: &str = "managed declaratively: change forest.cue";

fn refused(message: impl Into<String>) -> VolumesError {
    VolumesError::Invalid(message.into())
}

fn edit_error(error: EditError) -> VolumesError {
    refused(error.to_string())
}

fn stack_error(stack: &str, error: Error) -> VolumesError {
    match error {
        Error::NotFound => refused(format!("there is no stack {stack}")),
        Error::Conflict | Error::IdempotencyConflict => VolumesError::Conflict,
        Error::Internal(error) => VolumesError::Internal(error),
        other => refused(other.to_string()),
    }
}

async fn editable(state: &State, org: Uuid, stack: &str) -> Result<StackView, VolumesError> {
    let view = state.stacks().get(org, stack, None).await;
    let view = view.map_err(|error| stack_error(stack, error))?;
    if stack_release::owner_of(state, org, view.id)
        .await?
        .is_some()
    {
        return Err(refused(MANAGED));
    }
    Ok(view)
}

async fn deploy(
    state: &State,
    (actor, org): (Uuid, Uuid),
    stack: &StackView,
    yaml: &str,
    key: &str,
) -> Result<StackView, VolumesError> {
    let expected = Some(stack.version);
    let stacks = state.stacks();
    let deployed = stacks.deploy(
        actor,
        org,
        yaml,
        None,
        None,
        expected,
        key,
        vec![],
        vec![],
        None,
    );
    deployed
        .await
        .map_err(|error| stack_error(&stack.name, error))
}

fn attachable(volume: &OrganisationVolume) -> Result<(), VolumesError> {
    match volume.lifecycle.as_str() {
        "attached" => Err(claimed(volume)),
        "deleting" => Err(refused("the volume is deleted; undelete it first")),
        _ => Ok(()),
    }
}

/// The stack service and mount that claim `volume`.
pub fn claimed_at(volume: &OrganisationVolume) -> Result<(&str, Mount<'_>), VolumesError> {
    let not_attached = || refused("the volume is not attached to a stack service");
    if volume.lifecycle != "attached" {
        return Err(not_attached());
    }
    let stack = volume.stack_name.as_deref().ok_or_else(not_attached)?;
    let service = volume.row.service.as_deref().ok_or_else(not_attached)?;
    let mount = volume.row.name.as_str();
    Ok((stack, Mount { service, mount }))
}

/// Attaches the volume named `volume` at `target` in a new stack revision.
pub async fn attach(
    state: &State,
    (actor, org): (Uuid, Uuid),
    volume: &str,
    target: Target<'_>,
    key: &str,
) -> Result<StackView, VolumesError> {
    let found = state.volumes().named(org, volume).await?;
    attachable(&found)?;
    let stack = editable(state, org, target.stack).await?;
    let path = target.path.unwrap_or(&found.row.path);
    let mount = Mount {
        service: target.service,
        mount: target.mount,
    };
    let yaml = volume_edit::attach(&stack.yaml, mount, volume, path).map_err(edit_error)?;
    deploy(state, (actor, org), &stack, &yaml, key).await
}

/// Detaches the volume named `volume` from the stack service that claims it.
pub async fn detach(
    state: &State,
    (actor, org): (Uuid, Uuid),
    volume: &str,
    key: &str,
) -> Result<StackView, VolumesError> {
    let found = state.volumes().named(org, volume).await?;
    let (stack, mount) = claimed_at(&found)?;
    let stack = editable(state, org, stack).await?;
    let yaml = volume_edit::detach(&stack.yaml, mount).map_err(edit_error)?;
    deploy(state, (actor, org), &stack, &yaml, key).await
}

#[cfg(test)]
mod tests;
