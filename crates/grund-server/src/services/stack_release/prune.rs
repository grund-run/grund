//! Pruning, as Flux `prune: true` (design §5): the stacks one Forest owner
//! holds that its destination's inventory no longer lists are deleted, unless
//! their last release said `prune: false`; their members with volumes are kept
//! as orphans until an owner purges them. Unowned stacks are never touched,
//! and an empty inventory is refused rather than read as "delete everything".

use std::collections::BTreeSet;

use grund_store::stack_inventory::{self, Held};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::ReleaseError;
use crate::services::deletion::{Deletion, StackDeletion};
use crate::{
    services::stacks::{Error, StacksState},
    state::State,
};

#[cfg(test)]
mod tests;

/// The most stacks one destination's inventory lists.
pub const MAX_INVENTORY: usize = 32;

/// Which owner's stacks to prune, and what its destination still lists.
pub struct Prune<'a> {
    pub actor: Uuid,
    pub org: Uuid,
    /// Empty matches the project in any Forest organisation.
    pub forest_organisation: &'a str,
    pub project: &'a str,
    pub destination: &'a str,
    /// Every stack the destination lists; empty only with `all`.
    pub inventory: &'a [String],
    /// Prune every stack the owner holds.
    pub all: bool,
    pub intent: &'a str,
}

/// What a prune did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Pruned {
    pub deleted: Vec<String>,
    pub kept: Vec<String>,
}

fn inventory(prune: &Prune<'_>) -> Result<BTreeSet<String>, ReleaseError> {
    if prune.project.is_empty() || prune.destination.is_empty() {
        return Err(ReleaseError::Invalid(
            "owner.project and owner.destination are required".into(),
        ));
    }
    if prune.all != prune.inventory.is_empty() {
        return Err(ReleaseError::Invalid(
            "send the destination's stacks, or all to prune every stack of the owner; \
             an empty inventory is never read as delete everything"
                .into(),
        ));
    }
    let names: BTreeSet<String> = prune.inventory.iter().cloned().collect();
    if names.len() != prune.inventory.len() || names.len() > MAX_INVENTORY {
        return Err(ReleaseError::Invalid(format!(
            "stacks must name at most {MAX_INVENTORY} stacks, each once"
        )));
    }
    Ok(names)
}

fn request_key(prune: &Prune<'_>, stack: &str) -> String {
    let digest = Sha256::digest(format!("{}\n{}\n{stack}", prune.destination, prune.intent));
    let hex: String = digest.iter().take(20).map(|b| format!("{b:02x}")).collect();
    format!("prune:{hex}")
}

async fn delete(state: &State, prune: &Prune<'_>, held: &Held) -> Result<(), ReleaseError> {
    let key = request_key(prune, &held.name);
    for _ in 0..2 {
        let current = state.stacks().get(prune.org, &held.name, None).await?;
        if matches!(current.status.as_str(), "deleting" | "deleted") {
            return Ok(());
        }
        stack_inventory::mark_pruning(&state.pool, prune.org, held.stack_id)
            .await
            .map_err(Error::from)?;
        let deleted = state
            .stacks()
            .delete(StackDeletion {
                actor: prune.actor,
                org: prune.org,
                name: &held.name,
                expected: Some(current.version),
                request_key: &key,
            })
            .await;
        let operation = deleted
            .as_ref()
            .ok()
            .and_then(|view| view.operation.as_deref());
        let operation = operation.and_then(|id| id.parse::<Uuid>().ok());
        stack_inventory::mark_pruned(&state.pool, prune.org, held.stack_id, operation)
            .await
            .map_err(Error::from)?;
        match deleted {
            Err(Error::Conflict) => continue,
            result => return result.map(|_| ()).map_err(ReleaseError::from),
        }
    }
    Err(Error::Conflict.into())
}

/// Deletes the owner's stacks its inventory no longer lists.
pub async fn prune(state: &State, prune: Prune<'_>) -> Result<Pruned, ReleaseError> {
    let listed = inventory(&prune)?;
    let held = stack_inventory::held(
        &state.pool,
        prune.org,
        prune.forest_organisation,
        prune.project,
        prune.destination,
    )
    .await
    .map_err(Error::from)?;
    let mut pruned = Pruned::default();
    for stack in held.iter().filter(|stack| !listed.contains(&stack.name)) {
        if !stack.prune {
            pruned.kept.push(stack.name.clone());
            continue;
        }
        delete(state, &prune, stack).await?;
        pruned.deleted.push(stack.name.clone());
    }
    Ok(pruned)
}
