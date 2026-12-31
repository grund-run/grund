//! Which stacks on a page a declarative release manages: the stack pages show
//! the owner and the editor warns that the next deploy overwrites edits.

use std::collections::HashMap;

use grund_store::stack_owners::Owner;
use uuid::Uuid;

use crate::{
    services::{stack_release, stacks::StackView},
    state::State,
};

#[cfg(test)]
mod tests;

/// The owner of one stack, `None` for a hand-made one.
pub async fn of_stack(state: &State, org: Uuid, stack_id: Uuid) -> anyhow::Result<Option<Owner>> {
    stack_release::owner_of(state, org, stack_id).await
}

/// The owner of the stack an editor changes; a new stack has none.
pub async fn of_named(state: &State, org: Uuid, name: &str) -> anyhow::Result<Option<Owner>> {
    if name.is_empty() {
        return Ok(None);
    }
    match grund_store::stacks::by_name(&state.pool, org, name).await? {
        Some(row) => of_stack(state, org, row.stack_id).await,
        None => Ok(None),
    }
}

/// The owners of the listed stacks, by stack id.
pub async fn of_list(
    state: &State,
    org: Uuid,
    stacks: &[StackView],
) -> anyhow::Result<HashMap<Uuid, Owner>> {
    let ids: Vec<Uuid> = stacks.iter().map(|stack| stack.id).collect();
    stack_release::owners_of(state, org, &ids).await
}

/// The list row tags of a stack.
pub fn tags(owners: &HashMap<Uuid, Owner>, stack_id: Uuid) -> &'static [&'static str] {
    if owners.contains_key(&stack_id) {
        &["Managed declaratively"]
    } else {
        &[]
    }
}
