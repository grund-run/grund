//! Reading which stacks a declarative release manages, for the API, the
//! dashboard and the CLI.

use std::collections::HashMap;

use grund_store::stack_owners::{self, Owner};
use uuid::Uuid;

use crate::state::State;

/// The release that manages one stack, `None` for a hand-made stack.
pub async fn owner_of(state: &State, org: Uuid, stack_id: Uuid) -> anyhow::Result<Option<Owner>> {
    Ok(stack_owners::get(&state.pool, org, stack_id).await?)
}

/// The releases that manage some of an organisation's stacks, by stack id.
pub async fn owners_of(
    state: &State,
    org: Uuid,
    stack_ids: &[Uuid],
) -> anyhow::Result<HashMap<Uuid, Owner>> {
    let rows = stack_owners::of_stacks(&state.pool, org, stack_ids).await?;
    Ok(rows.into_iter().map(|row| (row.stack_id, row)).collect())
}
