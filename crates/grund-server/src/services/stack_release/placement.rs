//! Placement for a release that creates a stack (design §3): a release never
//! leases capacity, so an organisation without an eligible machine fails the
//! release before anything is created.

use grund_config::stack::Definition;
use grund_store::machines::{self, MachineRow};
use uuid::Uuid;

use super::ReleaseError;
use crate::state::State;

/// Whether `row` may run stack services for `definition`: active or leased,
/// not cordoned, not reporting an agent without stack services (an agent
/// that has not connected yet reports nothing), and named when the stack
/// names machines.
pub fn eligible(row: &MachineRow, definition: &Definition) -> bool {
    let name = row.pool_name.as_deref().unwrap_or(&row.name);
    matches!(row.state.as_str(), "active" | "leased")
        && row.cordoned_at.is_none()
        && row
            .capabilities
            .as_ref()
            .is_none_or(|c| c.0["stack_services"].as_bool() == Some(true))
        && (definition.machines.is_empty() || definition.machines.iter().any(|m| m == name))
}

/// Fails with "no eligible machine in org <slug>" when none of the
/// organisation's machines is [`eligible`].
pub async fn require_machine(
    state: &State,
    org: Uuid,
    slug: &str,
    definition: &Definition,
) -> Result<(), ReleaseError> {
    let rows = machines::organisation_machines(&state.pool, org)
        .await
        .map_err(anyhow::Error::from)?;
    if rows.iter().any(|row| eligible(row, definition)) {
        return Ok(());
    }
    Err(ReleaseError::NoMachine(format!(
        "no eligible machine in org {slug}"
    )))
}
