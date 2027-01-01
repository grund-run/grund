//! A stack pins a physical machine; only its customer-facing identity leaves the service.

use super::*;
use crate::extension::{VmAlias, leased_machine_id};
use tokio::sync::OnceCell;

/// One organisation's history, loaded at most once per page of stacks.
pub(super) struct StackMachines<'a> {
    state: &'a State,
    org: Uuid,
    aliases: OnceCell<Vec<VmAlias>>,
}

impl<'a> StackMachines<'a> {
    pub(super) fn new(state: &'a State, org: Uuid) -> Self {
        Self {
            state,
            org,
            aliases: OnceCell::new(),
        }
    }

    pub(super) async fn resolve(
        &self,
        machine: Option<Uuid>,
        pin: Option<(Uuid, i64)>,
    ) -> Result<Option<Uuid>, Error> {
        let Some(machine) = machine else {
            return Ok(None);
        };
        // Revisions, restarts and progress events can all repeat an old pin. Use the
        // start of this uninterrupted placement, bounded by the response version
        // (including old idempotency receipts). Deletion clears the pin. Only a
        // preview with no existing pin selects from the organisation's pool now.
        let (stack, version) = pin.unzip();
        let placement: Option<(bool, Option<DateTime<Utc>>)> = sqlx::query_as(
            "SELECT m.pool = 'organisation', CASE
                WHEN m.pool = 'organisation' THEN NULL
                WHEN $3::uuid IS NULL THEN statement_timestamp()
                ELSE (
                    SELECT recorded_at FROM (
                        SELECT version, recorded_at, data->>'machine_id' AS machine,
                               lag(data->>'machine_id') OVER (ORDER BY version) AS previous
                        FROM mire_events
                        WHERE tenant='grund' AND stream_id = 'grund-stack-' || $3::text AND version <= $4
                          AND (data->>'type' = 'operation_advanced' OR
                               (data->>'type' = 'operation_completed' AND data->>'status' = 'deleted'))
                    ) pins
                    WHERE machine = $2::text AND machine IS DISTINCT FROM previous
                    ORDER BY version DESC LIMIT 1
                ) END
             FROM grund_machines m WHERE m.machine_id = $2
               AND ((m.pool = 'organisation' AND m.home_organisation_id = $1) OR
                    (m.pool = 'management' AND ($3 IS NOT NULL OR m.pool_organisation_id = $1)))",
        )
        .bind(self.org)
        .bind(machine)
        .bind(stack)
        .bind(version)
        .fetch_optional(&self.state.pool)
        .await?;
        match placement {
            Some((true, _)) => Ok(Some(machine)),
            Some((false, Some(at))) => {
                let aliases = self
                    .aliases
                    .get_or_try_init(|| self.state.machine_aliases(self.org))
                    .await?;
                Ok(leased_machine_id(machine, at, aliases))
            }
            _ => Ok(None),
        }
    }
}

impl Stacks {
    /// Stored receipts use the internal pin, including receipts from older servers.
    /// Resolve after releasing the transaction: extensions may need a pool slot.
    pub(in crate::services) async fn public_receipt(
        &self,
        org: Uuid,
        mut view: StackView,
    ) -> Result<StackView, Error> {
        view.machine_id = StackMachines::new(&self.state, org)
            .resolve(view.machine_id, Some((view.id, view.version)))
            .await?;
        Ok(view)
    }
}
