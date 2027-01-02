use grund_store::coordinator_leases;

use super::rest::clock;
use super::*;

impl Stacks {
    pub async fn reconcile_one(&self, org: Uuid, id: Uuid) -> Result<(), Error> {
        self.turn(org, id, None).await
    }

    pub(super) async fn turn(
        &self,
        org: Uuid,
        id: Uuid,
        holder: Option<Uuid>,
    ) -> Result<(), Error> {
        if self.at_rest(org, id).await {
            return Ok(());
        }
        self.locked_turn(org, id, holder).await
    }

    async fn locked_turn(&self, org: Uuid, id: Uuid, holder: Option<Uuid>) -> Result<(), Error> {
        let mut work = Work::begin(&self.state.events, Uuid::now_v7(), "stack-coordinator").await?;
        self.lock(&mut work, org).await?;
        if let Some(holder) = holder
            && !coordinator_leases::fence(&mut **work.sql(), org, holder).await?
        {
            tracing::info!(organisation_id = %org, stack_id = %id, "lost the organisation's coordinator lease; not acting");
            return Ok(());
        }
        work.allow_stack(id);
        let stack = work.load_stack(id).await?;
        if !stack.exists || stack.organisation_id != org {
            return Err(Error::NotFound);
        }
        let now = clock(&mut work).await?;
        let turn = Turn {
            org,
            id,
            stack: &stack,
            now,
        };
        match stack.operation.clone() {
            None => self.rest_turn(work, &turn).await,
            Some(op) => self.operation_turn(work, &turn, op).await,
        }
    }
}
