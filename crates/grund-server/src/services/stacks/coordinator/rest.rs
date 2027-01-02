use super::*;

impl Stacks {
    pub(super) async fn at_rest(&self, org: Uuid, id: Uuid) -> bool {
        match self.observe_rest(org, id).await {
            Ok(unchanged) => unchanged,
            Err(error) => {
                tracing::debug!(stack_id = %id, reason = error.reason(), "stack check inconclusive; taking the locked turn");
                false
            }
        }
    }

    async fn observe_rest(&self, org: Uuid, id: Uuid) -> Result<bool, Error> {
        let mut work =
            Work::observe(&self.state.events, Uuid::now_v7(), "stack-coordinator").await?;
        let stack = work.load_stack(id).await?;
        if !stack.exists || stack.organisation_id != org || stack.operation.is_some() {
            return Ok(false);
        }
        if !matches!(stack.status, Status::Ready | Status::Degraded) {
            return Ok(true);
        }
        let now = clock(&mut work).await?;
        let turn = Turn {
            org,
            id,
            stack: &stack,
            now,
        };
        let revision = applied(&stack)?;
        if self
            .group_recovery_allowed(&mut work, &turn, revision)
            .await?
        {
            return Ok(false);
        }
        let plan = self.gate_plan(&mut work, &turn, revision).await?;
        Ok(plan.gates.is_empty() && plan.status() == stack.status)
    }

    pub(super) async fn rest_turn(&self, mut work: Work<'_>, turn: &Turn<'_>) -> Result<(), Error> {
        let stack = turn.stack;
        if !matches!(stack.status, Status::Ready | Status::Degraded) {
            return Ok(());
        }
        let revision = applied(stack)?;
        if self
            .group_recovery_allowed(&mut work, turn, revision)
            .await?
        {
            let number = revision.number;
            let mut recovery = operation(Kind::Restart, number, number, order(revision)?, turn.now);
            recovery.failure = Some("machine_unreachable".into());
            let operate = Command::Operate {
                operation: recovery,
                at: turn.now,
            };
            work.stack(turn.id, operate).await?;
            return self.finish_turn(work, turn, stack.machine_id).await;
        }
        let status = self.maintain_gates(&mut work, turn, revision).await?;
        work.stack(turn.id, Command::Health { status }).await?;
        self.finish_turn(work, turn, stack.machine_id).await
    }
}

fn applied(stack: &Stack) -> Result<&Revision, Error> {
    Ok(stack
        .revisions
        .get(&stack.applied_revision)
        .context("applied stack revision exists")?)
}

pub(super) async fn clock(work: &mut Work<'_>) -> Result<DateTime<Utc>, Error> {
    Ok(sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut **work.sql())
        .await?)
}
