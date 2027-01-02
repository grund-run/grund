use super::*;

impl Stacks {
    pub(super) async fn operation_turn(
        &self,
        mut work: Work<'_>,
        turn: &Turn<'_>,
        mut op: Operation,
    ) -> Result<(), Error> {
        let (stack, now) = (turn.stack, turn.now);
        let revision = stack
            .revisions
            .get(&op.target_revision)
            .context("target stack revision exists")?
            .clone();
        let overdue = now >= op.deadline;
        if op.kind == Kind::Delete && overdue && op.failure.as_deref() != Some("operation_deadline")
        {
            op.failure = Some("operation_deadline".into());
        }
        if op.kind == Kind::Delete || op.halting {
            self.stop_turn(&mut work, turn, &revision, &mut op).await?;
        } else if overdue {
            self.fail_turn(&mut work, turn, op, "operation_deadline")
                .await?;
        } else {
            return self.forward_turn(work, turn, &revision, op).await;
        }
        self.finish_turn(work, turn, stack.machine_id).await
    }

    async fn forward_turn(
        &self,
        mut work: Work<'_>,
        turn: &Turn<'_>,
        revision: &Revision,
        op: Operation,
    ) -> Result<(), Error> {
        if let Some(name) = self.unreachable_release(&mut work, revision, &op).await? {
            tracing::warn!(
                stack = %turn.id,
                service = %name,
                "a stack operation awaits a release of a service it will not roll out; failing it"
            );
            self.fail_with(&mut work, turn, op, RELEASE_NOT_RUNNING)
                .await?;
        } else if let Some(name) = op.order.get(op.cursor).cloned()
            && !revision.services.contains_key(&name)
        {
            self.retire_turn(&mut work, turn, op, &name).await?;
        } else if self
            .group_recovery_allowed(&mut work, turn, revision)
            .await?
        {
            return self.recover_turn(work, turn, revision, op).await;
        } else if op.cursor >= op.order.len() {
            self.complete_turn(&mut work, turn, revision, &op).await?;
        } else {
            return self.progress_turn(work, turn, revision, op).await;
        }
        self.finish_turn(work, turn, turn.stack.machine_id).await
    }

    pub(super) async fn fail_with(
        &self,
        work: &mut Work<'_>,
        turn: &Turn<'_>,
        op: Operation,
        category: &str,
    ) -> Result<(), Error> {
        self.fail_turn(work, turn, op, category).await?;
        let failed = work.load_stack(turn.id).await?;
        if let Some(operation) = failed.operation.clone() {
            let failure = Command::Advance {
                operation,
                status: failed.status,
                machine_id: failed.machine_id,
                failure: Some(category.into()),
            };
            work.stack(turn.id, failure).await?;
        }
        Ok(())
    }

    async fn retire_turn(
        &self,
        work: &mut Work<'_>,
        turn: &Turn<'_>,
        mut op: Operation,
        name: &str,
    ) -> Result<(), Error> {
        let service = retained(turn.stack, name).context("retained service exists")?;
        let (org, id) = (turn.org, turn.id);
        if op.step != Step::Stopping {
            store::gate(work.sql(), org, id, name, false, true, Some(op.id)).await?;
            op.step = Step::Stopping;
        } else if work.load_app(service.app_id).await?.replicas.is_empty() {
            self.retire(work, org, service.app_id, turn.now).await?;
            op.cursor += 1;
            op.step = Step::Pending;
        }
        work.stack(id, advance(&op, turn.stack.machine_id)).await?;
        Ok(())
    }

    async fn complete_turn(
        &self,
        work: &mut Work<'_>,
        turn: &Turn<'_>,
        revision: &Revision,
        op: &Operation,
    ) -> Result<(), Error> {
        if !self.revision_ready(work, revision, op, turn.now).await? {
            return Ok(());
        }
        let complete = Command::Complete {
            operation_id: op.id,
            applied_revision: revision.number,
            status: Status::Ready,
            purge_after: None,
            failure: op.failure.clone(),
        };
        work.stack(turn.id, complete).await?;
        self.reserve(work, (turn.org, turn.id), totals(revision))
            .await
    }
}
