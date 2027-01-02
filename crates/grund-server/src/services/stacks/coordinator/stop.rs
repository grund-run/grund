use super::*;

impl Stacks {
    pub(super) async fn stop_turn(
        &self,
        work: &mut Work<'_>,
        turn: &Turn<'_>,
        revision: &Revision,
        op: &mut Operation,
    ) -> Result<(), Error> {
        if op.cursor >= op.order.len() {
            return self.stopped(work, turn, op).await;
        }
        let stack = turn.stack;
        let name = op.order[op.cursor].clone();
        let service = match revision.services.get(&name) {
            Some(service) => service.clone(),
            None => retained(stack, &name).context("stopped service exists")?,
        };
        let app = work.load_app(service.app_id).await?;
        if op.step != Step::Stopping {
            let (org, id) = (turn.org, turn.id);
            store::gate(work.sql(), org, id, &name, false, true, Some(op.id)).await?;
            op.step = Step::Stopping;
        } else if app.replicas.is_empty() {
            op.cursor += 1;
            op.step = Step::Pending;
        }
        let status = if op.kind == Kind::Delete {
            Status::Deleting
        } else {
            Status::RollingBack
        };
        let stopping = Command::Advance {
            operation: op.clone(),
            status,
            machine_id: stack.machine_id,
            failure: op.failure.clone(),
        };
        work.stack(turn.id, stopping).await?;
        Ok(())
    }

    async fn stopped(
        &self,
        work: &mut Work<'_>,
        turn: &Turn<'_>,
        op: &Operation,
    ) -> Result<(), Error> {
        let (stack, id) = (turn.stack, turn.id);
        let deleting = op.kind == Kind::Delete;
        let purge_after = if deleting {
            self.finish_delete(work, stack, (id, op.id), turn.now)
                .await?
        } else {
            None
        };
        let complete = Command::Complete {
            operation_id: op.id,
            applied_revision: stack.applied_revision,
            status: if deleting {
                Status::Deleted
            } else {
                Status::Halted
            },
            purge_after,
            failure: if deleting { None } else { op.failure.clone() },
        };
        work.stack(id, complete).await?;
        self.reserve(work, (turn.org, id), (0, 0)).await
    }
}
