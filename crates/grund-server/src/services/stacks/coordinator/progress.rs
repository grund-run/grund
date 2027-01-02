use super::*;

impl Stacks {
    pub(super) async fn progress_turn(
        &self,
        mut work: Work<'_>,
        turn: &Turn<'_>,
        revision: &Revision,
        mut op: Operation,
    ) -> Result<(), Error> {
        let stack = turn.stack;
        let placement = self
            .choose_machine(
                work.sql(),
                turn.org,
                revision,
                stack.machine_id,
                Some(turn.id),
            )
            .await?;
        let Some(machine) = placement.machine else {
            return self
                .unplaced(work, turn, op, placement.exceeds.is_some())
                .await;
        };
        let reserved = (placement.memory, placement.cpu);
        self.reserve(&mut work, (turn.org, turn.id), reserved)
            .await?;
        if stack.machine_id != Some(machine) || stack.status == Status::Waiting {
            work.stack(turn.id, advance(&op, Some(machine))).await?;
        }
        self.maintain_active_gates(&mut work, turn, revision, &op)
            .await?;
        self.step(&mut work, turn, (revision, machine), &mut op)
            .await?;
        self.finish_turn(work, turn, Some(machine)).await
    }

    async fn step(
        &self,
        work: &mut Work<'_>,
        turn: &Turn<'_>,
        (revision, machine): (&Revision, Uuid),
        op: &mut Operation,
    ) -> Result<(), Error> {
        let name = op.order[op.cursor].clone();
        let service = revision
            .services
            .get(&name)
            .context("target service exists")?;
        let app = work.load_app(service.app_id).await?;
        if op.step == Step::Pending {
            let dependencies = (revision, &*op);
            if !op.compensating
                && !self
                    .dependencies_ready(work, dependencies, service, turn.now)
                    .await?
            {
                return Ok(());
            }
            let target = (revision, name.as_str(), machine);
            self.start_service(work, turn, target, &app, op).await?;
        } else if app.halted {
            self.fail_turn(work, turn, op.clone(), "service_readiness")
                .await?;
        } else {
            let number = execution_release(op, &name, service);
            if self
                .service_ready(work, service, (number, true), turn.now)
                .await?
            {
                self.end_dropped_mounts(work, (turn.org, turn.id), &name, service)
                    .await?;
                op.cursor += 1;
                op.step = Step::Pending;
                work.stack(turn.id, advance(op, Some(machine))).await?;
            }
        }
        Ok(())
    }

    async fn unplaced(
        &self,
        mut work: Work<'_>,
        turn: &Turn<'_>,
        op: Operation,
        exceeds: bool,
    ) -> Result<(), Error> {
        let stack = turn.stack;
        if exceeds && !op.compensating {
            self.fail_with(&mut work, turn, op, INSUFFICIENT_CAPACITY)
                .await?;
            return self.finish_turn(work, turn, stack.machine_id).await;
        }
        let waiting = Command::Advance {
            operation: op,
            status: Status::Waiting,
            machine_id: stack.machine_id,
            failure: stack.failure.clone(),
        };
        work.stack(turn.id, waiting).await?;
        work.commit().await?;
        Ok(())
    }
}
