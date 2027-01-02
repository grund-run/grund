use super::*;

impl Stacks {
    pub(super) async fn fail_turn(
        &self,
        work: &mut Work<'_>,
        turn: &Turn<'_>,
        mut op: Operation,
        category: &str,
    ) -> Result<(), Error> {
        let (stack, id) = (turn.stack, turn.id);
        if op.compensating {
            let halted = Command::Complete {
                operation_id: op.id,
                applied_revision: stack.applied_revision,
                status: Status::Halted,
                purge_after: None,
                failure: Some("rollback_failed".into()),
            };
            work.stack(id, halted).await?;
            return Ok(());
        }
        reverse_attempted(&mut op);
        op.failure = Some(category.into());
        op.compensating = true;
        op.cursor = 0;
        op.step = Step::Pending;
        op.deadline = turn.now + Duration::seconds(1800);
        if op.previous_revision == 0 {
            op.order = order(target(stack, &op)?)?;
            op.order.reverse();
            op.halting = true;
            let halting = Command::Advance {
                operation: op,
                status: Status::RollingBack,
                machine_id: stack.machine_id,
                failure: Some(category.into()),
            };
            work.stack(id, halting).await?;
            return Ok(());
        }
        self.compensate(work, turn, op).await
    }

    async fn compensate(
        &self,
        work: &mut Work<'_>,
        turn: &Turn<'_>,
        mut op: Operation,
    ) -> Result<(), Error> {
        let stack = turn.stack;
        let mut prior = stack
            .revisions
            .get(&op.previous_revision)
            .context("prior complete revision exists")?
            .clone();
        op.order = self.rollback_order(work, stack, &op, &prior).await?;
        prior.number = stack.desired_revision + 1;
        prior.rollback_of = Some(op.previous_revision);
        prior.created_at = turn.now;
        prior.created_by = Uuid::nil();
        op.kind = Kind::Rollback;
        op.target_revision = prior.number;
        op.releases.clear();
        for name in &op.order {
            if let Some(service) = prior.services.get_mut(name) {
                let app = work.load_app(service.app_id).await?;
                let current = service.execution_release(name, None, &app);
                service.release.number = if !app.deleted && app.current_release == Some(current) {
                    current
                } else {
                    app.latest_release().map_or(1, |r| r.number + 1)
                };
                op.releases.insert(name.clone(), service.release.number);
            }
        }
        let previous = stack.revisions.get(&stack.desired_revision);
        let previous_public = previous.and_then(public_app);
        let restored_public = public_app(&prior);
        let compensate = Command::Compensate {
            operation_id: op.id,
            revision: prior,
            operation: op,
        };
        work.stack(turn.id, compensate).await?;
        let publics = (previous_public, restored_public);
        self.state
            .domains()
            .rebind_stack_public_in(
                work,
                Uuid::nil(),
                turn.org,
                turn.id,
                publics.0,
                publics.1,
                &stack.name,
            )
            .await
            .map_err(anyhow::Error::from)?;
        Ok(())
    }

    async fn rollback_order(
        &self,
        work: &mut Work<'_>,
        stack: &Stack,
        op: &Operation,
        prior: &Revision,
    ) -> Result<Vec<String>, Error> {
        let mut removed = order(target(stack, op)?)?;
        removed.reverse();
        removed.retain(|name| !prior.services.contains_key(name));
        for name in order(prior)? {
            let service = &prior.services[&name];
            let app = work.load_app(service.app_id).await?;
            let drifted = !app.deleted
                && app
                    .current_release
                    .is_some_and(|current| current != service.execution_release(&name, None, &app));
            if op.order.contains(&name) || drifted {
                removed.push(name);
            }
        }
        Ok(removed)
    }
}

fn target<'s>(stack: &'s Stack, op: &Operation) -> Result<&'s Revision, Error> {
    Ok(stack
        .revisions
        .get(&op.target_revision)
        .context("failed target revision exists")?)
}

fn public_app(revision: &Revision) -> Option<Uuid> {
    let name = revision.public_service.as_ref()?;
    revision.services.get(name).map(|service| service.app_id)
}

pub(super) fn reverse_attempted(op: &mut Operation) {
    op.order
        .truncate(op.cursor + usize::from(op.step != Step::Pending));
    op.order.reverse();
}
