use super::*;

impl Stacks {
    pub(super) async fn group_recovery_allowed(
        &self,
        work: &mut Work<'_>,
        turn: &Turn<'_>,
        revision: &Revision,
    ) -> Result<bool, Error> {
        let Some(machine_id) = turn.stack.machine_id else {
            return Ok(false);
        };
        let Some(machine) = machines::machine(&mut **work.sql(), machine_id).await? else {
            return Ok(false);
        };
        let seen = self.state.hearing.seen(machine.last_seen_at);
        if !recovery_due(seen, turn.now, 0) || self.holds_data(work, turn, revision).await? {
            return Ok(false);
        }
        for member in store::members(&mut **work.sql(), turn.org, turn.id).await? {
            if !self
                .member_movable(work, turn, revision, &member, seen)
                .await?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn member_movable(
        &self,
        work: &mut Work<'_>,
        turn: &Turn<'_>,
        revision: &Revision,
        member: &store::Member,
        seen: Option<DateTime<Utc>>,
    ) -> Result<bool, Error> {
        let service = match revision.services.get(&member.service) {
            Some(service) => service.clone(),
            None => retained(turn.stack, &member.service)
                .context("owned service exists in revision history")?,
        };
        let app = work.load_app(member.app_id).await?;
        let pinned = member.exclusive || service.exclusive;
        let volumes = !service.release.spec.volumes.is_empty()
            || app
                .target()
                .and_then(|number| app.release(number))
                .is_some_and(|release| !release.spec.volumes.is_empty());
        let due = recovery_due(seen, turn.now, app.settings.reschedule_after_seconds)
            && recovery_due(seen, turn.now, service.settings.reschedule_after_seconds);
        Ok(!pinned && !volumes && due)
    }

    async fn holds_data(
        &self,
        work: &mut Work<'_>,
        turn: &Turn<'_>,
        revision: &Revision,
    ) -> Result<bool, Error> {
        let retained_volume: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM grund_volumes v JOIN grund_stack_members m \
             ON m.organisation_id=v.organisation_id AND m.app_id=v.app_id \
             WHERE m.organisation_id=$1 AND m.stack_id=$2 AND v.status<>'deleted')",
        )
        .bind(turn.org)
        .bind(turn.id)
        .fetch_one(&mut **work.sql())
        .await?;
        Ok(retained_volume
            || revision
                .services
                .values()
                .any(|service| service.exclusive || !service.release.spec.volumes.is_empty()))
    }

    pub(super) async fn recover_turn(
        &self,
        mut work: Work<'_>,
        turn: &Turn<'_>,
        revision: &Revision,
        op: Operation,
    ) -> Result<(), Error> {
        let placement = self
            .choose_machine(work.sql(), turn.org, revision, None, Some(turn.id))
            .await?;
        let Some(machine) = placement.machine else {
            let waiting = Command::Advance {
                operation: op,
                status: Status::Waiting,
                machine_id: turn.stack.machine_id,
                failure: Some("machine_unreachable".into()),
            };
            work.stack(turn.id, waiting).await?;
            return self.finish_turn(work, turn, turn.stack.machine_id).await;
        };
        let machine_name = machine_name(&mut work, machine).await?;
        for service in revision.services.values() {
            let app = work.load_app(service.app_id).await?;
            if app.deleted {
                continue;
            }
            let mut settings = app.settings.clone();
            settings.machines = vec![machine_name.clone()];
            settings.auto_rollback = false;
            let at = turn.now;
            let configure = AppCommand::Configure {
                actor: Uuid::nil(),
                settings,
                at,
            };
            work.app(service.app_id, configure).await?;
        }
        let mut moved = advance(&op, Some(machine));
        if let Command::Advance { failure, .. } = &mut moved {
            *failure = Some("machine_unreachable".into());
        }
        work.stack(turn.id, moved).await?;
        let reserved = (placement.memory, placement.cpu);
        self.reserve(&mut work, (turn.org, turn.id), reserved)
            .await?;
        self.finish_turn(work, turn, Some(machine)).await
    }
}

pub(super) async fn machine_name(work: &mut Work<'_>, machine: Uuid) -> Result<String, Error> {
    Ok(
        sqlx::query_scalar("SELECT pool_name FROM grund_machines WHERE machine_id=$1")
            .bind(machine)
            .fetch_one(&mut **work.sql())
            .await?,
    )
}

pub(super) fn recovery_due(
    seen: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    reschedule_seconds: u32,
) -> bool {
    seen.is_some_and(|seen| {
        let elapsed = now - seen;
        elapsed > grund_domain::app::placement::UNREACHABLE_AFTER
            && elapsed >= Duration::seconds(i64::from(reschedule_seconds))
    })
}
