use super::replicas::replicas_ready;
use super::*;

impl Stacks {
    pub(super) async fn service_ready(
        &self,
        work: &mut Work<'_>,
        service: &Service,
        (number, old_gone): (u32, bool),
        now: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let app = work.load_app(service.app_id).await?;
        if app.deleted || app.halted || app.current_release != Some(number) || app.rollout.is_some()
        {
            return Ok(false);
        }
        let rows = apps::app_replicas(&mut **work.sql(), service.app_id).await?;
        let settings = &service.settings;
        let wanted = (settings.copies, settings.rollout.min_ready_seconds);
        Ok(replicas_ready(
            &rows,
            number,
            wanted,
            (now, old_gone),
            |seen| self.state.hearing.seen(seen),
        ))
    }

    pub(super) async fn dependencies_ready(
        &self,
        work: &mut Work<'_>,
        (revision, op): (&Revision, &Operation),
        service: &Service,
        now: DateTime<Utc>,
    ) -> Result<bool, Error> {
        for name in &service.depends_on {
            let dependency = revision
                .services
                .get(name)
                .context("validated dependency exists")?;
            let number = self.effective_release(work, op, name, dependency).await?;
            if !self
                .service_ready(work, dependency, (number, false), now)
                .await?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) async fn revision_ready(
        &self,
        work: &mut Work<'_>,
        revision: &Revision,
        op: &Operation,
        now: DateTime<Utc>,
    ) -> Result<bool, Error> {
        for (name, service) in &revision.services {
            let number = self.effective_release(work, op, name, service).await?;
            if !self
                .service_ready(work, service, (number, true), now)
                .await?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) async fn unreachable_release(
        &self,
        work: &mut Work<'_>,
        revision: &Revision,
        op: &Operation,
    ) -> Result<Option<String>, Error> {
        for (name, service) in &revision.services {
            if op.order.contains(name) {
                continue;
            }
            let number = self.effective_release(work, op, name, service).await?;
            let app = work.load_app(service.app_id).await?;
            if !app.deleted
                && app.rollout.is_none()
                && app.current_release.is_some_and(|current| current != number)
            {
                return Ok(Some(name.clone()));
            }
        }
        Ok(None)
    }

    async fn effective_release(
        &self,
        work: &mut Work<'_>,
        op: &Operation,
        name: &str,
        service: &Service,
    ) -> Result<u32, Error> {
        let app = work.load_app(service.app_id).await?;
        Ok(service.execution_release(name, Some(op), &app))
    }
}
