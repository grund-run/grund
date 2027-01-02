use grund_domain::app::App;

use super::recovery::machine_name;
use super::release::release;
use super::*;

impl Stacks {
    pub(super) async fn start_service(
        &self,
        work: &mut Work<'_>,
        turn: &Turn<'_>,
        (revision, name, machine): (&Revision, &str, Uuid),
        app: &App,
        op: &mut Operation,
    ) -> Result<(), Error> {
        let (org, id) = (turn.org, turn.id);
        let service = revision
            .services
            .get(name)
            .context("target service exists")?;
        let machine_name = machine_name(work, machine).await?;
        if app.deleted {
            self.restore_member(work, turn, revision, service).await?;
        }
        let mut settings = service.settings.clone();
        settings.machines = vec![machine_name];
        settings.auto_rollback = false;
        let configure = AppCommand::Configure {
            actor: Uuid::nil(),
            settings,
            at: turn.now,
        };
        work.app(service.app_id, configure).await?;
        self.member_volumes(work, turn, name, service).await?;
        let number = release(work, turn.now, service, app, (op, name)).await?;
        op.releases.insert(name.to_owned(), number);
        store::gate(work.sql(), org, id, name, true, false, Some(op.id)).await?;
        op.step = Step::Applying;
        work.stack(id, advance(op, Some(machine))).await?;
        Ok(())
    }

    async fn restore_member(
        &self,
        work: &mut Work<'_>,
        turn: &Turn<'_>,
        revision: &Revision,
        service: &Service,
    ) -> Result<(), Error> {
        let volumes = &service.release.spec.volumes;
        self.restore_child(
            work,
            turn.org,
            service.app_id,
            Uuid::nil(),
            turn.now,
            volumes,
        )
        .await?;
        if !service.release.spec.ports.iter().any(|port| port.public) {
            return Ok(());
        }
        let public = revision
            .public_service
            .as_ref()
            .and_then(|name| revision.services.get(name))
            .map(|service| service.app_id);
        let (org, id, stack) = (turn.org, turn.id, &turn.stack.name);
        self.state
            .domains()
            .rebind_stack_public_in(work, Uuid::nil(), org, id, public, public, stack)
            .await
            .map_err(anyhow::Error::from)?;
        Ok(())
    }

    async fn member_volumes(
        &self,
        work: &mut Work<'_>,
        turn: &Turn<'_>,
        name: &str,
        service: &Service,
    ) -> Result<(), Error> {
        let volumes = &service.release.spec.volumes;
        self.state
            .volumes()
            .request_purged_in(work, turn.org, service.app_id, volumes)
            .await
            .map_err(anyhow::Error::from)?;
        let member = crate::services::volumes::claims::Member {
            stack_id: turn.id,
            stack: &turn.stack.name,
            service: name,
        };
        self.state
            .volumes()
            .resolve_release_in(work, (turn.org, service.app_id), Some(member), volumes)
            .await
            .map_err(|error| declared::volume_refusal(name, error))?;
        Ok(())
    }
}
