//! Publishes durable appends and keeps the read models converging on the log.
//! Each worker restarts independently after a database outage.

use grund_store::delivery::{runner, subscribe, subscribe_after_import};
use grund_store::{agent_updates, domains, projections, runs, stacks};
use mire::projection::ProjectionRunner;
use notmad::{Component, ComponentInfo, MadError};
use tokio_util::sync::CancellationToken;

use crate::restart::until_cancelled;
use crate::state::State;

/// The core publication and read-model workers.
pub struct Projections {
    state: State,
}

impl Projections {
    pub fn new(state: &State) -> Self {
        Self {
            state: state.clone(),
        }
    }

    async fn runner(&self) -> anyhow::Result<ProjectionRunner> {
        let log = &self.state.events;
        let runner = runner(log.database().await?, "grund-core")?;
        let runner = subscribe(
            runner,
            log,
            projections::ACCOUNT_SUBSCRIPTION,
            projections::AccountProjection,
        )?;
        let runner = subscribe(
            runner,
            log,
            projections::ORGANISATION_SUBSCRIPTION,
            projections::OrganisationProjection,
        )?;
        let runner = subscribe(
            runner,
            log,
            projections::MACHINE_SUBSCRIPTION,
            projections::MachineProjection,
        )?;
        let runner = subscribe(
            runner,
            log,
            agent_updates::SUBSCRIPTION,
            agent_updates::AgentUpdatesProjection,
        )?;
        let runner = subscribe(
            runner,
            log,
            projections::APP_SUBSCRIPTION,
            projections::AppProjection,
        )?;
        let runner = subscribe(runner, log, stacks::SUBSCRIPTION, stacks::Projection)?;
        let runner = subscribe(runner, log, runs::SUBSCRIPTION, runs::Projection)?;
        let runner = subscribe(
            runner,
            log,
            projections::VOLUME_SUBSCRIPTION,
            projections::VolumeProjection,
        )?;
        let runner = subscribe(
            runner,
            log,
            domains::DOMAIN_SUBSCRIPTION,
            domains::DomainProjection,
        )?;
        subscribe_after_import(
            runner,
            log,
            crate::sagas::DELETION_TRIGGER_SUBSCRIPTION,
            crate::sagas::DeletionTrigger::new(&self.state.deletions),
        )
        .await
    }
}

impl Component for Projections {
    fn info(&self) -> ComponentInfo {
        "grund/projections".into()
    }

    async fn run(&self, cancellation: CancellationToken) -> Result<(), MadError> {
        let log = &self.state.events;
        let publisher = until_cancelled("publisher", cancellation.clone(), || async {
            let config = log.publisher_config().await?;
            mire::publication::serve(log.database().await?, &config, cancellation.cancelled())
                .await?;
            Ok(())
        });
        let projections = until_cancelled("projections", cancellation.clone(), || async {
            self.runner()
                .await?
                .run_prepared(cancellation.cancelled())
                .await?;
            Ok(())
        });
        let recovery = until_cancelled("pending-decisions", cancellation.clone(), || async {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
            loop {
                tokio::select! {
                    _ = cancellation.cancelled() => return Ok(()),
                    _ = tick.tick() => log.recover().await?,
                }
            }
        });
        let (published, projected, recovered) = tokio::join!(publisher, projections, recovery);
        published
            .and(projected)
            .and(recovered)
            .map_err(MadError::Inner)
    }
}
