//! Work that needs another service's answer before it can finish, run as
//! mire sagas (mire-sagas): durable, retried, and resumable after a crash.
//!
//! `organisation-deletion` is the first. An owner asks to delete an
//! organisation (`DeletionRequested`); billing must agree before anything is
//! deleted (grund-docs design/billing.md). Two steps, both fulfilled by
//! [`DeletionPublisher`] from the saga outbox, so a billing outage retries
//! instead of failing:
//!
//! ```text
//!   DeletionRequested ─► billing: CheckDeletion (Free: allowed at once)
//!                     ─► conclude: Delete, or CancelDeletion with billing's reason
//! ```
//!
//! The saga starts from the organisation stream through the projection
//! runner ([`DeletionTrigger`], at least once), and the request path also
//! triggers it at once so nobody waits for the runner's next pass. A second
//! trigger for the same request is a no-op.

use std::{sync::Arc, time::Duration};

use anyhow::Context;
use chrono::Utc;
use futures_util::FutureExt;
use grund_domain::organisation::{Organisation, OrganisationCommand, OrganisationEvent};
use grund_store::{
    delivery::{Model, PageEvent},
    eventing::Log,
    organisations,
    work::Work,
};
use mire::{EventTypeStatic, effects::DeliveryError, routing::TenantId, store::ApplicationId};
use mire_sagas::{
    EffectOutcome, Emit, EmitPublisher, OutboxMessage, Output, PgSagaRunner, Publication, Saga,
    SagaBuilder, SagaConfig, SagaWorker, Start, task,
};
use notmad::{Component, ComponentInfo, MadError};
use serde::{Deserialize, Serialize};
use tokio::sync::OnceCell;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{
    services::{
        billing::{self, Change, Deletion},
        outbox::wake,
    },
    state::State,
};

/// How long a step whose service did not answer waits before it is retried.
pub const RETRY_DELAY: Duration = Duration::from_secs(5);

/// The subscription that starts deletion sagas from organisation events.
pub const DELETION_TRIGGER_SUBSCRIPTION: &str = "grund-organisation-deletion-trigger-v1";

/// The `organisation-deletion` saga.
pub struct OrganisationDeletion;

/// What the saga remembers about the request it serves.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeletionState {
    pub organisation_id: Uuid,
    pub request_id: Uuid,
}

/// Asks billing whether the organisation may be deleted.
#[derive(Debug, Clone, Serialize, Deserialize, mire::EventData)]
#[mire(event_type = "grund.billing.check_deletion")]
pub struct CheckDeletion {
    pub organisation_id: Uuid,
}

/// Billing's answer.
#[derive(Debug, Clone, Serialize, Deserialize, mire::EventData)]
#[mire(event_type = "grund.billing.deletion_checked")]
pub struct DeletionChecked {
    pub allowed: bool,
    pub reason: String,
}

/// Deletes the organisation, or cancels the request, as billing decided.
#[derive(Debug, Clone, Serialize, Deserialize, mire::EventData)]
#[mire(event_type = "grund.organisation.conclude_deletion")]
pub struct ConcludeDeletion {
    pub organisation_id: Uuid,
    pub request_id: Uuid,
    pub allowed: bool,
    pub reason: String,
}

/// Whether the organisation is gone.
#[derive(Debug, Clone, Serialize, Deserialize, mire::EventData)]
#[mire(event_type = "grund.organisation.deletion_concluded")]
pub struct DeletionConcluded {
    pub deleted: bool,
}

fn ask_billing(mire_sagas::State(s): mire_sagas::State<DeletionState>) -> Emit {
    Emit::event(CheckDeletion {
        organisation_id: s.organisation_id,
    })
}

fn conclude(
    mire_sagas::State(s): mire_sagas::State<DeletionState>,
    Output(decision): Output<DeletionChecked>,
) -> Emit {
    Emit::event(ConcludeDeletion {
        organisation_id: s.organisation_id,
        request_id: s.request_id,
        allowed: decision.allowed,
        reason: decision.reason,
    })
}

impl Saga for OrganisationDeletion {
    type State = DeletionState;

    fn name() -> &'static str {
        "organisation-deletion"
    }

    fn build(b: SagaBuilder<Self>) -> SagaBuilder<Self> {
        b.start_on::<Organisation, _>(|event: &OrganisationEvent| match event {
            OrganisationEvent::DeletionRequested {
                request_id,
                organisation_id,
                ..
            } => Some(Start {
                instance_id: request_id.to_string(),
                state: DeletionState {
                    organisation_id: *organisation_id,
                    request_id: *request_id,
                },
            }),
            _ => None,
        })
        .step(
            "billing",
            task(ask_billing).on_response_event::<DeletionChecked>(),
        )
        .step(
            "conclude",
            task(conclude)
                .after("billing")
                .on_response_event::<DeletionConcluded>()
                .terminal_success(),
        )
        .allow_unhandled::<CheckDeletion>()
        .allow_unhandled::<ConcludeDeletion>()
    }
}

type Runner = Arc<PgSagaRunner<OrganisationDeletion>>;

/// Shares a deletion runner between the request path, reaction and worker.
#[derive(Clone)]
pub struct Deletions {
    events: Log,
    runner: Arc<OnceCell<Runner>>,
}

impl Deletions {
    pub fn new(events: Log) -> Self {
        Self {
            events,
            runner: Arc::new(OnceCell::new()),
        }
    }

    async fn runner(&self) -> anyhow::Result<&Runner> {
        self.runner
            .get_or_try_init(|| async {
                let topology = OrganisationDeletion::build(SagaBuilder::for_saga());
                let config = SagaConfig::new(TenantId::new("grund")?, ApplicationId::new("grund")?);
                let store = self.events.native().await?;
                Ok(Arc::new(PgSagaRunner::new(
                    topology,
                    store.clone(),
                    config,
                )?))
            })
            .await
    }

    /// Starts the saga for a `DeletionRequested`. Any other event, or a second
    /// start for the same request, does nothing.
    pub async fn start(&self, event: &OrganisationEvent) -> anyhow::Result<()> {
        if matches!(event, OrganisationEvent::DeletionRequested { .. }) {
            self.runner()
                .await?
                .trigger::<Organisation>(event)
                .boxed()
                .await?;
        }
        Ok(())
    }
}

/// Starts deletion sagas from the organisation stream, at least once.
pub struct DeletionTrigger {
    deletions: Deletions,
}

impl DeletionTrigger {
    pub fn new(deletions: &Deletions) -> Self {
        Self {
            deletions: deletions.clone(),
        }
    }
}

impl Model for DeletionTrigger {
    type Aggregate = Organisation;

    async fn apply(
        &self,
        event: PageEvent<OrganisationEvent>,
        _: &mut sqlx::PgConnection,
    ) -> anyhow::Result<()> {
        self.deletions.start(&event.event).await
    }
}

/// Answers each durable intent. Unavailable services retry after [`RETRY_DELAY`];
/// a billing refusal is an answer, not a delivery error.
pub struct DeletionPublisher {
    state: State,
}

fn invalid(error: impl std::fmt::Display) -> DeliveryError {
    DeliveryError::Fail(error.to_string())
}

fn retry(error: impl std::fmt::Display) -> DeliveryError {
    DeliveryError::Retry {
        after: RETRY_DELAY,
        reason: error.to_string(),
    }
}

impl EmitPublisher for DeletionPublisher {
    async fn publish(&self, msg: &OutboxMessage) -> Result<Publication, DeliveryError> {
        let response = match msg.event_type() {
            CheckDeletion::EVENT_TYPE => {
                let request = CheckDeletion::deserialize(msg.payload()).map_err(invalid)?;
                let check = self.state.billing.check_deletion(request.organisation_id);
                let answer = match check.await {
                    Deletion::Allowed => DeletionChecked {
                        allowed: true,
                        reason: String::new(),
                    },
                    Deletion::Refused(reason) => DeletionChecked {
                        allowed: false,
                        reason,
                    },
                    Deletion::Unavailable => return Err(retry("billing could not be asked")),
                };
                EffectOutcome::response(&answer)
            }
            ConcludeDeletion::EVENT_TYPE => {
                let request = ConcludeDeletion::deserialize(msg.payload()).map_err(invalid)?;
                let deleted = conclude_deletion(&self.state, request)
                    .await
                    .map_err(retry)?;
                EffectOutcome::response(&DeletionConcluded { deleted })
            }
            other => {
                return Err(DeliveryError::Fail(format!(
                    "unknown deletion request {other}"
                )));
            }
        };
        Ok(Publication::Completed(response.map_err(invalid)?))
    }
}

async fn conclude_deletion(state: &State, request: ConcludeDeletion) -> anyhow::Result<bool> {
    let organisation_id = request.organisation_id;
    let request_id = request.request_id;
    let organisation = state
        .events
        .load::<Organisation>(&organisation_id.to_string())
        .await?
        .context("missing organisation for deletion")?
        .state;
    if organisation.deleted {
        return Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM grund_organisations \
             WHERE organisation_id = $1 AND deletion_request_id = $2 AND deleted_at IS NOT NULL)",
        )
        .bind(organisation_id)
        .bind(request_id)
        .fetch_one(&state.pool)
        .await?);
    }
    if organisation.pending_deletion.map(|p| p.request_id) != Some(request_id) {
        return Ok(false);
    }
    if request.allowed {
        for extension in state.extensions.iter() {
            anyhow::ensure!(
                extension
                    .prepare_organisation_deletion(state, organisation_id)
                    .await?,
                "organisation deletion is waiting for safe resource return"
            );
        }
    }
    let now = Utc::now();
    let mut work = Work::begin(&state.events, request_id, "organisation-deletion").await?;
    let deleted = if request.allowed {
        let events = work
            .organisation(
                organisation_id,
                OrganisationCommand::Delete {
                    request_id,
                    at: now,
                },
            )
            .await?;
        if !events.is_empty() {
            organisations::withdraw_all(work.sql(), organisation_id).await?;
            let slug = organisations::slug_of(&mut **work.sql(), organisation_id)
                .await?
                .unwrap_or_default();
            billing::queue_change(
                state,
                work.sql(),
                organisation_id,
                &slug,
                Change::Deleted,
                now,
            )
            .await?;
        }
        !events.is_empty()
    } else {
        work.organisation(
            organisation_id,
            OrganisationCommand::CancelDeletion {
                request_id,
                actor: None,
                reason: request.reason,
                at: now,
            },
        )
        .await?;
        false
    };
    work.commit().await?;
    if deleted {
        tracing::info!(%organisation_id, %request_id, "organisation deleted");
        if state.billing.enabled() {
            wake(state).await;
        }
    } else {
        tracing::info!(%organisation_id, %request_id, "organisation deletion cancelled");
    }
    Ok(deleted)
}

/// The notmad component that drives deletion sagas: recovery, timeouts and
/// the saga outbox. A database outage stops the worker; it is built again
/// and restarted (`restart::until_cancelled`) rather than taking the process
/// down.
pub struct DeletionWorker {
    state: State,
}

impl DeletionWorker {
    pub fn new(state: &State) -> Self {
        Self {
            state: state.clone(),
        }
    }

    async fn worker(&self) -> anyhow::Result<SagaWorker<OrganisationDeletion>> {
        let runner = self.state.deletions.runner().await?;
        let database = self.state.events.database().await?;
        let worker = SagaWorker::new(runner.clone(), database, database, database)?;
        Ok(worker.with_publisher(DeletionPublisher {
            state: self.state.clone(),
        }))
    }
}

impl Component for DeletionWorker {
    fn info(&self) -> ComponentInfo {
        "grund/sagas".into()
    }

    async fn run(&self, cancellation: CancellationToken) -> Result<(), MadError> {
        crate::restart::until_cancelled("sagas", cancellation.clone(), || async {
            self.worker().await?.run(cancellation.cancelled()).await?;
            Ok(())
        })
        .await
        .map_err(MadError::Inner)
    }
}
