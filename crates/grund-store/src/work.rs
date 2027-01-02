//! One business transaction stays prepared until all native event decisions
//! have receipts. Its projections, credentials and outbox become visible together.
//!
//! Commands decide against the locked stream, including events already
//! staged in this batch. Each event is projected at its stream version so
//! later decisions see the updated read models before commit.

use grund_domain::{
    account::{AccountCommand, AccountError, AccountEvent},
    agent_updates::{
        ActiveUpdate, AgentUpdates, Command as AgentUpdatesCommand, Error as AgentUpdatesError,
        Event as AgentUpdatesEvent, rollout_id, vm,
    },
    app::{App, AppCommand, AppError, AppEvent},
    custom_domain::{Domain, DomainCommand, DomainError, DomainEvent},
    machine::{Machine, MachineCommand, MachineError, MachineEvent},
    organisation::{Organisation, OrganisationCommand, OrganisationError, OrganisationEvent},
    stack::{Command as StackCommand, Error as StackError, Event as StackEvent, Stack},
    volume::{Volume, VolumeCommand, VolumeError, VolumeEvent},
};
use mire::{Command, EventMetadata, Snapshot};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::{
    eventing::{Batch, Failure, Loaded, Log},
    projections,
};

mod observe;

/// Why a unit of work failed.
#[derive(Debug, thiserror::Error)]
pub enum WorkError {
    #[error(transparent)]
    Account(#[from] AccountError),
    #[error(transparent)]
    AgentUpdates(#[from] AgentUpdatesError),
    #[error(transparent)]
    Organisation(#[from] OrganisationError),
    #[error(transparent)]
    Machine(#[from] MachineError),
    #[error(transparent)]
    App(#[from] AppError),
    #[error(transparent)]
    Domain(#[from] DomainError),
    #[error(transparent)]
    Volume(#[from] VolumeError),
    #[error(transparent)]
    Stack(#[from] StackError),
    #[error(transparent)]
    Run(#[from] grund_domain::run::Error),
    #[error("event store: {0}")]
    Events(#[from] Failure),
    #[error("database: {0}")]
    Database(#[from] sqlx::Error),
}

impl WorkError {
    /// The unique index this write collided with, when that is the failure.
    pub fn unique_violation(&self) -> Option<String> {
        let database = match self {
            WorkError::Database(error) | WorkError::Events(Failure::Database(error)) => {
                error.as_database_error()
            }
            _ => None,
        }?;
        (database.code().as_deref() == Some("23505"))
            .then(|| database.constraint().unwrap_or_default().to_string())
    }
}

/// A transaction spanning the event log, the read models and plain tables.
pub struct Work<'a> {
    scope: Batch<'a>,
    metadata: EventMetadata,
    stack_owner: Option<Uuid>,
}

impl<'a> Work<'a> {
    /// Opens a transaction. `correlation_id` (usually the request id) and
    /// `actor` are recorded as metadata on every event.
    pub async fn begin(log: &'a Log, correlation_id: Uuid, actor: &str) -> Result<Self, WorkError> {
        Ok(Self {
            scope: log.begin().await?,
            metadata: EventMetadata::new()
                .with_correlation_id(correlation_id)
                .with_actor(actor),
            stack_owner: None,
        })
    }

    async fn decide<A, C>(
        &mut self,
        id: Uuid,
        command: C,
    ) -> Result<(i64, Vec<A::Event>), WorkError>
    where
        A: Snapshot + 'static,
        C: Command<Aggregate = A, Events = Vec<A::Event>>,
        WorkError: From<C::Error>,
    {
        let mut buffer = Uuid::encode_buffer();
        let id = id.as_hyphenated().encode_lower(&mut buffer);
        let root = self.scope.load_snapshotted::<A>(id).await?;
        let events = command.handle(&root.state)?;
        if !events.is_empty() {
            self.scope
                .stage::<A>(id, root.version, &events, self.metadata.clone())?;
        }
        Ok((root.version, events))
    }
    /// Saves a bounded run lifecycle and its inline projection in this transaction.
    pub async fn run(
        &mut self,
        id: Uuid,
        command: grund_domain::run::Command,
    ) -> Result<Vec<grund_domain::run::Event>, WorkError> {
        let (base, events) = self.decide(id, command).await?;
        for (offset, event) in events.iter().enumerate() {
            crate::runs::apply(id, base + 1 + offset as i64, event, self.sql()).await?;
        }
        Ok(events)
    }

    /// Decides `command` against the account's current state, then stages
    /// and projects the events it produced. Returns those events; none
    /// means the command was already satisfied.
    pub async fn account(
        &mut self,
        account_id: Uuid,
        command: AccountCommand,
    ) -> Result<Vec<AccountEvent>, WorkError> {
        let (base, events) = self.decide(account_id, command).await?;
        for (offset, event) in events.iter().enumerate() {
            projections::apply_account(account_id, base + 1 + offset as i64, event, self.sql())
                .await?;
        }
        Ok(events)
    }

    /// As [`Work::account`], for an organisation.
    pub async fn organisation(
        &mut self,
        organisation_id: Uuid,
        command: OrganisationCommand,
    ) -> Result<Vec<OrganisationEvent>, WorkError> {
        let (base, events) = self.decide(organisation_id, command).await?;
        for (offset, event) in events.iter().enumerate() {
            projections::apply_organisation(
                organisation_id,
                base + 1 + offset as i64,
                event,
                self.sql(),
            )
            .await?;
        }
        Ok(events)
    }

    /// As [`Work::account`], for a machine.
    pub async fn machine(
        &mut self,
        machine_id: Uuid,
        command: MachineCommand,
    ) -> Result<Vec<MachineEvent>, WorkError> {
        if matches!(
            &command,
            MachineCommand::Revoke { .. }
                | MachineCommand::EndLease { .. }
                | MachineCommand::Rekey { .. }
                | MachineCommand::Reregister { .. }
        ) {
            let org: Option<Uuid> = sqlx::query_scalar(
                "SELECT pool_organisation_id FROM grund_machines WHERE machine_id=$1",
            )
            .bind(machine_id)
            .fetch_optional(&mut **self.sql())
            .await?
            .flatten();
            if let Some(org) = org {
                sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
                    .bind(format!("grund-apps-placement:{org}"))
                    .execute(&mut **self.sql())
                    .await?;
            }
            if !crate::runs::blocking_machine(&mut **self.sql(), machine_id)
                .await?
                .is_empty()
            {
                return Err(MachineError::NotAvailable.into());
            }
        }
        let lifecycle_at = match &command {
            MachineCommand::Register { .. }
            | MachineCommand::DeclarePorts { .. }
            | MachineCommand::SetLabels { .. } => None,
            MachineCommand::Lease { at, .. }
            | MachineCommand::EndLease { at, .. }
            | MachineCommand::Reregister { at, .. }
            | MachineCommand::Rekey { at, .. }
            | MachineCommand::LinkProvider { at, .. }
            | MachineCommand::Revoke { at, .. }
            | MachineCommand::SetInService { at, .. } => Some(*at),
        };
        if let Some(at) = lifecycle_at {
            self.guard_machine_update(machine_id, at).await?;
        }
        let events = self.persist_machine(machine_id, command).await?;
        if let Some(at) = events.iter().find_map(|event| match event {
            MachineEvent::LeaseEnded { ended_at, .. } => Some(*ended_at),
            _ => None,
        }) {
            self.lose_leased_directories(machine_id, at).await?;
        }
        Ok(events)
    }

    async fn lose_leased_directories(
        &mut self,
        machine_id: Uuid,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), WorkError> {
        let lost: Vec<(Uuid, Uuid, String, String, Option<String>)> = sqlx::query_as(
            "SELECT v.volume_id, v.app_id, v.name, m.name, \
               (SELECT p.snapshot_id FROM grund_volume_backup_points p \
                WHERE p.organisation_id = v.organisation_id AND p.volume_id = v.volume_id \
                ORDER BY p.completed_at DESC, p.snapshot_id DESC LIMIT 1) \
             FROM grund_volumes v JOIN grund_machines m ON m.machine_id = v.machine_id \
             WHERE v.machine_id = $1 AND v.size_gib IS NULL AND v.source IS NULL \
               AND v.status NOT IN ('deleting', 'deleted', 'lost') \
             ORDER BY v.volume_id",
        )
        .bind(machine_id)
        .fetch_all(&mut **self.sql())
        .await?;
        for (volume_id, app_id, name, host_name, snapshot_id) in lost {
            self.volume(
                volume_id,
                VolumeCommand::DeclareLost {
                    host_id: machine_id,
                    host_name: host_name.clone(),
                    snapshot_id: snapshot_id.clone(),
                    at,
                },
            )
            .await?;
            let owner = self.load_app(app_id).await?.stack_owner;
            let allowed = std::mem::replace(&mut self.stack_owner, owner);
            let decided = self
                .app_decide(app_id, |app| {
                    let known = !app.exists
                        || app
                            .lost_volumes
                            .iter()
                            .any(|loss| loss.volume_id == volume_id);
                    Ok((
                        if known {
                            vec![]
                        } else {
                            vec![AppEvent::HostedVolumeLost {
                                volume_id,
                                name,
                                host_name,
                                lost_at: at,
                                snapshot_id,
                            }]
                        },
                        (),
                    ))
                })
                .await;
            self.stack_owner = allowed;
            decided?;
        }
        Ok(())
    }

    async fn persist_machine(
        &mut self,
        machine_id: Uuid,
        command: MachineCommand,
    ) -> Result<Vec<MachineEvent>, WorkError> {
        let (base, events) = self.decide(machine_id, command).await?;
        for (offset, event) in events.iter().enumerate() {
            projections::apply_machine(machine_id, base + 1 + offset as i64, event, self.sql())
                .await?;
        }
        Ok(events)
    }

    /// As [`Work::account`], for an app.
    pub async fn app(
        &mut self,
        app_id: Uuid,
        command: AppCommand,
    ) -> Result<Vec<AppEvent>, WorkError> {
        if matches!(&command, AppCommand::Purge { .. }) {
            let held: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM grund_runs WHERE app_id=$1 AND outstanding)",
            )
            .bind(app_id)
            .fetch_one(&mut **self.sql())
            .await?;
            if held {
                return Err(grund_domain::run::Error::StaleAttempt.into());
            }
        }
        if let AppCommand::Delete { at, .. } = &command {
            let runs: Vec<Uuid> = sqlx::query_scalar(
                "SELECT run_id FROM grund_runs WHERE app_id=$1 AND outstanding ORDER BY run_id",
            )
            .bind(app_id)
            .fetch_all(&mut **self.sql())
            .await?;
            for id in runs {
                self.run(
                    id,
                    grund_domain::run::Command::Cancel {
                        at: *at,
                        timed_out: false,
                    },
                )
                .await?;
            }
        }
        let (events, ()) = self
            .app_decide(app_id, |app| command.handle(app).map(|events| (events, ())))
            .await?;
        Ok(events)
    }

    /// Loads the app under its stream lock, lets `decide` choose the events
    /// from its current state (a pure decision, such as the reconciler's),
    /// then stages and projects them. `decide` also returns whatever
    /// else it found, for the caller.
    pub async fn app_decide<T>(
        &mut self,
        app_id: Uuid,
        decide: impl FnOnce(&App) -> Result<(Vec<AppEvent>, T), AppError>,
    ) -> Result<(Vec<AppEvent>, T), WorkError> {
        let mut buffer = Uuid::encode_buffer();
        let id = app_id.as_hyphenated().encode_lower(&mut buffer);
        let root = self.scope.load_snapshotted::<App>(id).await?;
        if let Some(stack_id) = root.state.stack_owner
            && Some(stack_id) != self.stack_owner
        {
            return Err(AppError::StackOwned { stack_id }.into());
        }
        let base = root.version;
        let (events, found) = decide(&root.state)?;
        if events.is_empty() {
            return Ok((events, found));
        }
        self.scope
            .stage::<App>(id, base, &events, self.metadata.clone())?;
        for (offset, event) in events.iter().enumerate() {
            crate::apps::apply_app(app_id, base + 1 + offset as i64, event, self.sql()).await?;
        }
        Ok((events, found))
    }

    /// Authorizes child decisions only for this explicitly selected owning stack.
    pub fn allow_stack(&mut self, stack_id: Uuid) {
        self.stack_owner = Some(stack_id);
    }

    /// Loads the owning stack under its stream lock.
    pub async fn load_stack(&mut self, id: Uuid) -> Result<Stack, WorkError> {
        Ok(self.load::<Stack>(id).await?.state)
    }

    /// Records and projects a stack decision in the same transaction as its apps.
    pub async fn stack(
        &mut self,
        id: Uuid,
        command: StackCommand,
    ) -> Result<Vec<StackEvent>, WorkError> {
        let (base, events) = self.decide(id, command).await?;
        for (offset, event) in events.iter().enumerate() {
            crate::stacks::apply(id, base + 1 + offset as i64, event, self.sql()).await?;
        }
        Ok(events)
    }

    /// Records and projects a volume decision in this app's transaction.
    pub async fn volume(
        &mut self,
        volume_id: Uuid,
        command: VolumeCommand,
    ) -> Result<Vec<VolumeEvent>, WorkError> {
        let (base, events) = self.decide(volume_id, command).await?;
        for (offset, event) in events.iter().enumerate() {
            crate::volumes::apply_volume(volume_id, base + 1 + offset as i64, event, self.sql())
                .await?;
        }
        Ok(events)
    }

    pub async fn load_volume(&mut self, volume_id: Uuid) -> Result<Volume, WorkError> {
        Ok(self.load::<Volume>(volume_id).await?.state)
    }

    /// As [`Work::account`], for a custom domain.
    pub async fn domain(
        &mut self,
        domain_id: Uuid,
        command: DomainCommand,
    ) -> Result<Vec<DomainEvent>, WorkError> {
        let (base, events) = self.decide(domain_id, command).await?;
        for (offset, event) in events.iter().enumerate() {
            crate::domains::apply_domain(domain_id, base + 1 + offset as i64, event, self.sql())
                .await?;
        }
        Ok(events)
    }
    /// Loads a machine for a lifecycle precondition without recording effects.
    pub async fn load_machine(&mut self, id: Uuid) -> Result<Machine, WorkError> {
        Ok(self.load::<Machine>(id).await?.state)
    }

    /// The organisation's state, under its stream lock, without recording
    /// anything.
    pub async fn load_organisation(
        &mut self,
        organisation_id: Uuid,
    ) -> Result<Organisation, WorkError> {
        Ok(self.load::<Organisation>(organisation_id).await?.state)
    }

    /// The domain's state, under its stream lock, without recording
    /// anything.
    pub async fn load_domain(&mut self, domain_id: Uuid) -> Result<Domain, WorkError> {
        Ok(self.load::<Domain>(domain_id).await?.state)
    }

    /// The app's state, under its stream lock, without recording anything.
    pub async fn load_app(&mut self, app_id: Uuid) -> Result<App, WorkError> {
        Ok(self.load::<App>(app_id).await?.state)
    }
    /// Serializes a lifecycle or provider migration against executable replacement.
    pub async fn guard_machine_update(
        &mut self,
        machine_id: Uuid,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), WorkError> {
        let held = !crate::runs::blocking_machine(&mut **self.sql(), machine_id)
            .await?
            .is_empty();
        if held {
            return Err(MachineError::NotAvailable.into());
        }
        let rollout = self.load_agent_updates().await?;
        if let Some(attempt) = rollout
            .active
            .filter(|attempt| attempt.owns_machine(machine_id))
        {
            if attempt.authorized() {
                return Err(AgentUpdatesError::LifecycleBlocked.into());
            }
            let Some(attempt) = attempt.executable() else {
                return Err(AgentUpdatesError::VmUpdateConflict.into());
            };
            self.agent_updates(AgentUpdatesCommand::Cancel {
                fence: attempt.fence(),
                at,
            })
            .await?;
        }
        Ok(())
    }

    /// Only the captured guest of this prepared VM attempt may be cordoned.
    /// This does not authorize quiesce or bypass another lifecycle guard.
    pub async fn cordon_for_vm_update(&mut self, attempt_id: Uuid) -> Result<(), WorkError> {
        let rollout = self.load_agent_updates().await?;
        let attempt = rollout
            .active
            .as_ref()
            .and_then(ActiveUpdate::vm)
            .filter(|a| {
                a.id == attempt_id && matches!(a.phase, vm::Phase::Prepared | vm::Phase::Draining)
            })
            .ok_or(AgentUpdatesError::StaleFence)?;
        if rollout.paused {
            return Err(AgentUpdatesError::Paused.into());
        }
        let id = attempt.guest_machine_id;
        self.persist_machine(
            id,
            MachineCommand::SetInService {
                actor: attempt_id,
                organisation_id: attempt.organisation_id,
                in_service: false,
                at: chrono::Utc::now(),
            },
        )
        .await?;
        Ok(())
    }

    /// Loads the singleton after an advisory lock that also serializes creation.
    pub async fn load_agent_updates(&mut self) -> Result<AgentUpdates, WorkError> {
        self.lock_agent_updates().await?;
        Ok(self.load::<AgentUpdates>(rollout_id()).await?.state)
    }

    async fn lock_agent_updates(&mut self) -> Result<(), WorkError> {
        sqlx::query("SELECT pg_advisory_xact_lock(7428173965021841::bigint)")
            .execute(&mut **self.sql())
            .await?;
        Ok(())
    }

    /// Decides and projects an implicit singleton command in this transaction.
    pub async fn agent_updates(
        &mut self,
        command: AgentUpdatesCommand,
    ) -> Result<Vec<AgentUpdatesEvent>, WorkError> {
        self.lock_agent_updates().await?;
        let mut buffer = Uuid::encode_buffer();
        let id = rollout_id().as_hyphenated().encode_lower(&mut buffer);
        let root = self.scope.load_snapshotted::<AgentUpdates>(id).await?;
        if let AgentUpdatesCommand::Vm(vm::Command::Request { request, .. }) = &command {
            if let Some(receipt) = self
                .completed_vm_update_request(request.organisation_id, &request.request_hash)
                .await?
            {
                return if receipt.fingerprint == request.fingerprint
                    && receipt.vm_id == request.vm_id
                {
                    Ok(vec![])
                } else {
                    Err(AgentUpdatesError::RequestConflict.into())
                };
            }
            let replay = root
                .state
                .active
                .as_ref()
                .and_then(ActiveUpdate::vm)
                .is_some_and(|a| a.request_hash == request.request_hash);
            if !replay {
                let host = sqlx::query_scalar::<_, Uuid>(
                    "SELECT host_machine_id FROM grund_vms WHERE vm_id = $1 AND organisation_id = $2",
                ).bind(request.vm_id).bind(request.organisation_id)
                    .fetch_optional(&mut **self.sql()).await?;
                if host != Some(request.host_machine_id) {
                    return Err(AgentUpdatesError::StaleFence.into());
                }
                crate::agents::lock_generation(self.sql(), request.host_machine_id).await?;
                let version = sqlx::query_scalar::<_, i64>(
                    "SELECT update_stream_version FROM grund_vms \
                     WHERE vm_id = $1 AND organisation_id = $2 FOR UPDATE",
                )
                .bind(request.vm_id)
                .bind(request.organisation_id)
                .fetch_optional(&mut **self.sql())
                .await?;
                if version != Some(request.expected_update_version) {
                    return Err(AgentUpdatesError::StaleFence.into());
                }
            }
        }
        if matches!(&command, AgentUpdatesCommand::Vm(_))
            && let Some(attempt) = root.state.active.as_ref().and_then(ActiveUpdate::vm)
        {
            crate::agents::lock_generation(self.sql(), attempt.host_machine_id).await?;
        }
        let base = root.version;
        let drain_attempt = match &command {
            AgentUpdatesCommand::Vm(vm::Command::BeginDrain { attempt_id, .. }) => {
                Some(*attempt_id)
            }
            _ => None,
        };
        let events = command.handle(&root.state)?;
        if events.is_empty() {
            return Ok(events);
        }
        if let Some(attempt_id) = drain_attempt {
            self.cordon_for_vm_update(attempt_id).await?;
        }
        self.scope
            .stage::<AgentUpdates>(id, base, &events, self.metadata.clone())?;
        for (offset, event) in events.iter().enumerate() {
            crate::agent_updates::apply_agent_updates(base + 1 + offset as i64, event, self.sql())
                .await?;
        }
        for event in &events {
            if let AgentUpdatesEvent::VmCompleted { attempt, at } = event {
                self.persist_machine(
                    attempt.guest_machine_id,
                    MachineCommand::SetInService {
                        actor: attempt.id,
                        organisation_id: attempt.organisation_id,
                        in_service: attempt.original_in_service,
                        at: *at,
                    },
                )
                .await?;
            }
        }
        Ok(events)
    }

    /// Records disposable health evidence in the caller's heartbeat transaction.
    pub async fn record_update_observation(
        &mut self,
        machine_id: Uuid,
        registration_key: &str,
        boot_id: Uuid,
        revision: &str,
        ready: bool,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), WorkError> {
        crate::agent_updates::record_update_observation(
            self.sql(),
            machine_id,
            registration_key,
            boot_id,
            revision,
            ready,
            at,
        )
        .await?;
        Ok(())
    }

    /// Reads the latest independently observed heartbeat inside this transaction.
    pub async fn update_observation(
        &mut self,
        machine_id: Uuid,
    ) -> Result<Option<crate::agent_updates::UpdateObservation>, WorkError> {
        Ok(crate::agent_updates::update_observation(&mut **self.sql(), machine_id).await?)
    }

    /// Replays a terminal attempt after newer machines have completed.
    pub async fn completed_update_attempt(
        &mut self,
        attempt_id: Uuid,
    ) -> Result<Option<grund_domain::agent_updates::Attempt>, WorkError> {
        Ok(crate::agent_updates::completed_update_attempt(&mut **self.sql(), attempt_id).await?)
    }

    pub async fn completed_vm_update_attempt(
        &mut self,
        organisation_id: Uuid,
        attempt_id: Uuid,
    ) -> Result<Option<vm::VmAttempt>, WorkError> {
        Ok(crate::agent_updates::completed_vm_update_attempt(
            &mut **self.sql(),
            organisation_id,
            attempt_id,
        )
        .await?)
    }

    pub async fn completed_vm_update_request(
        &mut self,
        organisation_id: Uuid,
        request_hash: &str,
    ) -> Result<Option<vm::VmAttempt>, WorkError> {
        Ok(crate::agent_updates::completed_vm_update_request(
            &mut **self.sql(),
            organisation_id,
            request_hash,
        )
        .await?)
    }

    async fn load<A: Snapshot + 'static>(&mut self, id: Uuid) -> Result<Loaded<A>, WorkError> {
        let mut buffer = Uuid::encode_buffer();
        let id = id.as_hyphenated().encode_lower(&mut buffer);
        Ok(self.scope.load_snapshotted::<A>(id).await?)
    }

    /// The transaction, for the plain rows that commit with the events.
    pub fn sql(&mut self) -> &mut Transaction<'static, Postgres> {
        self.scope.sql()
    }

    /// The event batch, so extensions can stage their aggregates and
    /// inline projections atomically with core machine and app decisions.
    pub fn scope(&mut self) -> &mut Batch<'a> {
        &mut self.scope
    }

    /// Whether this batch has staged events.
    pub fn has_changes(&self) -> bool {
        self.scope.has_changes()
    }

    /// Commits the batch, including all inline projections and plain rows.
    pub async fn commit(self) -> Result<(), WorkError> {
        self.scope.commit().await?;
        Ok(())
    }
}
