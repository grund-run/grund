//! Registration, enrollment, signed leases, and machine pool transitions.
//! Provider-specific provisioning and hosted orders belong to extensions.

pub mod own;

pub use own::NEEDS_PLAN;

use buffa::Message;
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use grund_config::names::MachineName;
use grund_domain::machine::{
    Authority, KeyPurpose, MAX_MACHINES_PER_ORGANISATION, MAX_OPEN_TOKENS, MAX_REPLAYS,
    MachineCommand, MachineError, MachineFacts, MachineKey, Pool, TOKEN_TTL, TOKEN_TTL_MAX,
    TokenKind, enrollment_message, prefix,
};
use grund_proto::grund::agent::v1 as agent;
use grund_store::{
    machines::{self, MachineRow, NewToken, TokenRow},
    work::{Work, WorkError},
};
use uuid::Uuid;

use crate::{
    crypto,
    keys::{Keys, KeysState, PublicKey},
    services::{limits::LimitsState, networks::NetworksState},
    state::State,
};

/// How often a registered machine is asked to report, once the control link
/// exists.
pub const HEARTBEAT_INTERVAL_SECONDS: i32 = 5;

/// Mints a machine-bound token that keeps the machine's lease when it is
/// consumed: the provider serviced the machine onto a fresh disk.
pub const SERVICE_TOKEN_MINTER: &str = "grund/machine-service";

/// The shortest lifetime a minted token may be given.
pub const TOKEN_TTL_MIN: Duration = Duration::seconds(60);

/// What the caller may do with a pool, from their membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Owners and admins: mint, lease, revoke.
    Manage,
    /// Members: list and get.
    Read,
}

/// A minted token, shown once.
#[derive(Debug, Clone)]
pub struct Minted {
    pub token_id: Uuid,
    pub token: String,
    pub expires_at: DateTime<Utc>,
}

/// What asking the capacity provider to act on a machine came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderStep {
    /// The machine did not come from a provider: nothing to ask.
    NotNeeded,
    /// The provider took the request.
    Requested,
    /// The provider could not be asked, or refused; ask again later.
    Failed(String),
}

/// How asking the provider for a new pool machine ended.
#[derive(Debug)]
pub enum ProvisionOutcome {
    Provisioned {
        provider_machine_id: String,
        token_expires_at: DateTime<Utc>,
    },
    /// No capacity provider: machines join the pool by hand.
    NotConfigured,
    Invalid(String),
    TooMany,
    Unavailable,
    Refused(String),
}

/// How minting ended.
#[derive(Debug)]
pub enum MintOutcome {
    Minted(Minted),
    /// A name or lifetime the caller gave is not acceptable.
    Invalid(String),
    TooMany,
    /// A re-registration token for a machine that is not returning.
    NotReturning,
    NotFound,
}

/// A machine's registration, as the enrolling machine is told.
#[derive(Debug, Clone)]
pub struct Enrollment {
    pub machine_id: Uuid,
    pub name: String,
    pub pool: Pool,
    pub instance_key: PublicKey,
    pub trust_key: PublicKey,
}

/// What a machine sent to register.
#[derive(Debug, Clone)]
pub struct EnrollRequest {
    pub token: String,
    pub machine_public_key: Vec<u8>,
    pub signed_at_unix: i64,
    pub signature: Vec<u8>,
    pub facts: MachineFacts,
    pub requested_name: String,
    pub address: String,
}

/// How a registration ended.
#[derive(Debug)]
pub enum EnrollOutcome {
    Enrolled(Enrollment),
    /// Unknown, used, expired or malformed, or its organisation is gone: one
    /// answer for all of them.
    TokenInvalid,
    ProofInvalid,
    MachineLimit,
    NameTaken,
    NameInvalid(String),
    /// The key is some live machine's already, or this machine's before.
    KeyReused,
    RateLimited,
}

/// A lease grant the management key signed.
#[derive(Debug, Clone)]
pub struct SignedGrant {
    pub key_id: Uuid,
    pub payload: Vec<u8>,
    pub signature: [u8; 64],
}

/// How a change to a machine ended.
#[derive(Debug)]
pub enum ChangeOutcome {
    Done(MachineRow),
    Leased(MachineRow, SignedGrant),
    NotFound,
    NoOrganisation,
    NotAvailable,
    NotLeased,
    NotAllowed,
    PoolFull,
    NameTaken,
    NameInvalid(String),
    /// Only a returning machine can be rebuilt.
    NotReturning,
    /// The machine did not come from a capacity provider.
    NoProvider,
}

/// Private enrollment policy runs under the same transaction as token consumption.
/// A hosted token is refused if there is no policy to validate and bind it.
pub trait HostedEnrollment: Send + Sync {
    fn eligible<'a>(
        &'a self,
        connection: &'a mut sqlx::PgConnection,
        token: &'a TokenRow,
    ) -> crate::services::capacity::CapacityFuture<'a, anyhow::Result<bool>>;
    fn registered<'a>(
        &'a self,
        work: &'a mut Work<'_>,
        token: &'a TokenRow,
        machine_id: Uuid,
        at: DateTime<Utc>,
    ) -> crate::services::capacity::CapacityFuture<'a, anyhow::Result<()>>;
}

/// Optional transactional record accompanying a management-pool lease.
pub trait LeaseRecorder: Send + Sync {
    fn record<'a>(
        &'a self,
        connection: &'a mut sqlx::PgConnection,
        organisation_id: Uuid,
        machine_id: Uuid,
        lease_id: Uuid,
        at: DateTime<Utc>,
    ) -> crate::services::capacity::CapacityFuture<'a, anyhow::Result<()>>;
}

/// Machine flows.
#[derive(Clone)]
pub struct Machines {
    state: State,
}

impl Machines {
    fn keys(&self) -> Keys {
        self.state.keys()
    }

    /// Mints a one-time token for one pool. `kind` says which: management
    /// (optionally bound to a returning `machine_id`) or an organisation's.
    pub async fn mint(
        &self,
        kind: TokenKind,
        organisation_id: Option<Uuid>,
        machine_id: Option<Uuid>,
        name: &str,
        ttl_seconds: i32,
        minted_by: Uuid,
    ) -> anyhow::Result<MintOutcome> {
        self.mint_with(
            kind,
            organisation_id,
            machine_id,
            name,
            ttl_seconds,
            &format!("account:{minted_by}"),
            None,
        )
        .await
    }

    /// Mints the join token a VM boots with, for its host machine's agent:
    /// bound to the VM's name and the VM, so the machine that registers with
    /// it is known to be that VM.
    pub async fn mint_for_vm(
        &self,
        organisation_id: Uuid,
        vm_id: Uuid,
        name: &str,
        host_machine_id: Uuid,
    ) -> anyhow::Result<MintOutcome> {
        self.mint_with(
            TokenKind::Organisation,
            Some(organisation_id),
            None,
            name,
            0,
            &format!("machine:{host_machine_id}"),
            Some(vm_id),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn mint_with(
        &self,
        kind: TokenKind,
        organisation_id: Option<Uuid>,
        machine_id: Option<Uuid>,
        name: &str,
        ttl_seconds: i32,
        minted_by: &str,
        vm_id: Option<Uuid>,
    ) -> anyhow::Result<MintOutcome> {
        let ttl = match ttl_seconds {
            0 => TOKEN_TTL,
            s if s < 0 => {
                return Ok(MintOutcome::Invalid(
                    "ttl_seconds must not be negative".into(),
                ));
            }
            s => Duration::seconds(i64::from(s)),
        };
        if ttl < TOKEN_TTL_MIN || ttl > TOKEN_TTL_MAX {
            return Ok(MintOutcome::Invalid(format!(
                "a token lives between {} and {} seconds",
                TOKEN_TTL_MIN.num_seconds(),
                TOKEN_TTL_MAX.num_seconds()
            )));
        }
        let name = match name.trim() {
            "" => None,
            text => match MachineName::parse(text) {
                Ok(name) => Some(name),
                Err(error) => return Ok(MintOutcome::Invalid(format!("name: {error}"))),
            },
        };
        if let Some(machine_id) = machine_id {
            match machines::machine(&self.state.pool, machine_id).await? {
                Some(row) if row.pool == "management" && row.state == "returning" => {}
                Some(row) if row.pool == "management" => return Ok(MintOutcome::NotReturning),
                _ => return Ok(MintOutcome::NotFound),
            }
        }
        let now = Utc::now();
        if machines::open_tokens(&self.state.pool, kind.as_str(), organisation_id, now).await?
            >= MAX_OPEN_TOKENS
        {
            return Ok(MintOutcome::TooMany);
        }
        let token = format!("{}{}", kind.prefix(), base32(&random_bytes()));
        let expires_at = now + ttl;
        let token_id = Uuid::now_v7();
        machines::insert_token(
            &self.state.pool,
            &NewToken {
                token_id,
                digest: crypto::digest(&token),
                kind: kind.as_str(),
                organisation_id,
                machine_id,
                name: name.as_ref().map(MachineName::as_str),
                minted_by,
                expires_at,
                vm_id,
            },
        )
        .await?;
        Ok(MintOutcome::Minted(Minted {
            token_id,
            token,
            expires_at,
        }))
    }

    /// Registers a machine with a one-time token (the contract's
    /// `EnrollMachine`). The proof is checked before the token is looked up,
    /// and the token is consumed only by a registration that commits.
    pub async fn enroll(&self, request: EnrollRequest) -> anyhow::Result<EnrollOutcome> {
        self.enroll_with(None, request).await
    }

    pub async fn enroll_with(
        &self,
        hosted: Option<&dyn HostedEnrollment>,
        request: EnrollRequest,
    ) -> anyhow::Result<EnrollOutcome> {
        if !self
            .state
            .limits()
            .admit_enroll_address(&request.address)
            .await?
        {
            return Ok(EnrollOutcome::RateLimited);
        }
        let Some(kind) = TokenKind::of(&request.token) else {
            return Ok(EnrollOutcome::TokenInvalid);
        };
        let Some(key) = MachineKey::from_bytes(&request.machine_public_key) else {
            return Ok(EnrollOutcome::ProofInvalid);
        };
        let now = Utc::now();
        let digest = crypto::digest(&request.token);
        if !proof_holds(
            &self.state.config.public_origin().serialized,
            &request,
            &hex::encode(digest),
            now,
        ) {
            return Ok(EnrollOutcome::ProofInvalid);
        }

        let mut work =
            Work::begin(&self.state.events, Uuid::now_v7(), "machine:enrollment").await?;
        let Some(token) = machines::token_for_update(work.sql(), &digest).await? else {
            return Ok(EnrollOutcome::TokenInvalid);
        };
        if token.expires_at <= Utc::now() || token.kind != kind.as_str() {
            return Ok(EnrollOutcome::TokenInvalid);
        }
        if token.hosted_size.is_some()
            && token.consumed_key.is_none()
            && !match hosted {
                Some(policy) => policy.eligible(work.sql(), &token).await?,
                None => false,
            }
        {
            return Ok(EnrollOutcome::TokenInvalid);
        }
        if let Some(consumed_key) = &token.consumed_key {
            return self.replay(work, &token, consumed_key, &key).await;
        }
        let pool = match (kind, token.organisation_id) {
            (TokenKind::Management, _) => Pool::Management,
            (TokenKind::Organisation, Some(organisation_id)) => {
                if !machines::organisation_live(&mut **work.sql(), organisation_id).await? {
                    return Ok(EnrollOutcome::TokenInvalid);
                }
                if machines::count_organisation_machines(&mut **work.sql(), organisation_id).await?
                    >= MAX_MACHINES_PER_ORGANISATION
                {
                    return Ok(EnrollOutcome::MachineLimit);
                }
                Pool::Organisation { organisation_id }
            }
            (TokenKind::Organisation, None) => return Ok(EnrollOutcome::TokenInvalid),
        };

        let machine_id = token.machine_id.unwrap_or_else(Uuid::now_v7);
        let command = match token.machine_id {
            Some(_) if token.minted_by == SERVICE_TOKEN_MINTER => MachineCommand::Rekey {
                key: key.clone(),
                token_id: token.token_id,
                facts: request.facts.clone(),
                at: now,
            },
            Some(_) => MachineCommand::Reregister {
                key: key.clone(),
                token_id: token.token_id,
                facts: request.facts.clone(),
                at: now,
            },
            None => {
                let name = match chosen_name(&token, &request, machine_id) {
                    Ok(name) => name,
                    Err(message) => return Ok(EnrollOutcome::NameInvalid(message)),
                };
                MachineCommand::Register {
                    pool,
                    name,
                    key: key.clone(),
                    token_id: token.token_id,
                    minted_by: token.minted_by.clone(),
                    facts: request.facts.clone(),
                    provider_machine_id: token.provider_machine_id.clone(),
                    at: now,
                }
            }
        };
        match work.machine(machine_id, command).await {
            Ok(_) => {}
            Err(WorkError::Machine(MachineError::KeyReused)) => {
                return Ok(EnrollOutcome::KeyReused);
            }
            Err(WorkError::Machine(_)) => return Ok(EnrollOutcome::TokenInvalid),
            Err(WorkError::AgentUpdates(_)) => return Ok(EnrollOutcome::TokenInvalid),
            Err(error) => {
                return Ok(match error.unique_violation().as_deref() {
                    Some("grund_machines_key_idx") => EnrollOutcome::KeyReused,
                    Some("grund_machines_pool_name_idx" | "grund_machines_management_name_idx") => {
                        EnrollOutcome::NameTaken
                    }
                    _ => return Err(error.into()),
                });
            }
        }
        if token.hosted_size.is_some()
            && let Some(policy) = hosted
        {
            policy
                .registered(&mut work, &token, machine_id, now)
                .await?;
        }
        if token.machine_id.is_none()
            && token.hosted_size.is_none()
            && matches!(pool, Pool::Organisation { .. })
        {
            for extension in self.state.extensions.iter() {
                extension
                    .queue_machine_change(
                        &self.state,
                        work.sql(),
                        machine_id,
                        "MACHINE_CHANGE_CREATED",
                        now,
                    )
                    .await?;
            }
        }
        machines::consume_token(work.sql(), token.token_id, key.as_hex(), machine_id, now).await?;
        if let Some(vm_id) = token.vm_id {
            grund_store::agents::link_vm_machine(&mut **work.sql(), vm_id, machine_id).await?;
        }
        let enrollment = self.enrollment(&mut work, machine_id, pool).await?;
        work.commit().await?;
        Ok(EnrollOutcome::Enrolled(enrollment))
    }

    async fn replay(
        &self,
        mut work: Work<'_>,
        token: &TokenRow,
        consumed_key: &str,
        key: &MachineKey,
    ) -> anyhow::Result<EnrollOutcome> {
        let same_key = crypto::constant_time_eq(consumed_key.as_bytes(), key.as_hex().as_bytes());
        let (Some(machine_id), true, true) = (
            token.consumed_machine_id,
            same_key,
            token.replays < MAX_REPLAYS,
        ) else {
            return Ok(EnrollOutcome::TokenInvalid);
        };
        let Some(row) = machines::machine(&mut **work.sql(), machine_id).await? else {
            return Ok(EnrollOutcome::TokenInvalid);
        };
        if row.public_key.as_deref() != Some(key.as_hex()) {
            return Ok(EnrollOutcome::TokenInvalid);
        }
        let pool = match row.home_organisation_id {
            Some(organisation_id) => Pool::Organisation { organisation_id },
            None => Pool::Management,
        };
        machines::count_replay(work.sql(), token.token_id).await?;
        let enrollment = self.enrollment(&mut work, machine_id, pool).await?;
        work.commit().await?;
        Ok(EnrollOutcome::Enrolled(enrollment))
    }

    async fn enrollment(
        &self,
        work: &mut Work<'_>,
        machine_id: Uuid,
        pool: Pool,
    ) -> anyhow::Result<Enrollment> {
        let keys = self.keys();
        let row = machines::machine(&mut **work.sql(), machine_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("a registered machine has a row"))?;
        let instance_key = keys.ensure(work.sql(), KeyPurpose::Instance, None).await?;
        let trust_key = match pool {
            Pool::Management => {
                keys.ensure(work.sql(), KeyPurpose::Management, None)
                    .await?
            }
            Pool::Organisation { organisation_id } => {
                keys.ensure(work.sql(), KeyPurpose::Organisation, Some(organisation_id))
                    .await?
            }
        };
        Ok(Enrollment {
            machine_id,
            name: row.name,
            pool,
            instance_key,
            trust_key,
        })
    }

    /// The management pool, optionally in one state.
    pub async fn pool(&self, state: Option<&str>) -> anyhow::Result<Vec<MachineRow>> {
        Ok(machines::management_machines(&self.state.pool, state).await?)
    }

    /// One management machine.
    pub async fn pool_machine(&self, machine_id: Uuid) -> anyhow::Result<Option<MachineRow>> {
        Ok(machines::machine(&self.state.pool, machine_id)
            .await?
            .filter(|row| row.pool == "management"))
    }

    /// Leases an available management machine to the organisation `slug`,
    /// and signs the grant.
    pub async fn lease(
        &self,
        actor: Uuid,
        machine_id: Uuid,
        slug: &str,
        name: &str,
    ) -> anyhow::Result<ChangeOutcome> {
        self.lease_with(actor, machine_id, slug, name, None).await
    }

    pub async fn lease_with(
        &self,
        actor: Uuid,
        machine_id: Uuid,
        slug: &str,
        name: &str,
        recorder: Option<&dyn LeaseRecorder>,
    ) -> anyhow::Result<ChangeOutcome> {
        let Some(row) = self.pool_machine(machine_id).await? else {
            return Ok(ChangeOutcome::NotFound);
        };
        let Some(organisation_id) =
            machines::live_organisation_by_slug(&self.state.pool, slug).await?
        else {
            return Ok(ChangeOutcome::NoOrganisation);
        };
        let name = match MachineName::parse(if name.trim().is_empty() {
            &row.name
        } else {
            name
        }) {
            Ok(name) => name,
            Err(error) => return Ok(ChangeOutcome::NameInvalid(format!("name: {error}"))),
        };
        let now = Utc::now();
        let lease_id = Uuid::now_v7();
        let mut work = Work::begin(
            &self.state.events,
            Uuid::now_v7(),
            &format!("account:{actor}"),
        )
        .await?;
        if machines::count_organisation_machines(&mut **work.sql(), organisation_id).await?
            >= MAX_MACHINES_PER_ORGANISATION
        {
            return Ok(ChangeOutcome::PoolFull);
        }
        let leased = work
            .machine(
                machine_id,
                MachineCommand::Lease {
                    actor,
                    lease_id,
                    organisation_id,
                    name,
                    at: now,
                },
            )
            .await;
        if let Some(outcome) = refused(leased)? {
            return Ok(outcome);
        }
        if let Some(recorder) = recorder {
            recorder
                .record(work.sql(), organisation_id, machine_id, lease_id, now)
                .await?;
        }
        let keys = self.keys();
        keys.ensure(work.sql(), KeyPurpose::Management, None)
            .await?;
        keys.ensure(work.sql(), KeyPurpose::Organisation, Some(organisation_id))
            .await?;
        work.commit().await?;
        let row = self
            .pool_machine(machine_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("a leased machine has a row"))?;
        let grant = self
            .lease_grant(&row)
            .await?
            .ok_or_else(|| anyhow::anyhow!("a leased machine has a grant"))?;
        Ok(ChangeOutcome::Leased(row, grant))
    }

    /// Ends a management lease without making any provider-specific decision.
    pub async fn end_lease_machine(
        &self,
        actor: Uuid,
        machine_id: Uuid,
    ) -> anyhow::Result<ChangeOutcome> {
        if self.pool_machine(machine_id).await?.is_none() {
            return Ok(ChangeOutcome::NotFound);
        }
        let outcome = self
            .change(
                actor,
                machine_id,
                MachineCommand::EndLease {
                    actor,
                    at: Utc::now(),
                },
            )
            .await?;
        if matches!(outcome, ChangeOutcome::Done(_)) {
            self.state.wakes.apps_changed();
        }
        Ok(outcome)
    }

    /// The grant for the lease `row` is on, signed now by the management
    /// key: the lessee, its organisation key and its private network with
    /// the machine's slot (reconciled first, so a machine just leased has
    /// one). `None` when the machine is on no lease.
    pub async fn lease_grant(&self, row: &MachineRow) -> anyhow::Result<Option<SignedGrant>> {
        let (Some(lease_id), Some(organisation_id), Some(leased_at)) =
            (row.lease_id, row.lessee_organisation_id, row.leased_at)
        else {
            return Ok(None);
        };
        if row.pool != "management" || row.state != "leased" {
            return Ok(None);
        }
        let network = self.state.networks().reconcile(organisation_id).await?;
        let keys = self.keys();
        let (management, organisation_key) = {
            let mut connection = self.state.pool.acquire().await?;
            (
                keys.ensure(&mut connection, KeyPurpose::Management, None)
                    .await?,
                keys.ensure(
                    &mut connection,
                    KeyPurpose::Organisation,
                    Some(organisation_id),
                )
                .await?,
            )
        };
        let payload = agent::LeaseGrant {
            lease_id: lease_id.to_string(),
            machine_id: row.machine_id.to_string(),
            organisation_id: organisation_id.to_string(),
            organisation_key: buffa::MessageField::from(public_key_message(&organisation_key)),
            issued_at_unix: leased_at.timestamp(),
            network: crate::services::networks::network_message(
                &network,
                row.machine_id,
                self.state.config.relay.urls(),
            )
            .map(buffa::MessageField::from)
            .unwrap_or_default(),
            ..Default::default()
        }
        .encode_to_vec();
        let signature = keys.sign(management.key_id, prefix::LEASE_GRANT, &payload);
        Ok(Some(SignedGrant {
            key_id: management.key_id,
            payload,
            signature,
        }))
    }

    /// Revokes a machine, as the operator (a management machine) or as an
    /// organisation's owner or admin (its own machine).
    pub async fn revoke(
        &self,
        actor: Uuid,
        machine_id: Uuid,
        authority: Authority,
    ) -> anyhow::Result<ChangeOutcome> {
        self.change(
            actor,
            machine_id,
            MachineCommand::Revoke {
                actor,
                authority,
                at: Utc::now(),
            },
        )
        .await
    }

    /// Sets the ports a machine accepts from its private network's other
    /// members, as `organisation_id`, the organisation whose pool it is in.
    pub async fn declare_ports(
        &self,
        actor: Uuid,
        machine_id: Uuid,
        organisation_id: Uuid,
        ports: Vec<grund_domain::machine::NetworkPort>,
    ) -> anyhow::Result<ChangeOutcome> {
        self.change(
            actor,
            machine_id,
            MachineCommand::DeclarePorts {
                actor,
                organisation_id,
                ports,
                at: Utc::now(),
            },
        )
        .await
    }

    /// Replaces a machine's labels, as `organisation_id`, the organisation
    /// whose pool it is in. The app reconciler is woken: copies may move.
    pub async fn set_labels(
        &self,
        actor: Uuid,
        machine_id: Uuid,
        organisation_id: Uuid,
        labels: grund_config::labels::Labels,
    ) -> anyhow::Result<ChangeOutcome> {
        let outcome = self
            .change(
                actor,
                machine_id,
                MachineCommand::SetLabels {
                    actor,
                    organisation_id,
                    labels,
                    at: Utc::now(),
                },
            )
            .await?;
        self.state.wakes.apps_changed();
        Ok(outcome)
    }

    /// Takes a machine out of service or puts it back, as
    /// `organisation_id`. The app reconciler is woken: copies move off it
    /// (grund-docs design/apps.md §5.7), or may come back.
    pub async fn set_in_service(
        &self,
        actor: Uuid,
        machine_id: Uuid,
        organisation_id: Uuid,
        in_service: bool,
    ) -> anyhow::Result<ChangeOutcome> {
        let outcome = self
            .change(
                actor,
                machine_id,
                MachineCommand::SetInService {
                    actor,
                    organisation_id,
                    in_service,
                    at: Utc::now(),
                },
            )
            .await?;
        self.state.wakes.apps_changed();
        Ok(outcome)
    }

    async fn change(
        &self,
        actor: Uuid,
        machine_id: Uuid,
        command: MachineCommand,
    ) -> anyhow::Result<ChangeOutcome> {
        let revoked_at = match &command {
            MachineCommand::Revoke { at, .. } => Some(*at),
            _ => None,
        };
        let stopping_at = match &command {
            MachineCommand::Revoke { at, .. } | MachineCommand::EndLease { at, .. } => Some(*at),
            _ => None,
        };
        let mut work = Work::begin(
            &self.state.events,
            Uuid::now_v7(),
            &format!("account:{actor}"),
        )
        .await?;
        if let Some(at) = stopping_at {
            use mire::Command;
            let org: Option<Uuid> = sqlx::query_scalar(
                "SELECT pool_organisation_id FROM grund_machines WHERE machine_id=$1",
            )
            .bind(machine_id)
            .fetch_optional(&mut **work.sql())
            .await?
            .flatten();
            if let Some(org) = org {
                grund_store::domains::lock_hierarchy_policy(&mut **work.sql()).await?;
                sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
                    .bind(format!("grund-apps-placement:{org}"))
                    .execute(&mut **work.sql())
                    .await?;
            }
            let machine = work.load_machine(machine_id).await?;
            if let Err(error) = command.clone().handle(&machine) {
                return Ok(
                    refused(Err(WorkError::Machine(error)))?.unwrap_or(ChangeOutcome::NotAllowed)
                );
            }
            let runs = grund_store::runs::blocking_machine(&mut **work.sql(), machine_id).await?;
            if !runs.is_empty() {
                use crate::services::agents::AgentsState;
                let mut targets = std::collections::BTreeSet::new();
                for run in runs {
                    if let Some(request) = &run.state.0.request {
                        targets.insert(request.machine_id);
                    }
                    work.run(
                        run.run_id,
                        grund_domain::run::Command::Cancel {
                            at,
                            timed_out: false,
                        },
                    )
                    .await?;
                }
                for target in targets {
                    self.state.agents().publish_in(work.sql(), target).await?;
                }
                work.commit().await?;
                self.state.wakes.documents_changed();
                return Ok(ChangeOutcome::NotAvailable);
            }
        }
        if let Some(outcome) = refused(work.machine(machine_id, command).await)? {
            return Ok(outcome);
        }
        if let Some(at) = revoked_at {
            for extension in self.state.extensions.iter() {
                extension
                    .queue_machine_change(
                        &self.state,
                        work.sql(),
                        machine_id,
                        "MACHINE_CHANGE_REMOVED",
                        at,
                    )
                    .await?;
            }
        }
        work.commit().await?;
        let row = machines::machine(&self.state.pool, machine_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("a changed machine has a row"))?;
        Ok(ChangeOutcome::Done(row))
    }

    /// The machines in an organisation's pool.
    pub async fn organisation_machines(
        &self,
        organisation_id: Uuid,
    ) -> anyhow::Result<Vec<MachineRow>> {
        Ok(machines::organisation_machines(&self.state.pool, organisation_id).await?)
    }

    /// One machine of an organisation's pool.
    pub async fn organisation_machine(
        &self,
        organisation_id: Uuid,
        machine_id: Uuid,
    ) -> anyhow::Result<Option<MachineRow>> {
        Ok(machines::organisation_machine(&self.state.pool, organisation_id, machine_id).await?)
    }

    /// The organisation's desired-state key, made on first use.
    pub async fn organisation_key(&self, organisation_id: Uuid) -> anyhow::Result<PublicKey> {
        let mut connection = self.state.pool.acquire().await?;
        self.keys()
            .ensure(
                &mut connection,
                KeyPurpose::Organisation,
                Some(organisation_id),
            )
            .await
    }
}

pub fn refused(
    result: Result<Vec<grund_domain::machine::MachineEvent>, WorkError>,
) -> anyhow::Result<Option<ChangeOutcome>> {
    Ok(match result {
        Ok(_) => None,
        Err(WorkError::AgentUpdates(_)) => Some(ChangeOutcome::NotAvailable),
        Err(WorkError::Machine(error)) => Some(match error {
            MachineError::NotFound => ChangeOutcome::NotFound,
            MachineError::NotAvailable => ChangeOutcome::NotAvailable,
            MachineError::NotLeased => ChangeOutcome::NotLeased,
            MachineError::NotAllowed => ChangeOutcome::NotAllowed,
            MachineError::AlreadyExists
            | MachineError::NotReturning
            | MachineError::KeyReused
            | MachineError::ProviderConflict => ChangeOutcome::NotAllowed,
        }),
        Err(error) => match error.unique_violation().as_deref() {
            Some("grund_machines_pool_name_idx") => Some(ChangeOutcome::NameTaken),
            _ => return Err(error.into()),
        },
    })
}

fn chosen_name(
    token: &TokenRow,
    request: &EnrollRequest,
    machine_id: Uuid,
) -> Result<MachineName, String> {
    if let Some(bound) = &token.name {
        return MachineName::parse(bound).map_err(|e| format!("name: {e}"));
    }
    if !request.requested_name.trim().is_empty() {
        return MachineName::parse(&request.requested_name)
            .map_err(|e| format!("requested_name: {e}"));
    }
    Ok(
        MachineName::suggest(&request.facts.hostname).unwrap_or_else(|| {
            MachineName::parse(&format!("m-{}", &machine_id.simple().to_string()[24..]))
                .expect("m- and hex digits make a machine name")
        }),
    )
}

/// Whether the enrollment proof holds: a 32-byte Ed25519 key, `signed_at`
/// within the clock skew of `now`, and a signature over the enrollment
/// message for this instance's origin and this token.
pub fn proof_holds(
    origin: &str,
    request: &EnrollRequest,
    token_sha256_hex: &str,
    now: DateTime<Utc>,
) -> bool {
    let Ok(public_key) = <[u8; 32]>::try_from(request.machine_public_key.as_slice()) else {
        return false;
    };
    let Ok(verifying) = VerifyingKey::from_bytes(&public_key) else {
        return false;
    };
    let Ok(signature) = <[u8; 64]>::try_from(request.signature.as_slice()) else {
        return false;
    };
    let Some(signed_at) = DateTime::from_timestamp(request.signed_at_unix, 0) else {
        return false;
    };
    if (signed_at - now).abs() > grund_domain::machine::CLOCK_SKEW {
        return false;
    }
    let message = enrollment_message(origin, request.signed_at_unix, token_sha256_hex);
    verifying
        .verify_strict(&message, &Signature::from_bytes(&signature))
        .is_ok()
}

/// The protobuf form of one of the instance's keys.
pub fn public_key_message(key: &PublicKey) -> agent::PublicKey {
    agent::PublicKey {
        key_id: key.key_id.to_string(),
        public_key: key.public_key.to_vec(),
        purpose: match key.purpose {
            KeyPurpose::Instance => agent::KeyPurpose::KEY_PURPOSE_INSTANCE,
            KeyPurpose::Management => agent::KeyPurpose::KEY_PURPOSE_MANAGEMENT,
            KeyPurpose::Organisation => agent::KeyPurpose::KEY_PURPOSE_ORGANISATION,
            KeyPurpose::Network => agent::KeyPurpose::KEY_PURPOSE_NETWORK,
        }
        .into(),
        ..Default::default()
    }
}

fn random_bytes() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("the operating system provides randomness");
    bytes
}

/// RFC 4648 base32, lowercase, without padding: the alphabet
/// `TokenKind::of` accepts.
pub fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Access to [`Machines`] from [`State`].
pub trait MachinesState {
    fn machines(&self) -> Machines;
}

impl MachinesState for State {
    fn machines(&self) -> Machines {
        Machines {
            state: self.clone(),
        }
    }
}

/// The command that installs grund on a machine and joins it with `token`,
/// as root, from the installer the instance names: GRUND_AGENT_INSTALL_URL,
/// or its own `/install` when it serves it. `None` when it names none.
pub fn install_command(config: &crate::config::ServeConfig, token: &str) -> Option<String> {
    let origin = config.public_origin().serialized;
    let defaults = &config.machine_defaults;
    match &defaults.agent_install_url {
        Some(url) => Some(format!(
            "curl -fsSL {url} | sudo sh -s -- --url {origin} --code {token}"
        )),
        None if defaults.serve_installer => Some(format!(
            "curl -fsSL {origin}/install | sudo sh -s -- --url {origin} --code {token} \
             --from-instance"
        )),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;

    #[test]
    fn base32_of_thirty_two_bytes_is_a_token_secret() {
        let secret = base32(&[0xff; 32]);
        assert_eq!(secret.len(), grund_domain::machine::TOKEN_SECRET_CHARS);
        assert_eq!(
            TokenKind::of(&format!("grund_reg_{secret}")),
            Some(TokenKind::Management)
        );
        assert_eq!(base32(b"foobar"), "mzxw6ytboi");
    }

    fn request(signing: &SigningKey, origin: &str, signed_at: i64, token: &str) -> EnrollRequest {
        let digest = hex::encode(crypto::digest(token));
        let signature = signing.sign(&enrollment_message(origin, signed_at, &digest));
        EnrollRequest {
            token: token.into(),
            machine_public_key: signing.verifying_key().to_bytes().to_vec(),
            signed_at_unix: signed_at,
            signature: signature.to_bytes().to_vec(),
            facts: MachineFacts::default(),
            requested_name: String::new(),
            address: String::new(),
        }
    }

    #[test]
    fn the_proof_holds_only_for_this_origin_token_and_time() {
        let signing = SigningKey::from_bytes(&[7; 32]);
        let now = Utc::now();
        let token = "grund_reg_x";
        let digest = hex::encode(crypto::digest(token));
        let origin = "https://app.grund.sh";
        let good = request(&signing, origin, now.timestamp(), token);
        assert!(proof_holds(origin, &good, &digest, now));
        assert!(!proof_holds("https://other.example", &good, &digest, now));
        assert!(!proof_holds(
            origin,
            &good,
            &hex::encode(crypto::digest("grund_reg_y")),
            now
        ));
        let late = request(&signing, origin, now.timestamp() - 301, token);
        assert!(!proof_holds(origin, &late, &digest, now));
        let mut short_key = good.clone();
        short_key.machine_public_key.pop();
        assert!(!proof_holds(origin, &short_key, &digest, now));
    }
}
