//! Optional features attach routes, services and capacity providers through
//! this seam without changing the open core's behavior.

pub mod types;
pub mod work;

use std::{future::Future, pin::Pin, sync::Arc};

use tokio_util::sync::CancellationToken;

use chrono::{DateTime, Utc};
use connectrpc::Router as ConnectRouter;
use uuid::Uuid;

use crate::{
    api::Requirement,
    config::ServeConfig,
    services::{
        capacity::CapacityProvider,
        machines::{HostedEnrollment, LeaseRecorder},
        volumes::VolumeBackend,
    },
    state::State,
    web::pages::{NavLink, OrganisationTab, TypedViewer},
};
use sqlx::{PgConnection, PgPool};

pub(crate) use types::leased_machine_id;
pub use types::{
    AppDrainReceipts, CapacityWaiting, ExtensionWorker, ExternalMachine, LoginProvider,
    MachineAddOption, VmAlias,
};
pub use work::ExtensionWork;

/// A feature built outside the core.
pub trait Extension: Send + Sync + 'static {
    /// Its name, for logs.
    fn name(&self) -> &'static str;

    /// Register private stream codecs before recovering interrupted work.
    fn register_events(&self, _events: &mut grund_store::eventing::Log) {}

    /// Routes to merge into the page router, under the same middleware as
    /// the core's pages.
    fn routes(&self) -> axum::Router<State>;
    /// Apply extension-owned migrations on a migration-only pool without request timeouts.
    fn migrate<'a>(
        &'a self,
        _pool: &'a PgPool,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    /// Connect services contributed by this extension, on the session-authenticated API.
    fn connect_services(&self, router: ConnectRouter, _state: &State) -> ConnectRouter {
        router
    }

    /// Names of the Connect services this extension registers.
    fn connect_service_names(&self) -> &'static [&'static str] {
        &[]
    }

    /// Required caller for each contributed procedure. Unlisted procedures are denied.
    fn authorization(&self) -> &'static [(&'static str, Requirement)] {
        &[]
    }
    /// Procedures returning one-time secrets that must not be cached or compressed.
    fn secret_procedures(&self) -> &'static [&'static str] {
        &[]
    }

    /// Navigation links visible to this viewer.
    fn navigation(&self, _viewer: &TypedViewer) -> Vec<NavLink> {
        Vec::new()
    }
    /// Organisation tabs visible to this viewer, inserted before About.
    fn organisation_tabs(&self, _viewer: &TypedViewer) -> Vec<OrganisationTab> {
        Vec::new()
    }
    /// Whether this extension provides the organisation billing page.
    fn billing_enabled(&self) -> bool {
        false
    }
    /// Whether this organisation may newly choose hosted resources.
    /// Existing resource inspection, updates and recovery do not require this grant.
    /// The caller supplies its current connection so transactional checks do not
    /// acquire a second pool slot while retaining a unit of work.
    fn hosted_access<'a>(
        &'a self,
        _state: &'a State,
        _connection: &'a mut PgConnection,
        _organisation_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<bool>> + Send + 'a>> {
        Box::pin(async { Ok(false) })
    }
    /// Whether this extension invited the address, so a sign-up from it
    /// does not wait for an admin under GRUND_SIGNUP_MODE=approval.
    fn invited_to_sign_up<'a>(
        &'a self,
        _state: &'a State,
        _email_normalized: &'a str,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<bool>> + Send + 'a>> {
        Box::pin(async { Ok(false) })
    }
    /// Whether this organisation may mint a new own-machine setup code. A
    /// refusal only blocks new enrolments: enrolled machines, their reconnects
    /// and running workloads never depend on this answer, and hosted or pool
    /// machines do not pass through it.
    fn own_machine_enrolment<'a>(
        &'a self,
        _state: &'a State,
        _connection: &'a mut PgConnection,
        _organisation_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<bool>> + Send + 'a>> {
        Box::pin(async { Ok(true) })
    }
    /// The organisation allowed to operate extension-owned infrastructure.
    fn operator_organisation<'a>(
        &'a self,
        _state: &'a State,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Option<Uuid>>> + Send + 'a>> {
        Box::pin(async { Ok(None) })
    }

    /// Queues safe extension-owned resource returns before organisation
    /// deletion. False keeps the existing deletion saga waiting and its
    /// members able to complete data recovery; no SQL transaction is open.
    fn prepare_organisation_deletion<'a>(
        &'a self,
        _state: &'a State,
        _organisation_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<bool>> + Send + 'a>> {
        Box::pin(async { Ok(true) })
    }

    /// Records an extension-owned migration timeout in the current transaction.
    fn migration_timeout<'a>(
        &'a self,
        _state: &'a State,
        _connection: &'a mut PgConnection,
        _machine_id: Uuid,
        _migration_id: Uuid,
        _at: DateTime<Utc>,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    /// Extension-owned return intents before the public machine lease ends.
    /// Scope receipts to this organisation and app; false retains replica identity
    /// until physical detach is acknowledged. A generic cordon is not a return.
    fn draining_app_machines<'a>(
        &'a self,
        _connection: &'a mut PgConnection,
        _organisation_id: Uuid,
        _app_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = Result<AppDrainReceipts, sqlx::Error>> + Send + 'a>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// A capacity provider for this instance, if this extension supplies one.
    fn capacity_provider(
        &self,
        _config: &ServeConfig,
    ) -> anyhow::Result<Option<Arc<dyn CapacityProvider>>> {
        Ok(None)
    }
    /// The hosted app-volume backend, when this instance can prove physical
    /// placement and fenced host attachment. None keeps public own-only.
    fn volume_backend(&self, _state: &State) -> Option<Arc<dyn VolumeBackend>> {
        None
    }

    /// Handles an enrollment that requires extension-owned state.
    fn hosted_enrollment(&self, _state: &State) -> Option<Box<dyn HostedEnrollment>> {
        None
    }

    /// Records a provider-managed lease in the same machine transaction.
    fn lease_recorder(&self, _state: &State) -> Option<Box<dyn LeaseRecorder>> {
        None
    }

    /// An optional machine-creation path for the given organisation.
    fn machine_add_option<'a>(
        &'a self,
        _state: &'a State,
        _organisation_id: Uuid,
        _slug: &'a str,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Option<MachineAddOption>>> + Send + 'a>> {
        Box::pin(async { Ok(None) })
    }
    /// Lists extension-owned machines alongside the organisation's own machines.
    fn machine_listings<'a>(
        &'a self,
        _state: &'a State,
        _organisation_id: Uuid,
        _slug: &'a str,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<ExternalMachine>>> + Send + 'a>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// A durable extension-owned capacity wait, read without provisioning or
    /// changing the app. The reason and safe message augment placement waits.
    fn app_capacity_waiting<'a>(
        &'a self,
        _state: &'a State,
        _organisation_id: Uuid,
        _app_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Option<CapacityWaiting>>> + Send + 'a>> {
        Box::pin(async { Ok(None) })
    }
    /// Resolves an extension-owned identifier within its organisation.
    fn machine_alias<'a>(
        &'a self,
        _state: &'a State,
        _organisation_id: Uuid,
        _public_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Option<Uuid>>> + Send + 'a>> {
        Box::pin(async { Ok(None) })
    }

    /// Public identifiers for virtual machines running on extension-owned machines.
    fn vm_aliases<'a>(
        &'a self,
        _state: &'a State,
        _organisation_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<VmAlias>>> + Send + 'a>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// Queue a machine transition inside the transaction that changed it.
    fn queue_machine_change<'a>(
        &'a self,
        _state: &'a State,
        _connection: &'a mut PgConnection,
        _machine_id: Uuid,
        _change: &'a str,
        _at: DateTime<Utc>,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    /// Sample the completed UTC hour, including missed hours after downtime.
    fn sample_machine_counts<'a>(
        &'a self,
        _state: &'a State,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    /// Long-running work drained before the outbox.
    fn worker(&self, _state: State, _cancellation: CancellationToken) -> Option<ExtensionWorker> {
        None
    }

    /// Providers to offer on the sign-in page, already filtered by what the
    /// instance is entitled to.
    fn login_providers(&self, _state: &State) -> Vec<LoginProvider> {
        Vec::new()
    }
}
/// The extensions this binary was built with.
pub type Extensions = Arc<Vec<Arc<dyn Extension>>>;
