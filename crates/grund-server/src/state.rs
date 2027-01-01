//! What the process opens once, shared by every request and component.
//!
//! Handlers never reach into these fields for domain work: they ask for a
//! service through its extension trait (`state.accounts()`), defined at the
//! bottom of the file that defines the service.

use std::{sync::Arc, time::Instant};

use crate::{
    config::ServeConfig,
    extension::Extensions,
    secrets::SecretKey,
    services::{billing::Billing, entitlements::Entitlements, passwords::Passwords},
};

/// Cheap to clone: every field is an `Arc`, a pool or a handle.
#[derive(Clone)]
pub struct State {
    pub config: Arc<ServeConfig>,
    pub pool: sqlx::PgPool,
    pub events: grund_store::eventing::Log,
    pub nats: Option<async_nats::Client>,
    pub secret: Arc<SecretKey>,
    /// What HTTPS serves, and the ACME work behind it (certificates.rs).
    pub certificates: crate::certificates::Certificates,
    pub health: nostatus::StatusState,
    pub passwords: Passwords,
    pub entitlements: Arc<Entitlements>,
    /// The billing shim: free, or a billing service (GRUND_BILLING_URL).
    pub billing: Billing,
    /// Where the management pool gets machines: none, or a capacity provider
    /// (GRUND_CAPACITY_URL).
    pub capacity: crate::services::capacity::Capacity,
    /// Starts organisation deletions, which wait on billing (sagas.rs).
    pub deletions: crate::sagas::Deletions,
    /// Features built outside the core (the commercial `ee/`), if this
    /// binary includes them.
    pub extensions: Extensions,
    pub started: Instant,
    /// Wakes the control link's long polls when a document changes.
    pub wakes: crate::wakes::Wakes,
    /// Since when this instance has been hearing its machines (hearing.rs).
    pub hearing: Arc<crate::hearing::Hearing>,
}
impl State {
    /// New hosted selections require an explicit grant from an installed extension.
    pub async fn hosted_access(&self, organisation_id: uuid::Uuid) -> anyhow::Result<bool> {
        let mut connection = self.pool.acquire().await?;
        self.hosted_access_in(&mut connection, organisation_id)
            .await
    }
    /// Checks hosted admission on the caller's transaction without another pool slot.
    pub async fn hosted_access_in(
        &self,
        connection: &mut sqlx::PgConnection,
        organisation_id: uuid::Uuid,
    ) -> anyhow::Result<bool> {
        for extension in self.extensions.iter() {
            if extension
                .hosted_access(self, &mut *connection, organisation_id)
                .await?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
    /// A new own-machine setup code needs every installed extension's consent.
    /// Without extensions, own machines are always admitted.
    pub async fn own_machine_enrolment(&self, organisation_id: uuid::Uuid) -> anyhow::Result<bool> {
        if self.extensions.is_empty() {
            return Ok(true);
        }
        let mut connection = self.pool.acquire().await?;
        for extension in self.extensions.iter() {
            if !extension
                .own_machine_enrolment(self, &mut connection, organisation_id)
                .await?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
    /// The organisation that operates extension-owned infrastructure, when present.
    pub async fn operator_organisation(&self) -> anyhow::Result<Option<uuid::Uuid>> {
        for extension in self.extensions.iter() {
            if let Some(organisation_id) = extension.operator_organisation(self).await? {
                return Ok(Some(organisation_id));
            }
        }
        Ok(None)
    }
    pub fn volume_backend(
        &self,
    ) -> Option<std::sync::Arc<dyn crate::services::volumes::VolumeBackend>> {
        self.extensions
            .iter()
            .find_map(|extension| extension.volume_backend(self))
    }
    /// Historical machine identities, scoped to the customer, not the current lessee.
    pub(crate) async fn machine_aliases(
        &self,
        organisation_id: uuid::Uuid,
    ) -> anyhow::Result<Vec<crate::extension::VmAlias>> {
        let mut aliases = Vec::new();
        for extension in self.extensions.iter() {
            aliases.extend(extension.vm_aliases(self, organisation_id).await?);
        }
        Ok(aliases)
    }

    /// Resolves a public machine identifier without crossing its organisation.
    pub async fn machine_id(
        &self,
        organisation_id: uuid::Uuid,
        public_id: uuid::Uuid,
    ) -> anyhow::Result<uuid::Uuid> {
        for extension in self.extensions.iter() {
            if let Some(machine_id) = extension
                .machine_alias(self, organisation_id, public_id)
                .await?
            {
                return Ok(machine_id);
            }
        }
        Ok(public_id)
    }
}
