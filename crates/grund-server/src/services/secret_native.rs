//! The native secret backend: organisation secrets envelope-encrypted in
//! PostgreSQL ([`crate::services::secret_envelope`]), each set audited in
//! the same transaction.

use grund_store::{
    organisation_secret_audit::{self as audit, Act},
    organisation_secrets::{self as store, Metadata},
};
use sqlx::PgExecutor;
use uuid::Uuid;

use crate::{
    services::{
        secret_backend::{Resolved, SecretBackend, SecretRef},
        secret_envelope::{self as envelope, Binding},
        secret_kek::Kek,
    },
    state::State,
};

/// The native backend.
pub struct Native {
    state: State,
}

impl Native {
    pub fn new(state: &State) -> Self {
        Native {
            state: state.clone(),
        }
    }

    /// The instance's KEK.
    pub fn kek(&self) -> Kek {
        Kek::derived(&self.state.secret)
    }

    /// [`SecretBackend::versions`] on the caller's connection.
    pub async fn versions_in(
        executor: impl PgExecutor<'_>,
        organisation_id: Uuid,
        name: &str,
    ) -> Result<Vec<Metadata>, sqlx::Error> {
        store::versions(executor, organisation_id, name).await
    }
}

impl SecretBackend for Native {
    async fn resolve(
        &self,
        organisation_id: Uuid,
        reference: SecretRef<'_>,
    ) -> anyhow::Result<Option<Resolved>> {
        let version = reference.version.map(|v| v as i32);
        let found =
            store::stored(&self.state.pool, organisation_id, reference.name, version).await?;
        let Some(stored) = found else {
            return Ok(None);
        };
        let kek = self.kek();
        let binding = Binding {
            organisation_id,
            secret_id: stored.secret_id,
            version: stored.version,
        };
        let value = envelope::open(&kek, binding, &stored.envelope).ok_or_else(|| {
            anyhow::anyhow!(
                "a stored secret (key {}) does not open with this instance's key {}",
                stored.envelope.kek_id,
                kek.id
            )
        })?;
        Ok(Some(Resolved {
            value,
            version: stored.version as u32,
            expiry: None,
        }))
    }

    async fn put(
        &self,
        organisation_id: Uuid,
        name: &str,
        value: &[u8],
        actor: Uuid,
    ) -> anyhow::Result<Metadata> {
        let kek = self.kek();
        let seal = |secret_id, version| {
            envelope::seal(
                &kek,
                Binding {
                    organisation_id,
                    secret_id,
                    version,
                },
                value,
            )
        };
        let mut tx = self.state.pool.begin().await?;
        let (secret_id, version, created_at) =
            store::insert(&mut tx, organisation_id, name, seal, actor).await?;
        let act = Act {
            organisation_id,
            actor,
            action: "set",
            secret_id,
            name,
            version: Some(version),
            detail: "",
        };
        audit::record(&mut *tx, act).await?;
        tx.commit().await?;
        Ok(Metadata {
            name: name.to_string(),
            version,
            created_at,
            created_by: None,
        })
    }

    async fn versions(&self, organisation_id: Uuid, name: &str) -> anyhow::Result<Vec<Metadata>> {
        Ok(Self::versions_in(&self.state.pool, organisation_id, name).await?)
    }
}
