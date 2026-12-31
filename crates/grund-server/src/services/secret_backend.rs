//! The secret backend interface (grund-docs design/org-secrets.md). The
//! native backend ([`crate::services::secret_native`]) keeps organisation
//! secrets envelope-encrypted in PostgreSQL; an external manager (Vault,
//! OpenBao, a cloud KMS) plugs in later behind [`SecretBackend`],
//! implementing at least [`SecretBackend::resolve`].

use std::future::Future;

use chrono::{DateTime, Utc};
use grund_store::organisation_secrets::Metadata;
use uuid::Uuid;
use zeroize::Zeroizing;

/// A secret by name, at one version or its newest.
#[derive(Debug, Clone, Copy)]
pub struct SecretRef<'a> {
    pub name: &'a str,
    pub version: Option<u32>,
}

/// A resolved value, zeroed when dropped.
pub struct Resolved {
    pub value: Zeroizing<Vec<u8>>,
    pub version: u32,
    /// When an external manager says the value stops being valid.
    pub expiry: Option<DateTime<Utc>>,
}

/// Where organisation secrets are kept.
pub trait SecretBackend {
    /// The value `reference` names, or `None` when there is no such version.
    fn resolve(
        &self,
        organisation_id: Uuid,
        reference: SecretRef<'_>,
    ) -> impl Future<Output = anyhow::Result<Option<Resolved>>> + Send;

    /// Stores a new version of `name` and returns its number.
    fn put(
        &self,
        organisation_id: Uuid,
        name: &str,
        value: &[u8],
        actor: Uuid,
    ) -> impl Future<Output = anyhow::Result<Metadata>> + Send;

    /// What may be read about each version of `name`, newest first.
    fn versions(
        &self,
        organisation_id: Uuid,
        name: &str,
    ) -> impl Future<Output = anyhow::Result<Vec<Metadata>>> + Send;
}
