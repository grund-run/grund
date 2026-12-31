//! An organisation's secrets for its members (grund-docs
//! design/org-secrets.md): members read names and metadata; owners and
//! admins set, rename, delete and prune. No caller reads a value; only the
//! runtime that injects one does ([`crate::services::secret_sources`]).
//! [`authorize`] is the one place that decides who may do what, so a new
//! kind of caller (a release token) is added there.

use grund_config::app::spec::{MAX_SECRET_BYTES, secret_name_ok};
use grund_domain::organisation::Role;
use grund_store::{
    organisation_secrets::{self as store, Metadata},
    organisations::Membership,
};
use uuid::Uuid;

use crate::{
    services::{secret_backend::SecretBackend, secret_native::Native},
    state::State,
};

/// The most versions `prune` keeps by default.
pub const KEEP_VERSIONS: u32 = 5;

/// Why a secret was not listed or changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    NotAllowed,
    Invalid {
        field: &'static str,
        problem: &'static str,
    },
    NotFound,
    /// A live release pins it.
    InUse,
    /// The new name is taken.
    Taken,
}

/// What a caller asks to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Names and metadata, never values.
    Read,
    /// Set, rename, delete or prune.
    Change,
}

/// Whether a member with `membership`'s role may do `action`.
pub fn authorize(membership: &Membership, action: Action) -> Result<(), Refusal> {
    match (Role::parse(&membership.role), action) {
        (Some(_), Action::Read) | (Some(Role::Owner | Role::Admin), Action::Change) => Ok(()),
        _ => Err(Refusal::NotAllowed),
    }
}

/// Refuses a name outside the secret alphabet.
pub fn check_name(field: &'static str, name: &str) -> Result<(), Refusal> {
    if secret_name_ok(name) {
        return Ok(());
    }
    Err(Refusal::Invalid {
        field,
        problem: "a secret's name is a–z, 0–9 and '-', at most 63",
    })
}

fn check_value(value: &[u8]) -> Result<(), Refusal> {
    if value.is_empty() || value.len() > MAX_SECRET_BYTES {
        return Err(Refusal::Invalid {
            field: "value",
            problem: "a secret's value is 1 byte to 64 KiB",
        });
    }
    Ok(())
}

/// One organisation's secrets, as one member may use them.
#[derive(Clone)]
pub struct OrgSecrets {
    pub(crate) state: State,
}

impl OrgSecrets {
    /// The newest version of each secret, by name.
    pub async fn list(
        &self,
        membership: &Membership,
    ) -> anyhow::Result<Result<Vec<Metadata>, Refusal>> {
        if let Err(refusal) = authorize(membership, Action::Read) {
            return Ok(Err(refusal));
        }
        Ok(Ok(store::list(
            &self.state.pool,
            membership.organisation_id,
        )
        .await?))
    }

    /// Stores a new version of a secret, creating it when it is new.
    pub async fn set(
        &self,
        actor: Uuid,
        membership: &Membership,
        name: &str,
        value: &[u8],
    ) -> anyhow::Result<Result<Metadata, Refusal>> {
        let checked = authorize(membership, Action::Change)
            .and_then(|()| check_name("name", name))
            .and_then(|()| check_value(value));
        if let Err(refusal) = checked {
            return Ok(Err(refusal));
        }
        let native = Native::new(&self.state);
        let org = membership.organisation_id;
        Ok(Ok(native.put(org, name, value, actor).await?))
    }
}

/// `state.org_secrets()`.
pub trait OrgSecretsState {
    fn org_secrets(&self) -> OrgSecrets;
}

impl OrgSecretsState for State {
    fn org_secrets(&self) -> OrgSecrets {
        OrgSecrets {
            state: self.clone(),
        }
    }
}
