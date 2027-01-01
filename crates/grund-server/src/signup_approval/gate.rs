//! Who waits for an admin, and who decides (grund-docs
//! design/signup-protection.md §8).
//!
//! - Approval is by address, before registration. Organisation and hosted
//!   invitations let the recipient register without an allowlist entry.
//! - The owners and admins of the operator organisation (the extension's,
//!   else the reserved `admin` organisation) decide. Its other members hear
//!   of new requests but cannot decide.

use grund_domain::organisation::Role;
use grund_store::signup_requests;
use uuid::Uuid;

use super::mode::SignupMode;
use crate::{
    services::organisations::OrganisationsState, signup_guard::alert::operator, state::State,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Allowed,
    Pending,
    Unknown,
}

/// For ordinary registration after the instance and mode checks. Invitations
/// take precedence over a previously submitted request for the same address.
pub async fn access(state: &State, email_normalized: &str) -> anyhow::Result<Access> {
    if state.config.signup.mode() != SignupMode::Approval {
        return Ok(Access::Allowed);
    }
    let approval = signup_requests::approval(&state.pool, email_normalized).await?;
    if approval == Some(true) || signup_requests::invited(&state.pool, email_normalized).await? {
        return Ok(Access::Allowed);
    }
    for extension in state.extensions.iter() {
        if extension
            .invited_to_sign_up(state, email_normalized)
            .await?
        {
            return Ok(Access::Allowed);
        }
    }
    Ok(if approval.is_some() {
        Access::Pending
    } else {
        Access::Unknown
    })
}

/// Whether the account is still waiting for an admin, so may not sign in.
pub async fn is_waiting(state: &State, account_id: Uuid) -> anyhow::Result<bool> {
    Ok(signup_requests::is_waiting(&state.pool, account_id).await?)
}

/// Whether this account may accept and reject sign-up requests.
pub async fn decides(state: &State, account_id: Uuid) -> anyhow::Result<bool> {
    let Some(operator) = operator(state).await? else {
        return Ok(false);
    };
    let memberships = state.organisations().memberships_of(account_id).await?;
    Ok(memberships.iter().any(|membership| {
        membership.organisation_id == operator
            && Role::parse(&membership.role).is_some_and(Role::manages_members)
    }))
}
