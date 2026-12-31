//! Removing an account and the personal organisation made with it: a
//! sign-up that never confirmed its address (grund-docs
//! design/signup-protection.md §5), a sign-up request rejected or left
//! undecided (§8), or an account the operator names. Both
//! end together and their names become free.
//!
//! Both decisions answer with no events, not an error, when the aggregate
//! is no longer a candidate, so a removal that raced a confirmation or a
//! new member changes nothing.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    account::{Account, AccountEvent},
    organisation::{Organisation, OrganisationEvent, Role},
};

/// Why an account was removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Removal {
    /// Still unconfirmed after GRUND_UNVERIFIED_ACCOUNT_TTL.
    Unconfirmed,
    /// Named by the operator (`grund prune-accounts --account`).
    Operator,
    /// A sign-up request an admin rejected.
    Rejected,
    /// A sign-up request no admin decided on within
    /// GRUND_UNVERIFIED_ACCOUNT_TTL.
    Expired,
}

/// `Removed` for an account; nothing when an unconfirmed removal meets a
/// confirmed address, or a rejected or expired request meets an account no
/// longer waiting for approval.
pub fn remove_account(account: &Account, reason: Removal, at: DateTime<Utc>) -> Vec<AccountEvent> {
    let stale = match reason {
        Removal::Unconfirmed => account.is_email_verified(),
        Removal::Rejected | Removal::Expired => !account.awaiting_approval,
        Removal::Operator => false,
    };
    if stale {
        return Vec::new();
    }
    vec![AccountEvent::Removed {
        reason,
        removed_at: at,
    }]
}

/// `Removed` for an organisation whose only member is `owner`, as its owner,
/// with no invitation or deletion pending; nothing otherwise.
pub fn remove_organisation(
    organisation: &Organisation,
    owner: Uuid,
    at: DateTime<Utc>,
) -> Vec<OrganisationEvent> {
    let sole_owner = matches!(
        organisation.members.as_slice(),
        [member] if member.account_id == owner && member.role == Role::Owner
    );
    if !sole_owner
        || !organisation.invitations.is_empty()
        || organisation.pending_deletion.is_some()
    {
        return Vec::new();
    }
    vec![OrganisationEvent::Removed { removed_at: at }]
}

#[cfg(test)]
#[path = "removal_tests.rs"]
mod tests;
