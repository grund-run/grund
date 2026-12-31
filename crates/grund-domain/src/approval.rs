//! Sign-up requests (grund-docs design/signup-protection.md §8): while
//! sign-up waits for an admin, a new account is registered and marked as
//! waiting. Nothing is mailed to it and it cannot sign in until an admin
//! accepts it; a rejected or expired request ends with `Removed`
//! (`crate::removal`).

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::account::{Account, AccountEvent};

/// `ApprovalRequested` for an account not yet confirmed or waiting; nothing
/// otherwise, so a request never holds back an account already in use.
pub fn request(account: &Account, at: DateTime<Utc>) -> Vec<AccountEvent> {
    if account.awaiting_approval || account.is_email_verified() {
        return Vec::new();
    }
    vec![AccountEvent::ApprovalRequested { requested_at: at }]
}

/// `Approved` for a waiting account; nothing otherwise, so accepting twice
/// or after a rejection changes nothing.
pub fn approve(account: &Account, by: Option<Uuid>, at: DateTime<Utc>) -> Vec<AccountEvent> {
    if !account.awaiting_approval {
        return Vec::new();
    }
    vec![AccountEvent::Approved {
        approved_by: by,
        approved_at: at,
    }]
}

#[cfg(test)]
#[path = "approval_tests.rs"]
mod tests;
