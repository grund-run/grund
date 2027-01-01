//! The account aggregate (`grund-account`): a person's security history.
//!
//! Events carry no email address, password hash or provider subject; those
//! live in plain tables that can be erased. The
//! verified address appears only as a SHA-256 digest.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use grund_config::names::Username;

pub const ACCOUNT_CATEGORY: &str = "grund-account";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationMethod {
    Password,
    Social {
        provider: String,
    },
    /// The owner of a `single` instance, through the setup link minted on its
    /// machine (grund-docs design/auth.md §5). It has a password too.
    SetupLink,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordChangeReason {
    /// Through an emailed reset link.
    Reset,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, mire::EventData)]
#[serde(tag = "type", rename_all = "snake_case")]
#[mire(entity = "grund-account")]
pub enum AccountEvent {
    Registered {
        username: Username,
        organisation_id: Uuid,
        method: RegistrationMethod,
        registered_at: DateTime<Utc>,
    },
    EmailVerified {
        email_digest: String,
        verified_at: DateTime<Utc>,
    },
    PasswordChanged {
        reason: PasswordChangeReason,
        changed_at: DateTime<Utc>,
    },
    IdentityLinked {
        provider: String,
        identity_id: Uuid,
        linked_at: DateTime<Utc>,
    },
    /// Removed, unconfirmed after the sign-up TTL or by the operator; its
    /// username is free again.
    Removed {
        reason: crate::removal::Removal,
        removed_at: DateTime<Utc>,
    },
    /// Signed up while sign-up waits for an admin: nothing is mailed to it
    /// and it cannot sign in until it is `Approved` (grund-docs
    /// design/signup-protection.md §8).
    ApprovalRequested { requested_at: DateTime<Utc> },
    /// An admin accepted the sign-up request. `approved_by` is the admin's
    /// account, none for the operator's `grund account-admin accept`.
    Approved {
        approved_by: Option<Uuid>,
        approved_at: DateTime<Utc>,
    },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccountStatus {
    #[default]
    NonExistent,
    Active,
    Removed,
}

/// What `apply` builds. It is also the snapshot, taken every 100 events:
/// resets and linked identities accumulate for the account's whole life.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Account {
    pub status: AccountStatus,
    pub username: Option<Username>,
    pub organisation_id: Option<Uuid>,
    pub verified_email_digest: Option<String>,
    pub identities: Vec<LinkedIdentity>,
    pub password_changes: u32,
    /// Waiting for an admin to accept its sign-up request.
    #[serde(default)]
    pub awaiting_approval: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedIdentity {
    pub provider: String,
    pub identity_id: Uuid,
}

impl Account {
    pub fn is_email_verified(&self) -> bool {
        self.verified_email_digest.is_some()
    }
}

impl mire::Aggregate for Account {
    type Event = AccountEvent;

    fn stream_category() -> &'static str {
        ACCOUNT_CATEGORY
    }

    fn apply(&mut self, event: &AccountEvent) {
        match event {
            AccountEvent::Registered {
                username,
                organisation_id,
                ..
            } => {
                self.status = AccountStatus::Active;
                self.username = Some(username.clone());
                self.organisation_id = Some(*organisation_id);
            }
            AccountEvent::EmailVerified { email_digest, .. } => {
                self.verified_email_digest = Some(email_digest.clone());
            }
            AccountEvent::PasswordChanged { .. } => {
                self.password_changes = self.password_changes.saturating_add(1);
            }
            AccountEvent::Removed { .. } => self.status = AccountStatus::Removed,
            AccountEvent::ApprovalRequested { .. } => self.awaiting_approval = true,
            AccountEvent::Approved { .. } => self.awaiting_approval = false,
            AccountEvent::IdentityLinked {
                provider,
                identity_id,
                ..
            } => self.link(provider, *identity_id),
        }
    }
}

impl Account {
    fn has_identity(&self, identity_id: Uuid) -> bool {
        self.identities.iter().any(|i| i.identity_id == identity_id)
    }

    fn link(&mut self, provider: &str, identity_id: Uuid) {
        if !self.has_identity(identity_id) {
            self.identities.push(LinkedIdentity {
                provider: provider.to_string(),
                identity_id,
            });
        }
    }
}

impl mire::Snapshot for Account {
    const SNAPSHOT_VERSION: i32 = 1;
    const SNAPSHOT_FREQUENCY: u64 = 100;
}

#[derive(Debug, Clone)]
pub enum AccountCommand {
    Register {
        username: Username,
        organisation_id: Uuid,
        method: RegistrationMethod,
        at: DateTime<Utc>,
    },
    VerifyEmail {
        email_digest: String,
        at: DateTime<Utc>,
    },
    ChangePassword {
        reason: PasswordChangeReason,
        at: DateTime<Utc>,
    },
    LinkIdentity {
        provider: String,
        identity_id: Uuid,
        at: DateTime<Utc>,
    },
    /// Removes the account; for [`crate::removal::Removal::Unconfirmed`],
    /// nothing if its address was confirmed.
    Remove {
        reason: crate::removal::Removal,
        at: DateTime<Utc>,
    },
    /// Marks a new sign-up as waiting for an admin.
    RequestApproval { at: DateTime<Utc> },
    /// Accepts a waiting sign-up; nothing if it is not waiting.
    Approve { by: Option<Uuid>, at: DateTime<Utc> },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AccountError {
    #[error("the account already exists")]
    AlreadyRegistered,
    #[error("no such account")]
    NotFound,
}

impl mire::Command for AccountCommand {
    const KIND: &'static str = "grund-account.command";

    type Aggregate = Account;
    type Error = AccountError;
    type Events = Vec<AccountEvent>;

    fn handle(self, account: &Account) -> Result<Vec<AccountEvent>, AccountError> {
        match self {
            AccountCommand::Register {
                username,
                organisation_id,
                method,
                at,
            } => {
                if account.status == AccountStatus::Active {
                    return Err(AccountError::AlreadyRegistered);
                }
                Ok(vec![AccountEvent::Registered {
                    username,
                    organisation_id,
                    method,
                    registered_at: at,
                }])
            }
            _ if account.status != AccountStatus::Active => Err(AccountError::NotFound),
            command => Ok(command.decide(account)),
        }
    }
}

impl AccountCommand {
    fn decide(self, account: &Account) -> Vec<AccountEvent> {
        match self {
            AccountCommand::Register { .. } => Vec::new(),
            AccountCommand::Remove { reason, at } => {
                crate::removal::remove_account(account, reason, at)
            }
            AccountCommand::RequestApproval { at } => crate::approval::request(account, at),
            AccountCommand::Approve { by, at } => crate::approval::approve(account, by, at),
            AccountCommand::VerifyEmail { email_digest, at } => {
                if account.verified_email_digest.as_deref() == Some(email_digest.as_str()) {
                    return Vec::new();
                }
                vec![AccountEvent::EmailVerified {
                    email_digest,
                    verified_at: at,
                }]
            }
            AccountCommand::ChangePassword { reason, at } => vec![AccountEvent::PasswordChanged {
                reason,
                changed_at: at,
            }],
            AccountCommand::LinkIdentity {
                provider,
                identity_id,
                at,
            } => {
                if account.has_identity(identity_id) {
                    return Vec::new();
                }
                vec![AccountEvent::IdentityLinked {
                    provider,
                    identity_id,
                    linked_at: at,
                }]
            }
        }
    }
}

#[cfg(test)]
#[path = "account_tests.rs"]
mod tests;
