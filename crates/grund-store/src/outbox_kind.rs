//! The kinds of outbox work ([`crate::outbox`]).

/// What a row asks for. The strings match the table's CHECK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    VerifyEmailMail,
    PasswordResetMail,
    SignupExistingMail,
    PasswordResetRequested,
    /// An admin accepted a sign-up request: mint and mail its verification
    /// link.
    SignupAccepted,
    AccountConfirmed,
    InvitationMail,
    OwnershipChangedMail,
    BillingOrganisation,
    BillingMachineCount,
    BillingMachineChange,
}

const NAMES: [(Kind, &str); 11] = [
    (Kind::VerifyEmailMail, "mail.verify_email"),
    (Kind::PasswordResetMail, "mail.password_reset"),
    (Kind::SignupExistingMail, "mail.signup_existing"),
    (
        Kind::PasswordResetRequested,
        "auth.password_reset_requested",
    ),
    (Kind::SignupAccepted, "auth.signup_accepted"),
    (Kind::AccountConfirmed, "insights.account"),
    (Kind::InvitationMail, "mail.invitation"),
    (Kind::OwnershipChangedMail, "mail.ownership_changed"),
    (Kind::BillingOrganisation, "billing.organisation"),
    (Kind::BillingMachineCount, "billing.machine_count"),
    (Kind::BillingMachineChange, "billing.machine_change"),
];

impl Kind {
    pub fn as_str(self) -> &'static str {
        NAMES
            .iter()
            .find(|(kind, _)| *kind == self)
            .map_or("", |(_, name)| name)
    }

    pub fn is_billing(self) -> bool {
        matches!(
            self,
            Kind::BillingOrganisation | Kind::BillingMachineCount | Kind::BillingMachineChange
        )
    }

    pub fn parse(value: &str) -> Option<Self> {
        if value == "account.confirmed" {
            return Some(Kind::AccountConfirmed);
        }
        NAMES
            .iter()
            .find(|(_, name)| *name == value)
            .map(|(kind, _)| *kind)
    }
}

#[cfg(test)]
#[path = "outbox_kind_tests.rs"]
mod tests;
