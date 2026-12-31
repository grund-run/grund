//! The decisions the sign-up service asks for, each one call from
//! `services::accounts`: whether a valid sign-up may go ahead, and whether
//! a mail it causes may be sent.

use grund_config::names::EmailAddress;

use super::host::Host;
use super::{
    blocklist,
    caps::{self, Cap},
};

/// The field error for a blocked mail domain.
pub const BLOCKED: &str = "Use a permanent email address.";

/// Why a valid sign-up does not go ahead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The address's domain is blocked ([`BLOCKED`] next to the field).
    Blocked,
    /// The instance's daily sign-up cap is used (GRUND_SIGNUPS_PER_DAY).
    Paused,
}

/// `None` to go ahead with a valid sign-up. A blocked domain counts
/// against nothing; past the daily cap sign-up is paused.
pub async fn screen(
    host: &impl Host,
    email: &EmailAddress,
) -> Result<Option<Refusal>, sqlx::Error> {
    let domain = blocklist::domain_of(email.normalized());
    if blocklist::blocks(host.guard(), domain) {
        return Ok(Some(Refusal::Blocked));
    }
    if !caps::admit(host, Cap::Signups).await? {
        return Ok(Some(Refusal::Paused));
    }
    Ok(None)
}

/// Whether a sign-up may mail `email` (normalised): outside its cooldown,
/// and within today's mail cap.
pub async fn admit_signup_mail(host: &impl Host, email: &str) -> Result<bool, sqlx::Error> {
    Ok(caps::admit_cooldown(host, email).await? && caps::admit(host, Cap::Mails).await?)
}

/// Whether signing in unconfirmed may mail a new link: within today's cap.
pub async fn admit_resend(host: &impl Host) -> Result<bool, sqlx::Error> {
    caps::admit(host, Cap::Mails).await
}

/// Records that `email` (normalised) was confirmed by its owner.
pub async fn confirmed(host: &impl Host, email: &str) -> Result<(), sqlx::Error> {
    caps::clear_cooldown(host, email).await
}
