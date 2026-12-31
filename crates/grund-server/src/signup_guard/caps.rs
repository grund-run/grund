//! Server-wide daily caps on sign-ups and sign-up mail, and the per-address
//! sign-up mail cooldown, on `grund_throttle` like the other limits. Days
//! are UTC: the windows are fixed and binned from the epoch.

use std::time::Duration;

use grund_store::throttle::{self, Scope};

use super::alert;
use super::host::Host;
use crate::crypto;

/// One UTC day.
pub const DAY: Duration = Duration::from_secs(24 * 3600);

/// A server-wide daily cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cap {
    /// Sign-ups accepted (GRUND_SIGNUPS_PER_DAY).
    Signups,
    /// Verification and "you already have an account" mails
    /// (GRUND_SIGNUP_MAILS_PER_DAY).
    Mails,
}

impl Cap {
    fn scope(self) -> Scope {
        match self {
            Cap::Signups => Scope::SignupDay,
            Cap::Mails => Scope::SignupMailDay,
        }
    }

    /// What the cap counts, for logs and the operator's notification.
    pub fn label(self) -> &'static str {
        match self {
            Cap::Signups => "sign-ups",
            Cap::Mails => "sign-up mail",
        }
    }

    fn limit(self, host: &impl Host) -> u32 {
        let config = host.guard();
        match self {
            Cap::Signups => config.signups_per_day,
            Cap::Mails => config.signup_mails_per_day,
        }
    }
}

fn key(host: &impl Host, scope: Scope, value: &str) -> [u8; 32] {
    crypto::hmac(
        &host.throttle_key(),
        &[scope.as_str().as_bytes(), value.as_bytes()],
    )
}

async fn hit(
    host: &impl Host,
    scope: Scope,
    value: &str,
    window: Duration,
) -> Result<i32, sqlx::Error> {
    throttle::hit(host.pool(), scope, &key(host, scope, value), window).await
}

/// Counts one against `cap`; `false` once today's share is used. The first
/// refusal of the day alerts the operator.
pub async fn admit(host: &impl Host, cap: Cap) -> Result<bool, sqlx::Error> {
    let limit = cap.limit(host);
    if limit == 0 {
        return Ok(true);
    }
    let hits = hit(host, cap.scope(), "instance", DAY).await?;
    if hits == limit.saturating_add(1) as i32 {
        alert::cap_reached(host, cap.label(), limit).await;
    }
    Ok(hits <= limit as i32)
}

/// Counts a sign-up mail to `email` (normalised); `false` while the address
/// is inside its cooldown (GRUND_SIGNUP_MAIL_COOLDOWN_HOURS).
pub async fn admit_cooldown(host: &impl Host, email: &str) -> Result<bool, sqlx::Error> {
    let hours = host.guard().signup_mail_cooldown_hours;
    if hours == 0 {
        return Ok(true);
    }
    let window = Duration::from_secs(u64::from(hours) * 3600);
    Ok(hit(host, Scope::SignupMailEmail, email, window).await? <= 1)
}

/// Ends the cooldown of an address its owner just confirmed: it is no
/// longer a stranger's mailbox.
pub async fn clear_cooldown(host: &impl Host, email: &str) -> Result<(), sqlx::Error> {
    let scope = Scope::SignupMailEmail;
    throttle::clear(host.pool(), scope, &key(host, scope, email)).await
}
