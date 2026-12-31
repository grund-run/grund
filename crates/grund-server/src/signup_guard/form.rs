//! The sign-up form's bot checks: a honeypot field people never see, and a
//! signed timestamp of when the form was served, so a post that comes too
//! soon after (or without ever loading the form) is told apart from a
//! person typing.

use crate::crypto;

/// How long a served form stays good.
pub const MAX_AGE_SECONDS: u64 = 2 * 3600;
const SKEW_SECONDS: u64 = 60;

/// What a submitted form looks like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Go on to the sign-up itself.
    Human,
    /// The honeypot was filled: answer as if it worked, and do nothing.
    Bot,
    /// Posted sooner than the minimum after the form was served.
    TooFast,
    /// No stamp, a forged one, or an old one: serve a fresh form.
    Expired,
}

/// The value of the form's hidden `started` field: `<unix seconds>.<HMAC>`.
pub fn stamp(key: &[u8; 32], now: u64) -> String {
    let seconds = now.to_string();
    let mac = crypto::hmac(key, &[b"signup-form", seconds.as_bytes()]);
    format!("{seconds}.{}", crypto::encode(&mac))
}

fn stamped_at(key: &[u8; 32], value: &str) -> Option<u64> {
    let (seconds, _) = value.split_once('.')?;
    let at: u64 = seconds.parse().ok()?;
    crypto::constant_time_eq(stamp(key, at).as_bytes(), value.as_bytes()).then_some(at)
}

/// Judges a submitted form at `now`. With `min_fill_seconds` 0 only the
/// honeypot counts.
pub fn judge(
    key: &[u8; 32],
    honeypot: &str,
    started: &str,
    now: u64,
    min_fill_seconds: u32,
) -> Verdict {
    if !honeypot.is_empty() {
        return Verdict::Bot;
    }
    if min_fill_seconds == 0 {
        return Verdict::Human;
    }
    let Some(at) = stamped_at(key, started) else {
        return Verdict::Expired;
    };
    if at > now + SKEW_SECONDS || now.saturating_sub(at) > MAX_AGE_SECONDS {
        return Verdict::Expired;
    }
    if now.saturating_sub(at) < u64::from(min_fill_seconds) {
        return Verdict::TooFast;
    }
    Verdict::Human
}

/// The current Unix time in seconds.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[cfg(test)]
#[path = "form_tests.rs"]
mod tests;
