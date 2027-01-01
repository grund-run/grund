//! The server-wide settings of sign-up protection (grund-docs
//! design/signup-protection.md). None of them is per organisation.

use std::{collections::HashSet, path::PathBuf};

use clap::Args;

/// The domains in a blocklist: one per line, `#` comments and blank lines
/// skipped.
pub fn parse(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(|line| line.split('#').next().unwrap_or_default().trim())
        .filter(|line| !line.is_empty())
}

/// Sign-up protection: form checks, daily caps, the mail cooldown, the
/// domain blocklist and removal of unconfirmed accounts.
#[derive(Clone, Debug, Args)]
pub struct SignupGuardArgs {
    /// A sign-up form posted sooner than this many seconds after it was
    /// served is shown again. 0 turns the time check off; the hidden
    /// honeypot field is always checked.
    #[arg(long, env = "GRUND_SIGNUP_MIN_FILL_SECONDS", default_value_t = 3, value_parser = clap::value_parser!(u32).range(0..=60))]
    pub signup_min_fill_seconds: u32,

    /// Sign-ups accepted per UTC day across the instance; past it, sign-up
    /// is refused until the next day and the operator is notified. 0 is no cap.
    #[arg(long, env = "GRUND_SIGNUPS_PER_DAY", default_value_t = 50)]
    pub signups_per_day: u32,

    /// Verification and "you already have an account" mails sent per UTC day
    /// across the instance; past it, accounts are still created but nothing
    /// is mailed, and the operator is notified. 0 is no cap.
    #[arg(long, env = "GRUND_SIGNUP_MAILS_PER_DAY", default_value_t = 100)]
    pub signup_mails_per_day: u32,

    /// A sign-up mails one address at most once per this many hours, on top
    /// of GRUND_MAIL_REQUESTS_PER_EMAIL. 0 turns the cooldown off.
    #[arg(long, env = "GRUND_SIGNUP_MAIL_COOLDOWN_HOURS", default_value_t = 24, value_parser = clap::value_parser!(u32).range(0..=24))]
    pub signup_mail_cooldown_hours: u32,

    /// Refuse sign-up from the bundled list of disposable mail domains.
    #[arg(long, env = "GRUND_BLOCK_DISPOSABLE_EMAIL", default_value_t = true, action = clap::ArgAction::Set)]
    pub block_disposable_email: bool,

    /// A file of further mail domains to refuse at sign-up, one per line;
    /// `#` starts a comment. A listed domain also blocks its subdomains.
    #[arg(long, env = "GRUND_BLOCKED_EMAIL_DOMAINS_FILE")]
    pub blocked_email_domains_file: Option<PathBuf>,

    /// Hours after which an account whose address is still unconfirmed is
    /// removed with its personal organisation, freeing its username. 0 keeps
    /// them forever (the default).
    #[arg(long, env = "GRUND_UNVERIFIED_ACCOUNT_TTL", default_value_t = 0)]
    pub unverified_account_ttl: u32,

    /// The domains read from GRUND_BLOCKED_EMAIL_DOMAINS_FILE at start.
    #[arg(skip)]
    pub blocked_email_domains: HashSet<String>,
}

impl SignupGuardArgs {
    /// Reads the blocklist file, so a missing or unreadable one stops the
    /// start instead of letting sign-up through.
    pub fn validate(&mut self) -> anyhow::Result<()> {
        if let Some(path) = &self.blocked_email_domains_file {
            let text = std::fs::read_to_string(path).map_err(|error| {
                anyhow::anyhow!(
                    "GRUND_BLOCKED_EMAIL_DOMAINS_FILE {}: {error}",
                    path.display()
                )
            })?;
            self.blocked_email_domains = parse(&text).map(str::to_ascii_lowercase).collect();
        }
        Ok(())
    }
}
