//! GRUND_SIGNUP_MODE: who may sign up without an invitation (grund-docs
//! design/signup-protection.md §8). It replaces GRUND_SIGNUP_ENABLED, which
//! still works: `false` is `closed` and `true` is `open`.

use clap::{Args, ValueEnum};

/// What the sign-up form does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum SignupMode {
    /// Anyone may sign up; the verification link is mailed at once.
    #[default]
    Open,
    /// A sign-up waits for an admin. Nothing is mailed to its address until
    /// an admin accepts it; then the verification link is.
    Approval,
    /// Only invitations create accounts.
    Closed,
}

impl SignupMode {
    pub fn as_str(self) -> &'static str {
        match self {
            SignupMode::Open => "open",
            SignupMode::Approval => "approval",
            SignupMode::Closed => "closed",
        }
    }
}

/// The server-wide sign-up switch. A `single` instance's sign-up form is
/// closed whatever it says: its first account comes from `grund setup-link`
/// and later ones from invitations.
#[derive(Clone, Debug, Default, Args)]
pub struct SignupArgs {
    /// Who may sign up without an invitation, in `multi` mode: `open`,
    /// `approval` (an admin accepts each sign-up before anything is mailed
    /// to it) or `closed`. Invited people never wait. Default: open, or
    /// closed when GRUND_SIGNUP_ENABLED=false.
    #[arg(long, env = "GRUND_SIGNUP_MODE", value_enum)]
    pub signup_mode: Option<SignupMode>,

    /// Deprecated, use GRUND_SIGNUP_MODE: `false` is `closed`, `true` is
    /// `open`.
    #[arg(long, env = "GRUND_SIGNUP_ENABLED", action = clap::ArgAction::Set)]
    pub signup_enabled: Option<bool>,
}

impl SignupArgs {
    /// The mode in force.
    pub fn mode(&self) -> SignupMode {
        match (self.signup_mode, self.signup_enabled) {
            (Some(mode), _) => mode,
            (None, Some(false)) => SignupMode::Closed,
            (None, _) => SignupMode::Open,
        }
    }

    /// Refuses a GRUND_SIGNUP_ENABLED that says the opposite of
    /// GRUND_SIGNUP_MODE, rather than guessing which one was meant.
    pub fn validate(&self) -> anyhow::Result<()> {
        let (Some(mode), Some(enabled)) = (self.signup_mode, self.signup_enabled) else {
            return Ok(());
        };
        anyhow::ensure!(
            enabled == (mode != SignupMode::Closed),
            "GRUND_SIGNUP_ENABLED={enabled} contradicts GRUND_SIGNUP_MODE={}; \
             remove GRUND_SIGNUP_ENABLED",
            mode.as_str()
        );
        Ok(())
    }
}

#[cfg(test)]
#[path = "mode_tests.rs"]
mod tests;
