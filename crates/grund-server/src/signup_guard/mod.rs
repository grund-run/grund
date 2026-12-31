//! Sign-up protection (grund-docs design/signup-protection.md): the form's
//! honeypot and minimum fill time, server-wide daily caps with an operator
//! alert, a per-address sign-up mail cooldown, a mail-domain blocklist, and
//! removal of accounts that never confirmed their address. All of it is
//! server-wide configuration ([`config::SignupGuardArgs`]).

pub mod admission;
pub mod alert;
pub mod blocklist;
pub mod caps;
pub mod config;
pub mod form;
pub mod host;
pub mod reaper;
mod state_host;
