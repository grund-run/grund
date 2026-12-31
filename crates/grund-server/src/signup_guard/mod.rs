//! Sign-up protection (grund-docs design/signup-protection.md), starting
//! with the form's honeypot and minimum fill time. All of it is
//! server-wide configuration ([`config::SignupGuardArgs`]).

pub mod config;
pub mod form;
