//! `grund account-admin`: the operator's account commands, run where
//! `grund serve` runs and with its database settings, like `grund relays`
//! (grund-docs design/signup-protection.md §5). Whoever can reach the
//! instance's database is the operator; nothing here is reachable over HTTP.

pub mod prune;
pub mod requests;
pub mod verify;

use clap::{Args, Subcommand};

/// `grund account-admin`.
#[derive(Debug, Clone, Args)]
pub struct AccountAdminCommand {
    #[command(subcommand)]
    pub command: AccountAdmin,
}

/// What `grund account-admin` does.
#[derive(Debug, Clone, Subcommand)]
pub enum AccountAdmin {
    /// Remove unconfirmed or named accounts with their personal
    /// organisations. Lists them unless --apply.
    Prune(prune::PruneAccountsCommand),
    /// Confirm an account's address, as its verification link would.
    Verify(verify::VerifyAccountCommand),
    /// List the sign-ups waiting for an admin (GRUND_SIGNUP_MODE=approval).
    Requests(requests::Connection),
    /// Accept a waiting sign-up: its verification link is mailed.
    Accept(requests::DecideCommand),
    /// Reject a waiting sign-up: the account is removed and nothing is
    /// mailed.
    Reject(requests::DecideCommand),
}

/// Runs `grund account-admin`.
pub async fn run(command: AccountAdminCommand) -> anyhow::Result<()> {
    match command.command {
        AccountAdmin::Prune(command) => prune::run(command).await,
        AccountAdmin::Verify(command) => verify::run(command).await,
        AccountAdmin::Requests(connection) => requests::list(connection).await,
        AccountAdmin::Accept(command) => requests::accept(command).await,
        AccountAdmin::Reject(command) => requests::reject(command).await,
    }
}
