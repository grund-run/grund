//! `grund account-admin verify USERNAME`: confirms an account's address on
//! the operator's word. It records the same `EmailVerified` event its
//! verification link would, so the account counts as confirmed everywhere,
//! including to the removal of unconfirmed sign-ups.

use chrono::Utc;
use clap::Args;
use grund_domain::account::AccountCommand;
use grund_store::{
    accounts::{self, Lookup},
    work::Work,
};
use uuid::Uuid;

use crate::{config::DatabaseArgs, crypto};

/// `grund account-admin verify`.
#[derive(Debug, Clone, Args)]
pub struct VerifyAccountCommand {
    #[command(flatten)]
    pub database: DatabaseArgs,

    /// The account whose address to confirm.
    #[arg(value_name = "USERNAME")]
    pub username: String,
}

/// Runs `grund account-admin verify`.
pub async fn run(command: VerifyAccountCommand) -> anyhow::Result<()> {
    let pool = crate::db::connect(&command.database).await?;
    let username = command.username.trim();
    let record = accounts::login_record(&pool, Lookup::Username(username))
        .await?
        .ok_or_else(|| anyhow::anyhow!("no account is named {username}"))?;
    if record.email_verified {
        println!("{username} is confirmed already");
        return Ok(());
    }
    let events = grund_store::eventing::Log::new(pool.clone());
    let mut work = Work::begin(&events, Uuid::now_v7(), "operator-verify").await?;
    let email_digest = crypto::email_digest(&record.email_normalized);
    let verify = AccountCommand::VerifyEmail {
        email_digest,
        at: Utc::now(),
    };
    work.account(record.account_id, verify).await?;
    work.commit().await?;
    tracing::info!(account_id = %record.account_id, username, "address confirmed by the operator");
    println!("{username} is confirmed");
    Ok(())
}
