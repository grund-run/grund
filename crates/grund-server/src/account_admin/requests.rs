//! `requests list` and `requests accept EMAIL` manage the allowlist. The
//! original username commands still handle accounts awaiting review.

use clap::{Args, Subcommand};
use grund_config::names::EmailAddress;
use grund_store::signup_requests;

use crate::{
    config::{BillingArgs, DatabaseArgs},
    signup_approval::requests::{Decision, Requests},
};

/// The database and billing settings of `grund serve`.
#[derive(Debug, Clone, Args)]
pub struct Connection {
    #[command(flatten)]
    pub database: DatabaseArgs,

    #[command(flatten)]
    pub billing: BillingArgs,
}

/// `grund account-admin accept` and `reject`.
#[derive(Debug, Clone, Args)]
pub struct DecideCommand {
    #[command(flatten)]
    pub connection: Connection,

    /// The account whose sign-up request to decide.
    #[arg(value_name = "USERNAME")]
    pub username: String,
}

async fn open(connection: &Connection) -> anyhow::Result<Requests> {
    anyhow::ensure!(
        !connection.billing.enabled() || connection.billing.billing_epoch.is_some(),
        "GRUND_BILLING_EPOCH is required with configured billing"
    );
    let pool = crate::db::connect(&connection.database).await?;
    Ok(Requests::new(pool, &connection.billing))
}

#[derive(Debug, Clone, Args)]
pub struct Review {
    #[command(flatten)]
    connection: Connection,
    #[command(subcommand)]
    action: Option<Action>,
}

#[derive(Debug, Clone, Subcommand)]
enum Action {
    #[command(about = "List pending email requests, one address per line.")]
    List,
    #[command(about = "Allow a requested address to sign up. No mail is sent.")]
    Accept { email: String },
}

/// Without a subcommand, also show legacy accounts awaiting review.
pub async fn review(command: Review) -> anyhow::Result<()> {
    let pool = crate::db::connect(&command.connection.database).await?;
    if let Some(Action::Accept { email }) = &command.action {
        let address = EmailAddress::parse(email)?;
        anyhow::ensure!(
            signup_requests::accept(&pool, address.normalized()).await?,
            "no signup request for that address"
        );
        println!("Signup request accepted. No email was sent.");
        return Ok(());
    }
    let pending = signup_requests::pending(&pool).await?;
    for email in &pending {
        println!("{email}");
    }
    if command.action.is_some() {
        return Ok(());
    }
    let waiting = Requests::new(pool, &command.connection.billing)
        .waiting()
        .await?;
    for request in &waiting {
        let method = if request.social { "social" } else { "password" };
        let asked = request.requested_at.format("%Y-%m-%d %H:%M UTC");
        println!("{}  {}  {method}  {asked}", request.username, request.email);
    }
    println!("{} waiting.", waiting.len() + pending.len());
    Ok(())
}

/// Runs `grund account-admin accept`.
pub async fn accept(command: DecideCommand) -> anyhow::Result<()> {
    let username = command.username.trim();
    let decision = open(&command.connection)
        .await?
        .accept(username, None)
        .await?;
    report(
        username,
        decision,
        "accepted; the verification mail goes out with the server's next outbox poll",
    )
}

/// Runs `grund account-admin reject`.
pub async fn reject(command: DecideCommand) -> anyhow::Result<()> {
    let username = command.username.trim();
    let decision = open(&command.connection).await?.reject(username).await?;
    report(
        username,
        decision,
        "rejected and removed; the username is free",
    )
}

fn report(username: &str, decision: Decision, done: &str) -> anyhow::Result<()> {
    match decision {
        Decision::Done => {
            println!("{username} {done}");
            Ok(())
        }
        Decision::NotWaiting => anyhow::bail!("no sign-up request from {username} is waiting"),
        Decision::Kept(why) => anyhow::bail!("{username} kept: {why}"),
    }
}
