//! `grund account-admin requests | accept USERNAME | reject USERNAME`: the
//! sign-ups waiting for an admin (grund-docs design/signup-protection.md
//! §8), for the operator where `grund serve` runs. Accepting queues the
//! verification mail; the running server's outbox drain sends it on its
//! next poll. Rejecting removes the account and its personal organisation.

use clap::Args;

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

/// Runs `grund account-admin requests`.
pub async fn list(connection: Connection) -> anyhow::Result<()> {
    let waiting = open(&connection).await?.waiting().await?;
    for request in &waiting {
        let method = if request.social { "social" } else { "password" };
        let asked = request.requested_at.format("%Y-%m-%d %H:%M UTC");
        println!("{}  {}  {method}  {asked}", request.username, request.email);
    }
    println!("{} waiting.", waiting.len());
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
