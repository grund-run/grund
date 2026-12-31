//! `grund account-admin prune`: removes accounts now, with their personal
//! organisations (grund-docs design/signup-protection.md §5). Without `--apply`
//! it only lists what it would remove and what it keeps, and why.
//!
//! - `--unconfirmed-older-than HOURS`: sign-ups still unconfirmed that long
//!   after registering, as the reaper removes them.
//! - `--account USERNAME` (repeatable, or comma-separated): these accounts,
//!   confirmed or not.
//!
//! Either way an account is kept when it belongs to another organisation,
//! or its own has other members or anything in it.

use clap::Args;
use grund_domain::removal::Removal;
use grund_store::account_removal::{self, Candidate, Verdict};

use crate::{
    config::{BillingArgs, DatabaseArgs},
    services::account_removal::Remover,
};

/// `grund account-admin prune`.
#[derive(Debug, Clone, Args)]
pub struct PruneAccountsCommand {
    #[command(flatten)]
    pub database: DatabaseArgs,

    #[command(flatten)]
    pub billing: BillingArgs,

    /// Remove sign-ups still unconfirmed this many hours after registering.
    #[arg(long, value_name = "HOURS")]
    pub unconfirmed_older_than: Option<u32>,

    /// Remove this account, by username, confirmed or not.
    #[arg(long = "account", value_name = "USERNAME", value_delimiter = ',')]
    pub accounts: Vec<String>,

    /// Remove them. Without it nothing changes: the plan is only listed.
    #[arg(long)]
    pub apply: bool,
}

/// One line of the plan: an account, and what happens to it.
pub struct Line {
    pub username: String,
    pub outcome: Result<(Candidate, Removal), &'static str>,
}

/// What `command` would do, in the order it would do it.
pub async fn plan(
    pool: &sqlx::PgPool,
    command: &PruneAccountsCommand,
) -> anyhow::Result<Vec<Line>> {
    let mut lines = Vec::new();
    for username in &command.accounts {
        let outcome = match account_removal::named(pool, username.trim()).await? {
            Verdict::Remove(candidate) => Ok((candidate, Removal::Operator)),
            Verdict::Keep(why) => Err(why),
        };
        lines.push(Line {
            username: username.trim().to_string(),
            outcome,
        });
    }
    if let Some(hours) = command.unconfirmed_older_than {
        for candidate in account_removal::unconfirmed(pool, hours, None, i64::MAX).await? {
            let named = |line: &Line| line.outcome.as_ref().is_ok_and(|(c, _)| c == &candidate);
            if !lines.iter().any(named) {
                let username = candidate.username.clone();
                lines.push(Line {
                    username,
                    outcome: Ok((candidate, Removal::Unconfirmed)),
                });
            }
        }
    }
    Ok(lines)
}

fn describe(line: &Line) -> String {
    match &line.outcome {
        Ok((_, Removal::Unconfirmed)) => format!("remove  {}  unconfirmed", line.username),
        Ok((_, Removal::Operator)) => format!("remove  {}  named", line.username),
        Err(why) => format!("keep    {}  {why}", line.username),
    }
}

/// Runs `grund account-admin prune`.
pub async fn run(command: PruneAccountsCommand) -> anyhow::Result<()> {
    anyhow::ensure!(
        command.unconfirmed_older_than.is_some() || !command.accounts.is_empty(),
        "name --unconfirmed-older-than HOURS, --account USERNAME, or both"
    );
    anyhow::ensure!(
        !command.billing.enabled() || command.billing.billing_epoch.is_some(),
        "GRUND_BILLING_EPOCH is required with configured billing"
    );
    let remover = Remover::new(
        crate::db::connect(&command.database).await?,
        &command.billing,
    );
    let lines = plan(remover.pool(), &command).await?;
    lines.iter().for_each(|line| println!("{}", describe(line)));
    let planned = lines.iter().filter(|line| line.outcome.is_ok()).count();
    if !command.apply {
        println!(
            "{planned} to remove, {} kept. Nothing changed: add --apply to remove them.",
            lines.len() - planned
        );
        return Ok(());
    }
    let mut removed = 0;
    for (candidate, reason) in lines.iter().filter_map(|line| line.outcome.as_ref().ok()) {
        if remover.remove(candidate, *reason).await? {
            removed += 1;
        } else {
            println!(
                "skipped {}: it changed since it was listed",
                candidate.username
            );
        }
    }
    println!("{removed} removed, {} kept.", lines.len() - removed);
    Ok(())
}
