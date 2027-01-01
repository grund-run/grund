//! Removing an account with the personal organisation made with it, in one
//! unit of work: both `Removed` events, the plain rows, and the billing
//! service's ORGANISATION_CHANGE_DELETED when billing is on (grund-docs
//! design/signup-protection.md §5). The reaper and `grund prune-accounts`
//! share it.

use chrono::Utc;
use grund_domain::{account::AccountCommand, organisation::OrganisationCommand, removal::Removal};
use grund_store::{
    account_removal::{self, Candidate},
    work::Work,
};
use uuid::Uuid;

use crate::{config::BillingArgs, services::billing};

/// Removes accounts. Built from the database and the billing settings
/// alone, so it runs inside `grund serve` and in a one-off command.
pub struct Remover {
    pool: sqlx::PgPool,
    events: grund_store::eventing::Log,
    billing_epoch: Option<Uuid>,
}

impl Remover {
    pub fn new(pool: sqlx::PgPool, billing: &BillingArgs) -> Self {
        Self {
            events: grund_store::eventing::Log::new(pool.clone()),
            pool,
            billing_epoch: billing.billing_epoch.filter(|_| billing.enabled()),
        }
    }

    /// The database it removes from.
    pub fn pool(&self) -> &sqlx::PgPool {
        &self.pool
    }

    /// Removes `candidate` and its organisation. `false`, with nothing
    /// changed, when either stopped qualifying since it was found.
    pub async fn remove(&self, candidate: &Candidate, reason: Removal) -> anyhow::Result<bool> {
        let mut work = Work::begin(&self.events, Uuid::now_v7(), "account-removal").await?;
        let (owner, organisation, at) =
            (candidate.account_id, candidate.organisation_id, Utc::now());
        if work
            .account(owner, AccountCommand::Remove { reason, at })
            .await?
            .is_empty()
        {
            return Ok(false);
        }
        let command = OrganisationCommand::Remove { owner, at };
        if work.organisation(organisation, command).await?.is_empty() {
            return Ok(false);
        }
        account_removal::erase_plain_rows(work.sql(), owner).await?;
        if let Some(epoch) = self.billing_epoch {
            let event_id = Uuid::new_v5(&epoch, Uuid::now_v7().as_bytes());
            let (slug, deleted) = (&candidate.username, billing::Change::Deleted);
            billing::enqueue_change(work.sql(), epoch, event_id, organisation, slug, deleted, at)
                .await?;
        }
        work.commit().await?;
        let username = &candidate.username;
        tracing::info!(account_id = %owner, username, ?reason, "account removed; its username is free");
        Ok(true)
    }
}
