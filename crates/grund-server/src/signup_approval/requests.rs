//! Deciding sign-up requests (grund-docs design/signup-protection.md §8).
//! Accepting records `Approved` and queues the verification mail in one
//! unit of work; the outbox drain mints the link ([`super::accepted`]).
//! Rejecting removes the account and its personal organisation like the
//! reaper does. Built from the database and billing settings alone, so the
//! admin page and `grund account-admin` share it.

use chrono::Utc;
use grund_domain::{account::AccountCommand, removal::Removal};
use grund_store::{
    account_removal::{self, Verdict},
    outbox::{self, Kind},
    signup_requests::{self, Request},
    work::Work,
};
use uuid::Uuid;

use crate::{config::BillingArgs, services::account_removal::Remover};

/// The most requests one listing shows.
pub const PAGE: i64 = 200;

/// How a decision ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Done,
    /// No request of that name is waiting: unknown, or decided already.
    NotWaiting,
    /// Kept, and why (its organisation is in use).
    Kept(&'static str),
}

/// Sign-up requests.
pub struct Requests {
    remover: Remover,
    events: grund_store::eventing::Log,
}

impl Requests {
    pub fn new(pool: sqlx::PgPool, billing: &BillingArgs) -> Self {
        Self {
            events: grund_store::eventing::Log::new(pool.clone()),
            remover: Remover::new(pool, billing),
        }
    }

    fn pool(&self) -> &sqlx::PgPool {
        self.remover.pool()
    }

    /// The waiting requests, oldest first.
    pub async fn waiting(&self) -> anyhow::Result<Vec<Request>> {
        Ok(signup_requests::waiting(self.pool(), PAGE).await?)
    }

    /// Accepts the request of `username`; `by` is the admin's account, none
    /// for the operator's command.
    pub async fn accept(&self, username: &str, by: Option<Uuid>) -> anyhow::Result<Decision> {
        let Some(request) = signup_requests::named(self.pool(), username).await? else {
            return Ok(Decision::NotWaiting);
        };
        let account_id = request.account_id;
        let mut work = Work::begin(&self.events, Uuid::now_v7(), "signup-accept").await?;
        let approve = AccountCommand::Approve { by, at: Utc::now() };
        if work.account(account_id, approve).await?.is_empty() {
            return Ok(Decision::NotWaiting);
        }
        let payload = serde_json::json!({ "account_id": account_id });
        let id = Uuid::now_v7();
        outbox::enqueue(
            work.sql(),
            id,
            Kind::SignupAccepted,
            &request.email,
            &payload,
        )
        .await?;
        work.commit().await?;
        tracing::info!(%account_id, username, approved_by = ?by, "sign-up request accepted");
        Ok(Decision::Done)
    }

    /// Rejects the request of `username`: the account and its personal
    /// organisation are removed and the username is free again.
    pub async fn reject(&self, username: &str) -> anyhow::Result<Decision> {
        if signup_requests::named(self.pool(), username)
            .await?
            .is_none()
        {
            return Ok(Decision::NotWaiting);
        }
        let candidate = match account_removal::named(self.pool(), username).await? {
            Verdict::Remove(candidate) => candidate,
            Verdict::Keep(why) => return Ok(Decision::Kept(why)),
        };
        if !self.remover.remove(&candidate, Removal::Rejected).await? {
            return Ok(Decision::NotWaiting);
        }
        Ok(Decision::Done)
    }
}
