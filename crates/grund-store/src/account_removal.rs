//! Accounts that may be removed with the personal organisation made with
//! them (grund-docs design/signup-protection.md §5): sign-ups still
//! unconfirmed past their time, and accounts the operator names. The events
//! that end them are recorded by the caller's unit of work.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgExecutor};
use uuid::Uuid;

/// An account and the personal organisation made with it.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Candidate {
    pub account_id: Uuid,
    pub organisation_id: Uuid,
    pub username: String,
}

/// What may be done with a named account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Remove(Candidate),
    /// Kept, and why.
    Keep(&'static str),
}

const FLAGS: &str = "SELECT a.account_id, a.organisation_id, a.username, \
     COALESCE(o.kind = 'personal' AND o.deleted_at IS NULL AND o.deletion_requested_at IS NULL, false) AS personal, \
     EXISTS (SELECT 1 FROM grund_memberships m \
       WHERE m.account_id = a.account_id AND m.organisation_id <> a.organisation_id) AS elsewhere, \
     EXISTS (SELECT 1 FROM grund_memberships m \
       WHERE m.organisation_id = a.organisation_id AND m.account_id <> a.account_id) AS shared, \
     (EXISTS (SELECT 1 FROM grund_apps r WHERE r.organisation_id = a.organisation_id) \
      OR EXISTS (SELECT 1 FROM grund_machines r WHERE r.home_organisation_id = a.organisation_id) \
      OR EXISTS (SELECT 1 FROM grund_volumes r WHERE r.organisation_id = a.organisation_id) \
      OR EXISTS (SELECT 1 FROM grund_stacks r WHERE r.organisation_id = a.organisation_id) \
      OR EXISTS (SELECT 1 FROM grund_domains r WHERE r.organisation_id = a.organisation_id) \
      OR EXISTS (SELECT 1 FROM grund_vms r WHERE r.organisation_id = a.organisation_id) \
      OR EXISTS (SELECT 1 FROM grund_runs r WHERE r.organisation_id = a.organisation_id) \
      OR EXISTS (SELECT 1 FROM grund_registry_credentials r WHERE r.organisation_id = a.organisation_id) \
      OR EXISTS (SELECT 1 FROM grund_hosted_orders r WHERE r.organisation_id = a.organisation_id) \
      OR EXISTS (SELECT 1 FROM grund_hosted_entitlements r WHERE r.organisation_id = a.organisation_id)) AS resources \
     FROM grund_accounts a \
     LEFT JOIN grund_organisations o ON o.organisation_id = a.organisation_id";

#[derive(sqlx::FromRow)]
struct Flagged {
    #[sqlx(flatten)]
    candidate: Candidate,
    personal: bool,
    elsewhere: bool,
    shared: bool,
    resources: bool,
}

impl Flagged {
    fn verdict(self) -> Verdict {
        let kept = if !self.personal {
            "its organisation is not its own personal one"
        } else if self.elsewhere {
            "it belongs to another organisation"
        } else if self.shared {
            "its organisation has other members"
        } else if self.resources {
            "its organisation has apps, machines or other resources"
        } else {
            return Verdict::Remove(self.candidate);
        };
        Verdict::Keep(kept)
    }
}

/// Up to `limit` accounts, oldest first, still unconfirmed `ttl_hours` after
/// they registered (or, for an accepted sign-up request, after it was
/// accepted), with no linked identity, that may go. A request still waiting
/// is not one of them: it expires through [`crate::signup_requests`]. With
/// `since`, only those registered at or after it.
pub async fn unconfirmed(
    executor: impl PgExecutor<'_>,
    ttl_hours: u32,
    since: Option<DateTime<Utc>>,
    limit: i64,
) -> Result<Vec<Candidate>, sqlx::Error> {
    let query = format!(
        "SELECT account_id, organisation_id, username FROM ({FLAGS} \
           WHERE a.email_verified_at IS NULL \
             AND (a.approval_requested_at IS NULL OR a.approved_at IS NOT NULL) \
             AND COALESCE(a.approved_at, a.registered_at) \
               < clock_timestamp() - make_interval(hours => $1) \
             AND ($3::timestamptz IS NULL OR a.registered_at >= $3) \
             AND NOT EXISTS (SELECT 1 FROM grund_identities i WHERE i.account_id = a.account_id) \
           ORDER BY a.registered_at, a.account_id) f \
         WHERE personal AND NOT elsewhere AND NOT shared AND NOT resources LIMIT $2"
    );
    sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(ttl_hours as i32)
        .bind(limit)
        .bind(since)
        .fetch_all(executor)
        .await
}

/// Whether the account named `username` may go, confirmed or not.
pub async fn named(executor: impl PgExecutor<'_>, username: &str) -> Result<Verdict, sqlx::Error> {
    let query = format!("{FLAGS} WHERE a.username = $1");
    let flagged: Option<Flagged> = sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(username)
        .fetch_optional(executor)
        .await?;
    Ok(flagged.map_or(Verdict::Keep("no such account"), Flagged::verdict))
}

/// Deletes the plain rows of an account that is being removed: address,
/// password, identities, email links, sessions, API tokens, preferences and
/// notifications.
pub async fn erase_plain_rows(
    connection: &mut PgConnection,
    account_id: Uuid,
) -> Result<(), sqlx::Error> {
    for table in [
        "grund_email_tokens",
        "grund_sessions",
        "grund_api_tokens",
        "grund_identities",
        "grund_account_preferences",
        "grund_notifications",
        "grund_notification_sources",
        "grund_passwords",
        "grund_account_emails",
    ] {
        let statement = format!("DELETE FROM {table} WHERE account_id = $1");
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .bind(account_id)
            .execute(&mut *connection)
            .await?;
    }
    Ok(())
}
