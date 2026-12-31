//! Sign-up requests (grund-docs design/signup-protection.md §8): accounts
//! that asked while sign-up waits for an admin, as `grund_accounts` records
//! them. A request is waiting from `ApprovalRequested` until `Approved`, or
//! until `Removed` (rejected or expired) clears it.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgExecutor};
use uuid::Uuid;

use crate::account_removal::Candidate;

/// A waiting request, as the admins' list shows it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Request {
    pub account_id: Uuid,
    pub username: String,
    pub email: String,
    pub requested_at: DateTime<Utc>,
    /// Signed up through a social provider rather than with a password.
    pub social: bool,
}

const WAITING: &str = "a.approval_requested_at IS NOT NULL AND a.approved_at IS NULL";

/// Records that the account asked, at `version`.
pub async fn apply_requested(
    connection: &mut PgConnection,
    account_id: Uuid,
    version: i64,
    requested_at: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE grund_accounts SET approval_requested_at = $2, stream_version = $3 \
         WHERE account_id = $1 AND stream_version < $3",
    )
    .bind(account_id)
    .bind(requested_at)
    .bind(version)
    .execute(connection)
    .await
    .map(drop)
}

/// Records who accepted the request and when, at `version`.
pub async fn apply_approved(
    connection: &mut PgConnection,
    account_id: Uuid,
    version: i64,
    (approved_by, approved_at): (Option<Uuid>, DateTime<Utc>),
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE grund_accounts SET approved_at = $2, approved_by = $3, stream_version = $4 \
         WHERE account_id = $1 AND stream_version < $4",
    )
    .bind(account_id)
    .bind(approved_at)
    .bind(approved_by)
    .bind(version)
    .execute(connection)
    .await
    .map(drop)
}

fn select(filter: &str) -> String {
    format!(
        "SELECT a.account_id, a.username, e.email, a.approval_requested_at AS requested_at, \
           EXISTS (SELECT 1 FROM grund_identities i WHERE i.account_id = a.account_id) AS social \
         FROM grund_accounts a JOIN grund_account_emails e ON e.account_id = a.account_id \
         WHERE {WAITING} {filter}"
    )
}

/// Up to `limit` waiting requests, oldest first.
pub async fn waiting(
    executor: impl PgExecutor<'_>,
    limit: i64,
) -> Result<Vec<Request>, sqlx::Error> {
    let query = select("ORDER BY a.approval_requested_at, a.account_id LIMIT $1");
    sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(limit)
        .fetch_all(executor)
        .await
}

/// The waiting request of the account named `username`, if it has one.
pub async fn named(
    executor: impl PgExecutor<'_>,
    username: &str,
) -> Result<Option<Request>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(select("AND a.username = $1")))
        .bind(username)
        .fetch_optional(executor)
        .await
}

/// Whether this account is waiting for an admin.
pub async fn is_waiting(
    executor: impl PgExecutor<'_>,
    account_id: Uuid,
) -> Result<bool, sqlx::Error> {
    let query = format!(
        "SELECT EXISTS (SELECT 1 FROM grund_accounts a WHERE a.account_id = $1 AND {WAITING})"
    );
    sqlx::query_scalar(sqlx::AssertSqlSafe(query))
        .bind(account_id)
        .fetch_one(executor)
        .await
}

/// Up to `limit` requests, oldest first, that no admin decided on within
/// `ttl_hours`.
pub async fn expired(
    executor: impl PgExecutor<'_>,
    ttl_hours: u32,
    limit: i64,
) -> Result<Vec<Candidate>, sqlx::Error> {
    let query = format!(
        "SELECT a.account_id, a.organisation_id, a.username FROM grund_accounts a \
         WHERE {WAITING} \
           AND a.approval_requested_at < clock_timestamp() - make_interval(hours => $1) \
         ORDER BY a.approval_requested_at, a.account_id LIMIT $2"
    );
    sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(ttl_hours as i32)
        .bind(limit)
        .fetch_all(executor)
        .await
}

/// Whether an organisation invited this address and the invitation is still
/// open: a sign-up from it does not wait for an admin.
pub async fn invited(
    executor: impl PgExecutor<'_>,
    email_normalized: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM grund_invitations i \
           JOIN grund_organisations o ON o.organisation_id = i.organisation_id \
           WHERE i.email_normalized = $1 AND o.deleted_at IS NULL \
             AND i.accepted_at IS NULL AND i.withdrawn_at IS NULL \
             AND i.expires_at > clock_timestamp())",
    )
    .bind(email_normalized)
    .fetch_one(executor)
    .await
}
