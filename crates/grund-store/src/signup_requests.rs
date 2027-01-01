//! Manual admission by normalized email. Earlier releases created accounts
//! before review; those requests remain separate and are decided by username.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgExecutor, PgPool};
use uuid::Uuid;

use crate::account_removal::Candidate;

/// Record the first request only. A repeat cannot reset an approval or its date.
pub async fn request(pool: &PgPool, email: &str) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "INSERT INTO grund_signup_requests (email_normalized) SELECT $1 \
         WHERE NOT EXISTS (SELECT FROM grund_account_emails WHERE email_normalized = $1) \
         ON CONFLICT (email_normalized) DO NOTHING",
    )
    .bind(email)
    .execute(pool)
    .await
    .map(|result| result.rows_affected() == 1)
}

/// `None` for an unknown address, `Some(false)` while awaiting a decision.
pub async fn approval(pool: &PgPool, email: &str) -> Result<Option<bool>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT accepted_at IS NOT NULL FROM grund_signup_requests WHERE email_normalized=$1",
    )
    .bind(email)
    .fetch_optional(pool)
    .await
}

/// Addresses the operator has not yet accepted.
pub async fn pending(pool: &PgPool) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT email_normalized FROM grund_signup_requests WHERE accepted_at IS NULL \
         ORDER BY email_normalized",
    )
    .fetch_all(pool)
    .await
}

/// Accept an existing request. Concurrent and repeated acceptance preserve the first decision.
pub async fn accept(pool: &PgPool, email: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "WITH changed AS (UPDATE grund_signup_requests SET accepted_at=clock_timestamp() \
          WHERE email_normalized=$1 AND accepted_at IS NULL RETURNING 1) \
         SELECT EXISTS (SELECT FROM changed) OR EXISTS \
          (SELECT FROM grund_signup_requests WHERE email_normalized=$1)",
    )
    .bind(email)
    .fetch_one(pool)
    .await
}

/// The admin page identifies a request by an opaque id, never an address in a URL.
#[derive(sqlx::FromRow)]
pub struct AddressRequest {
    pub request_id: Uuid,
    pub email_normalized: String,
    pub requested_at: DateTime<Utc>,
}

pub async fn addresses(
    pool: &PgPool,
    limit: i64,
) -> Result<Vec<AddressRequest>, sqlx::Error> {
    sqlx::query_as(
        "SELECT request_id, email_normalized, requested_at FROM grund_signup_requests \
         WHERE accepted_at IS NULL ORDER BY requested_at, request_id LIMIT $1",
    )
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// Only the first decision on this particular request takes effect. Dismissing
/// it does not prevent the address from making a fresh request later.
pub async fn decide_address(
    pool: &PgPool,
    id: Uuid,
    accept_by: Option<Uuid>,
) -> Result<bool, sqlx::Error> {
    let query = match accept_by {
        Some(admin) => sqlx::query(
            "UPDATE grund_signup_requests SET accepted_at = clock_timestamp(), accepted_by = $2 \
             WHERE request_id = $1 AND accepted_at IS NULL",
        )
        .bind(id)
        .bind(admin),
        None => sqlx::query(
            "DELETE FROM grund_signup_requests WHERE request_id = $1 AND accepted_at IS NULL",
        )
        .bind(id),
    };
    Ok(query.execute(pool).await?.rows_affected() == 1)
}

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
