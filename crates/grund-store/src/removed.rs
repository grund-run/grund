//! What `AccountEvent::Removed` and `OrganisationEvent::Removed` mean for the
//! read models (grund-docs design/signup-protection.md §5). The rows stay,
//! holding the event's version, so a replay of the stream's first event
//! changes nothing; their name becomes a placeholder, so the real one is free.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use uuid::Uuid;

/// The name a removed account or organisation keeps: `removed-` and the
/// last 24 hex digits of its id, which fits the 32-character name rule.
pub fn placeholder(id: Uuid) -> String {
    format!("removed-{}", &id.simple().to_string()[8..])
}

/// Frees a removed account's username and ends any sign-up request it
/// had, at `version`.
pub async fn apply_account(
    connection: &mut PgConnection,
    account_id: Uuid,
    version: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE grund_accounts SET username = $2, approval_requested_at = NULL, \
           stream_version = $3 WHERE account_id = $1 AND stream_version < $3",
    )
    .bind(account_id)
    .bind(placeholder(account_id))
    .bind(version)
    .execute(connection)
    .await?;
    Ok(())
}

/// Ends a removed organisation and frees its slug. The caller has claimed
/// the event's version on the organisation's row already.
pub async fn apply_organisation(
    connection: &mut PgConnection,
    organisation_id: Uuid,
    removed_at: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE grund_organisations SET slug = $2, deleted_at = $3 WHERE organisation_id = $1",
    )
    .bind(organisation_id)
    .bind(placeholder(organisation_id))
    .bind(removed_at)
    .execute(&mut *connection)
    .await?;
    for statement in [
        "DELETE FROM grund_memberships WHERE organisation_id = $1",
        "DELETE FROM grund_notifications WHERE organisation_id = $1",
        "DELETE FROM grund_organisation_aliases WHERE organisation_id = $1",
    ] {
        sqlx::query(statement)
            .bind(organisation_id)
            .execute(&mut *connection)
            .await?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "removed_tests.rs"]
mod tests;
