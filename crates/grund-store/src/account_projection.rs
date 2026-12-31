//! What an account event means for `grund_accounts`: the single definition
//! the write path and the catch-up runner share (see [`crate::projections`]).

use chrono::{DateTime, Utc};
use grund_domain::account::AccountEvent;
use sqlx::PgConnection;
use uuid::Uuid;

/// Applies one account event at `version` to `grund_accounts`.
pub async fn apply_account(
    account_id: Uuid,
    version: i64,
    event: &AccountEvent,
    connection: &mut PgConnection,
) -> Result<(), sqlx::Error> {
    match event {
        AccountEvent::Registered {
            username,
            organisation_id,
            registered_at,
            ..
        } => {
            let row = (username.as_str(), *organisation_id, *registered_at);
            registered(connection, account_id, version, row).await
        }
        AccountEvent::EmailVerified { verified_at, .. } => {
            verified(connection, account_id, version, *verified_at).await
        }
        AccountEvent::Removed { .. } => {
            crate::removed::apply_account(connection, account_id, version).await
        }
        AccountEvent::ApprovalRequested { requested_at } => {
            crate::signup_requests::apply_requested(connection, account_id, version, *requested_at)
                .await
        }
        AccountEvent::Approved {
            approved_by,
            approved_at,
        } => {
            let approval = (*approved_by, *approved_at);
            crate::signup_requests::apply_approved(connection, account_id, version, approval).await
        }
        AccountEvent::PasswordChanged { .. } | AccountEvent::IdentityLinked { .. } => {
            sqlx::query(
                "UPDATE grund_accounts SET stream_version = $2 WHERE account_id = $1 AND stream_version < $2",
            )
            .bind(account_id)
            .bind(version)
            .execute(&mut *connection)
            .await
            .map(drop)
        }
    }
}

async fn registered(
    connection: &mut PgConnection,
    account_id: Uuid,
    version: i64,
    (username, organisation_id, registered_at): (&str, Uuid, DateTime<Utc>),
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO grund_accounts \
           (account_id, username, organisation_id, registered_at, stream_version) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (account_id) DO UPDATE SET \
           username = EXCLUDED.username, organisation_id = EXCLUDED.organisation_id, \
           registered_at = EXCLUDED.registered_at, stream_version = EXCLUDED.stream_version \
         WHERE grund_accounts.stream_version < EXCLUDED.stream_version",
    )
    .bind(account_id)
    .bind(username)
    .bind(organisation_id)
    .bind(registered_at)
    .bind(version)
    .execute(&mut *connection)
    .await
    .map(drop)
}

async fn verified(
    connection: &mut PgConnection,
    account_id: Uuid,
    version: i64,
    verified_at: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let changed = sqlx::query(
        "UPDATE grund_accounts SET email_verified_at = $2, stream_version = $3 \
         WHERE account_id = $1 AND stream_version < $3",
    )
    .bind(account_id)
    .bind(verified_at)
    .bind(version)
    .execute(&mut *connection)
    .await?
    .rows_affected();
    if changed == 0 {
        return Ok(());
    }
    let invitations =
        crate::notifications::pending_for_account(&mut *connection, account_id).await?;
    for invitation in invitations {
        crate::notifications::emit_invitation(
            connection,
            invitation.invitation_id,
            invitation.organisation_id,
            &invitation.slug,
        )
        .await?;
    }
    Ok(())
}
