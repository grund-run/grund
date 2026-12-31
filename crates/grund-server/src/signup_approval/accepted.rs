//! The outbox drain's half of accepting a sign-up request: it mints the
//! verification link and queues its mail. The link is minted here, not by
//! whoever accepted, because `grund account-admin accept` runs without the
//! instance's public origin.

use grund_store::{
    accounts,
    outbox::{self, Claimed},
};
use uuid::Uuid;

use crate::{
    services::{outbox::wake, verification},
    state::State,
};

/// Queues the verification mail for the accepted account named in `row`,
/// unless it is gone or waiting again, and marks `row` delivered.
pub async fn mail_link(state: &State, row: &Claimed) -> anyhow::Result<()> {
    let account_id: Option<Uuid> = row
        .payload
        .get("account_id")
        .and_then(|id| id.as_str())
        .and_then(|id| id.parse().ok());
    let mut tx = state.pool.begin().await?;
    let record = match account_id {
        Some(id) => accounts::login_record_by_id(&mut *tx, id).await?,
        None => None,
    };
    if let Some(record) = record.filter(|record| !record.awaiting_approval) {
        let recipient = verification::Recipient {
            account_id: record.account_id,
            username: &record.username,
            email: &record.email,
            normalized: &record.email_normalized,
        };
        let origin = &state.config.public_origin().serialized;
        let mail_id = Uuid::new_v5(&row.outbox_id, b"signup-accepted-mail");
        verification::queue(&mut tx, origin, &recipient, mail_id).await?;
    }
    outbox::delivered(&mut *tx, row.outbox_id).await?;
    tx.commit().await?;
    wake(state).await;
    Ok(())
}
