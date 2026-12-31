//! Telling the operator organisation's members that a sign-up waits: one
//! notification an hour at most, naming the first request of that hour.
//! The list on the admin page holds the rest.

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::{signup_guard::alert::operator, state::State};

const KIND: &str = "operator.signup_requested";

/// Where admins decide.
pub const PAGE: &str = "/settings/signup-requests";

/// The notification's source: one per UTC hour, so later requests that
/// hour are deduplicated.
pub fn source_id(at: DateTime<Utc>) -> Uuid {
    let hour = at.format("%Y-%m-%dT%H").to_string();
    Uuid::new_v5(
        &Uuid::NAMESPACE_OID,
        format!("grund.signup-request.{hour}").as_bytes(),
    )
}

/// Notifies. Never fails: a lost alert must not fail the sign-up.
pub async fn requested(state: &State, username: &str) {
    if let Err(error) = notify(state, username).await {
        tracing::warn!(error = %error, "could not notify the operator of a sign-up request");
    }
}

async fn notify(state: &State, username: &str) -> anyhow::Result<()> {
    let Some(organisation_id) = operator(state).await? else {
        tracing::warn!("a sign-up waits for approval, but no operator organisation can decide it");
        return Ok(());
    };
    let now = Utc::now();
    let mut tx = state.pool.begin().await?;
    grund_store::notifications::emit_operator(
        &mut tx,
        organisation_id,
        KIND,
        source_id(now),
        username,
        PAGE,
        now,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
