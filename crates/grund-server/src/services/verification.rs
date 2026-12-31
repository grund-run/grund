//! Queuing a verification mail: a fresh single-use link in the outbox, in
//! the caller's transaction. Sign-up, signing in unconfirmed, and an
//! admin's acceptance of a sign-up request share it.

use std::time::Duration;

use grund_store::{
    outbox::{self, Kind},
    tokens::{self, Purpose},
};
use uuid::Uuid;

use crate::crypto;

/// How long an email-verification link is valid.
pub const VERIFY_LINK_TTL: Duration = Duration::from_secs(24 * 3600);

/// Who the link is for.
pub struct Recipient<'a> {
    pub account_id: Uuid,
    pub username: &'a str,
    pub email: &'a str,
    pub normalized: &'a str,
}

/// Issues a link for `recipient` and queues its mail as outbox row
/// `mail_id`. `origin` is the instance's public origin.
pub async fn queue(
    connection: &mut sqlx::PgConnection,
    origin: &str,
    recipient: &Recipient<'_>,
    mail_id: Uuid,
) -> Result<(), sqlx::Error> {
    let token = crypto::random_token();
    tokens::issue(
        connection,
        &crypto::digest(&token),
        Purpose::VerifyEmail,
        recipient.account_id,
        recipient.normalized,
        VERIFY_LINK_TTL,
    )
    .await?;
    let link = format!("{origin}/verify?token={token}");
    let payload = serde_json::json!({ "username": recipient.username, "link": link });
    outbox::enqueue(
        connection,
        mail_id,
        Kind::VerifyEmailMail,
        recipient.email,
        &payload,
    )
    .await
}
