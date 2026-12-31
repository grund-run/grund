use chrono::Utc;
use grund_domain::account::{AccountCommand, RegistrationMethod};
use grund_store::{
    accounts::{self, Lookup},
    outbox::{self, Kind},
    work::{Work, WorkError},
};
use uuid::Uuid;

use crate::{
    services::{
        accounts::{Accounts, RequestMeta},
        organisations,
        outbox::wake,
        signup::NewAccount,
        verification,
    },
    signup_approval::alert,
    signup_guard::admission,
};

impl Accounts {
    pub(super) async fn create(
        &self,
        new: &NewAccount<'_>,
        meta: &RequestMeta,
    ) -> Result<(), WorkError> {
        let (username, email) = (new.username, new.email);
        let account_id = Uuid::now_v7();
        let organisation_id = new.home.organisation_id().unwrap_or_else(Uuid::now_v7);
        let now = Utc::now();
        let mail_allowed = !new.waits && self.admit_signup_mail(email.normalized()).await?;
        let mut work = Work::begin(&self.state.events, meta.request_id, "signup").await?;
        let method = RegistrationMethod::Password;
        let username_owned = username.clone();
        let register = AccountCommand::Register {
            username: username_owned,
            organisation_id,
            method,
            at: now,
        };
        work.account(account_id, register).await?;
        if new.waits {
            work.account(account_id, AccountCommand::RequestApproval { at: now })
                .await?;
        }
        organisations::create_home(&self.state, &mut work, new.home, account_id, username, now)
            .await?;
        accounts::insert_email(work.sql(), account_id, email.as_str(), email.normalized()).await?;
        accounts::set_password(work.sql(), account_id, new.phc).await?;
        if mail_allowed {
            let recipient = verification::Recipient {
                account_id,
                username: username.as_str(),
                email: email.as_str(),
                normalized: email.normalized(),
            };
            self.queue_verification(work.sql(), &recipient).await?;
        }
        work.commit().await?;
        if new.waits {
            tracing::info!(%account_id, "account created; its sign-up waits for an admin");
            alert::requested(&self.state, username.as_str()).await;
        } else {
            tracing::info!(%account_id, "account created");
        }
        wake(&self.state).await;
        Ok(())
    }

    async fn admit_signup_mail(&self, normalized: &str) -> Result<bool, WorkError> {
        Ok(self.limits.admit_mail_to(normalized).await?
            && admission::admit_signup_mail(&self.state, normalized).await?)
    }

    pub(super) async fn queue_verification(
        &self,
        connection: &mut sqlx::PgConnection,
        recipient: &verification::Recipient<'_>,
    ) -> Result<(), sqlx::Error> {
        let origin = &self.state.config.public_origin().serialized;
        verification::queue(connection, origin, recipient, Uuid::now_v7()).await
    }

    pub(super) async fn note_if_existing(
        &self,
        email: &grund_config::names::EmailAddress,
    ) -> anyhow::Result<bool> {
        let lookup = Lookup::Email(email.normalized());
        let Some(existing) = accounts::login_record(&self.state.pool, lookup).await? else {
            return Ok(false);
        };
        if existing.awaiting_approval || !self.admit_signup_mail(email.normalized()).await? {
            return Ok(true);
        }
        let origin = &self.state.config.public_origin().serialized;
        let payload = serde_json::json!({ "login_link": format!("{origin}/login"), "reset_link": format!("{origin}/reset") });
        let mut tx = self.state.pool.begin().await?;
        let id = Uuid::now_v7();
        outbox::enqueue(
            &mut tx,
            id,
            Kind::SignupExistingMail,
            email.as_str(),
            &payload,
        )
        .await?;
        tx.commit().await?;
        wake(&self.state).await;
        Ok(true)
    }
}
