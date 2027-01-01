//! Sign-up with the form: the checks, the account and its home
//! organisation, and what is mailed. In approval mode, check the address
//! before considering a username or password, including on direct posts.

use grund_config::names::{self, EmailAddress, Username};
use grund_store::{signup_requests, work::WorkError};

use crate::{
    services::{
        accounts::{
            Accounts, FieldErrors, RequestMeta, SignupForm, SignupOutcome, TAKEN, sentence,
        },
        organisations::{self, Home},
    },
    signup_approval::{alert, gate, mode::SignupMode},
    signup_guard::admission,
};

/// What a sign-up creates.
pub struct NewAccount<'a> {
    pub username: &'a Username,
    pub email: &'a EmailAddress,
    pub phc: &'a str,
    pub home: Home,
}

impl Accounts {
    /// Creates an account, its home organisation and a verification link,
    /// or a sign-up request when sign-up waits for an admin. In `multi`
    /// mode the operator first claims `admin` using a setup link, then
    /// ordinary sign-up creates personal organisations. In `single` mode
    /// later accounts join only through invitations.
    pub async fn sign_up(
        &self,
        form: SignupForm,
        meta: &RequestMeta,
    ) -> anyhow::Result<SignupOutcome> {
        let home = match self.home().await? {
            Ok(home) => home,
            Err(closed) => return Ok(closed),
        };
        if !self.limits.admit_mail_address(&meta.address).await? {
            return Ok(SignupOutcome::RateLimited);
        }
        let mut errors = FieldErrors::default();
        let email = EmailAddress::parse(&form.email)
            .map_err(|e| errors.email = Some(sentence(e)))
            .ok();
        if self.state.config.signup.mode() == SignupMode::Approval {
            let Some(address) = email.as_ref() else {
                return Ok(SignupOutcome::Invalid(errors));
            };
            if let Some(outcome) = self.review(address, &form).await? {
                return Ok(outcome);
            }
        }
        let (username, email) = match self.check_form(&form, email, errors).await? {
            Ok(checked) => checked,
            Err(errors) => return Ok(SignupOutcome::Invalid(errors)),
        };
        if let Some(refusal) = admission::screen(&self.state, &email).await? {
            return Ok(SignupOutcome::Refused(refusal));
        }
        let phc = self.passwords.hash(&form.password).await?;
        let sent = SignupOutcome::Sent {
            email: email.as_str().to_string(),
        };
        if self.note_if_existing(&email).await? {
            return Ok(sent);
        }
        let (username, email, phc) = (&username, &email, &phc);
        let new = NewAccount {
            username,
            email,
            phc,
            home,
        };
        let created = self.create(&new, meta).await;
        self.answer(created, email, sent).await
    }

    async fn review(
        &self,
        email: &EmailAddress,
        form: &SignupForm,
    ) -> anyhow::Result<Option<SignupOutcome>> {
        let address = email.normalized();
        match gate::access(&self.state, address).await? {
            gate::Access::Unknown => {
                if let Some(refusal) = admission::screen(&self.state, email).await? {
                    return Ok(Some(SignupOutcome::Refused(refusal)));
                }
                if signup_requests::request(&self.state.pool, address).await? {
                    alert::requested(&self.state).await;
                }
                Ok(Some(SignupOutcome::Requested))
            }
            gate::Access::Pending => Ok(Some(SignupOutcome::Requested)),
            gate::Access::Allowed if form.username.is_empty() && form.password.is_empty() => {
                Ok(Some(SignupOutcome::Continue))
            }
            gate::Access::Allowed => Ok(None),
        }
    }

    async fn answer(
        &self,
        created: Result<(), WorkError>,
        email: &EmailAddress,
        sent: SignupOutcome,
    ) -> anyhow::Result<SignupOutcome> {
        let Err(error) = created else {
            return Ok(sent);
        };
        match error.unique_violation().as_deref() {
            Some("grund_accounts_username_idx" | "grund_organisations_slug_idx") => {
                Ok(SignupOutcome::Invalid(FieldErrors {
                    username: Some(TAKEN.into()),
                    ..Default::default()
                }))
            }
            Some("grund_account_emails_normalized_idx") => {
                self.note_if_existing(email).await?;
                Ok(sent)
            }
            _ => Err(error.into()),
        }
    }

    async fn home(&self) -> anyhow::Result<Result<Home, SignupOutcome>> {
        if self.state.config.signup.mode() == SignupMode::Closed {
            return Ok(Err(SignupOutcome::Closed));
        }
        Ok(match organisations::plan_home(&self.state).await? {
            Home::Closed => Err(SignupOutcome::Closed),
            Home::Unclaimed => Err(SignupOutcome::NoOwner),
            home => Ok(home),
        })
    }

    async fn check_form(
        &self,
        form: &SignupForm,
        email: Option<EmailAddress>,
        mut errors: FieldErrors,
    ) -> anyhow::Result<Result<(Username, EmailAddress), FieldErrors>> {
        let username = Username::parse(&form.username)
            .map_err(|e| errors.username = Some(sentence(e)))
            .ok();
        if let Err(error) =
            names::check_new_password(&form.password, username.as_ref(), email.as_ref())
        {
            errors.password = Some(sentence(error));
        }
        if let Some(name) = &username
            && grund_store::organisations::slug_taken(&self.state.pool, name.as_str()).await?
        {
            errors.username = Some(TAKEN.into());
        }
        Ok(match (username, email) {
            (Some(username), Some(email)) if errors.is_empty() => Ok((username, email)),
            _ => Err(errors),
        })
    }
}
