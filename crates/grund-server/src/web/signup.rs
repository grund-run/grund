//! `/signup`: the sign-up form, its bot checks (grund-docs
//! design/signup-protection.md §1) and the answers of the sign-up service.

use axum::{Form, extract::State as AxumState, http::StatusCode};
use serde::Deserialize;

use crate::{
    services::{
        accounts::{AccountsState, FieldErrors, SignupForm, SignupOutcome},
        organisations::Home,
    },
    signup_approval::mode::SignupMode,
    signup_guard::admission::{self, Refusal},
    state::State,
    web::{
        browser::Browser,
        pages::{PageResult, forged, message, redirect},
        signup_answers::{no_owner, signup_closed, signup_paused},
        signup_form::{Page, fresh_stamp, screen, signup_page},
    },
};

pub async fn signup_form(AxumState(state): AxumState<State>, browser: Browser) -> PageResult {
    if browser.session.is_some() {
        return Ok(redirect("/"));
    }
    if state.config.signup.mode() == SignupMode::Closed {
        return signup_closed(&state, &browser);
    }
    match crate::services::organisations::plan_home(&state).await? {
        Home::Closed => return signup_closed(&state, &browser),
        Home::Unclaimed => return no_owner(&state, &browser),
        Home::Personal(_) | Home::NewInstance(_) => {}
    }
    let page = Page {
        request_only: state.config.signup.mode() == SignupMode::Approval,
        status: StatusCode::OK,
        started: &fresh_stamp(&state),
        error: "",
    };
    signup_page(
        &browser,
        page,
        &SignupForm::default(),
        &FieldErrors::default(),
    )
}

#[derive(Deserialize)]
pub struct SignupFields {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    website: String,
    #[serde(default)]
    started: String,
}

pub async fn signup(
    AxumState(state): AxumState<State>,
    browser: Browser,
    Form(fields): Form<SignupFields>,
) -> PageResult {
    if !browser.form_is_genuine(&fields.csrf) {
        return forged(&state, &browser);
    }
    let form = SignupForm {
        username: fields.username,
        email: fields.email,
        password: fields.password,
    };
    if let Some(answer) = screen(&state, &browser, &fields.website, &fields.started, &form) {
        return answer;
    }
    let outcome = state
        .accounts()
        .sign_up(form.clone(), &browser.meta())
        .await?;
    answer(&state, &browser, outcome, &form, &fields.started)
}

fn answer(
    state: &State,
    browser: &Browser,
    outcome: SignupOutcome,
    form: &SignupForm,
    started: &str,
) -> PageResult {
    let page = |status, error| Page {
        request_only: state.config.signup.mode() == SignupMode::Approval
            && form.username.is_empty()
            && form.password.is_empty(),
        status,
        started,
        error,
    };
    let invalid = |errors: &FieldErrors| {
        signup_page(
            browser,
            page(StatusCode::UNPROCESSABLE_ENTITY, ""),
            form,
            errors,
        )
    };
    match outcome {
        SignupOutcome::Requested => message(
            state,
            browser,
            StatusCode::OK,
            "Request received",
            "An operator reviews requests. Once approved, return to sign-up and enter the same email to create your account.",
            Some(("/signup", "Back to sign-up")),
        ),
        SignupOutcome::Continue => signup_page(
            browser,
            Page {
                request_only: false,
                status: StatusCode::OK,
                started: &fresh_stamp(state),
                error: "",
            },
            form,
            &FieldErrors::default(),
        ),
        SignupOutcome::Sent { .. } => Ok(redirect("/signup/sent")),
        SignupOutcome::Invalid(errors) => invalid(&errors),
        SignupOutcome::Refused(Refusal::Blocked) => invalid(&FieldErrors {
            email: Some(admission::BLOCKED.into()),
            ..FieldErrors::default()
        }),
        SignupOutcome::Refused(Refusal::Paused) => signup_paused(state, browser),
        SignupOutcome::Closed => signup_closed(state, browser),
        SignupOutcome::NoOwner => no_owner(state, browser),
        SignupOutcome::RateLimited => signup_page(
            browser,
            page(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many requests from your network. Try again later.",
            ),
            form,
            &FieldErrors::default(),
        ),
    }
}
