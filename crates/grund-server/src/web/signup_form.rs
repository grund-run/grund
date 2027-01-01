//! The sign-up form: rendered with the signed stamp of when it was served,
//! and a posted one judged by its honeypot and stamp before any sign-up work.

use axum::http::StatusCode;

use crate::{
    services::accounts::{FieldErrors, SignupForm},
    signup_guard::form::{self, Verdict},
    state::State,
    web::{
        browser::Browser,
        pages::{PageResult, redirect, render_typed},
    },
};

const TOO_FAST: &str = "That was quicker than anyone types. Check the form and submit it again.";
const EXPIRED: &str = "This form expired. Submit it again.";

pub struct SignupPage<'a> {
    pub request_only: bool,
    pub csrf: &'a str,
    pub started: &'a str,
    pub username: &'a str,
    pub email: &'a str,
    pub errors: &'a FieldErrors,
    pub error: &'a str,
}

/// A stamp for a form served now.
pub fn fresh_stamp(state: &State) -> String {
    form::stamp(&state.secret.derive("signup-form"), form::now())
}

/// How the form is shown: its status, its stamp and a banner.
pub struct Page<'a> {
    pub request_only: bool,
    pub status: StatusCode,
    pub started: &'a str,
    pub error: &'a str,
}

pub fn signup_page(
    browser: &Browser,
    page: Page<'_>,
    form: &SignupForm,
    errors: &FieldErrors,
) -> PageResult {
    let csrf = browser.csrf_token();
    render_typed(
        browser,
        page.status,
        crate::templates::compiled::pages::signup::render(&SignupPage {
            request_only: page.request_only,
            csrf: &csrf,
            started: page.started,
            username: &form.username,
            email: &form.email,
            errors,
            error: page.error,
        }),
    )
}

/// The answer to a form its bot checks stopped; `None` to go on.
pub fn screen(
    state: &State,
    browser: &Browser,
    website: &str,
    started: &str,
    form: &SignupForm,
) -> Option<PageResult> {
    let key = state.secret.derive("signup-form");
    let minimum = state.config.signup_guard.signup_min_fill_seconds;
    let unprocessable = |started: &str, error| {
        let page = Page {
            request_only: state.config.signup.mode()
                == crate::signup_approval::mode::SignupMode::Approval
                && form.username.is_empty()
                && form.password.is_empty(),
            status: StatusCode::UNPROCESSABLE_ENTITY,
            started,
            error,
        };
        signup_page(browser, page, form, &FieldErrors::default())
    };
    match form::judge(&key, website, started, form::now(), minimum) {
        Verdict::Human => None,
        Verdict::Bot => {
            tracing::info!(target: "grund::signup_guard", "sign-up honeypot filled; answered as sent, nothing created");
            Some(Ok(redirect("/signup/sent")))
        }
        Verdict::TooFast => Some(unprocessable(started, TOO_FAST)),
        Verdict::Expired => Some(unprocessable(&fresh_stamp(state), EXPIRED)),
    }
}
