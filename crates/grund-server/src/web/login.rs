//! `/login`: the sign-in form and its answers.

use axum::{
    Form,
    extract::{Query, State as AxumState},
    http::StatusCode,
};
use serde::Deserialize;

use crate::{
    services::accounts::{AccountsState, LoginOutcome},
    signup_approval::mode::SignupMode,
    state::State,
    web::{
        browser::Browser,
        pages::{
            PageResult, forged, message, redirect, render_typed, safe_return_to, start_session,
        },
    },
};

/// What a sign-in, or a social sign-in, says to an account whose sign-up
/// no admin has accepted yet.
pub const AWAITING_APPROVAL: &str = "An admin has not accepted your sign-up yet. We will email you a link to confirm your address once they do.";

pub struct LoginPage<'a> {
    pub csrf: &'a str,
    pub login: &'a str,
    pub error: &'a str,
    pub notice: &'a str,
    pub return_to: &'a str,
    pub providers: &'a [crate::extension::LoginProvider],
    /// Whether to offer the sign-up form.
    pub signup_open: bool,
}

#[derive(Deserialize, Default)]
pub struct LoginQuery {
    return_to: Option<String>,
}

pub async fn login_form(
    AxumState(state): AxumState<State>,
    browser: Browser,
    Query(query): Query<LoginQuery>,
) -> PageResult {
    let return_to = safe_return_to(query.return_to.as_deref());
    if browser.session.is_some() {
        return Ok(redirect(return_to.as_deref().unwrap_or("/")));
    }
    login_page(&state, &browser, StatusCode::OK, ("", "", ""), return_to)
}

/// The form after something else finished, saying so.
pub fn notice_page(state: &State, browser: &Browser, notice: &str) -> PageResult {
    login_page(state, browser, StatusCode::OK, ("", "", notice), None)
}

fn login_page(
    state: &State,
    browser: &Browser,
    status: StatusCode,
    (login, error, notice): (&str, &str, &str),
    return_to: Option<String>,
) -> PageResult {
    let csrf = browser.csrf_token();
    let providers: Vec<_> = state
        .extensions
        .iter()
        .flat_map(|extension| extension.login_providers(state))
        .collect();
    render_typed(
        browser,
        status,
        crate::templates::compiled::pages::login::render(&LoginPage {
            csrf: &csrf,
            login,
            error,
            notice,
            return_to: return_to.as_deref().unwrap_or_default(),
            providers: &providers,
            signup_open: state.config.signup.mode() != SignupMode::Closed,
        }),
    )
}

#[derive(Deserialize)]
pub struct LoginForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    login: String,
    #[serde(default)]
    password: String,
    return_to: Option<String>,
}

/// One answer for "no such account" and "wrong password".
pub const INVALID_LOGIN: &str = "That email, username or password is not right.";
const LOCKED: &str =
    "Too many attempts for this account. Try again in 15 minutes, or reset your password.";
const NETWORK_LIMITED: &str = "Too many attempts from your network. Try again in a few minutes.";

pub async fn login(
    AxumState(state): AxumState<State>,
    browser: Browser,
    Form(form): Form<LoginForm>,
) -> PageResult {
    if !browser.form_is_genuine(&form.csrf) {
        return forged(&state, &browser);
    }
    let return_to = safe_return_to(form.return_to.as_deref());
    let outcome = state
        .accounts()
        .log_in(&form.login, &form.password, &browser.meta())
        .await?;
    let (state, browser) = (&state, &browser);
    let refused = |status, error| {
        login_page(
            state,
            browser,
            status,
            (&form.login, error, ""),
            return_to.clone(),
        )
    };
    match outcome {
        LoginOutcome::SignedIn { account_id } => {
            let to = return_to.as_deref().unwrap_or("/");
            let response = start_session(state, browser, account_id, to).await?;
            tracing::info!(%account_id, "signed in");
            Ok(response)
        }
        LoginOutcome::Invalid => refused(StatusCode::OK, INVALID_LOGIN),
        LoginOutcome::Locked => refused(StatusCode::TOO_MANY_REQUESTS, LOCKED),
        LoginOutcome::RateLimited => refused(StatusCode::TOO_MANY_REQUESTS, NETWORK_LIMITED),
        LoginOutcome::AwaitingApproval => awaiting_approval(state, browser),
        LoginOutcome::Unverified => unverified(state, browser, return_to),
    }
}

/// The answer to an account whose sign-up no admin has accepted yet.
pub fn awaiting_approval(state: &State, browser: &Browser) -> PageResult {
    let back = Some(("/login", "Back to sign in"));
    let title = "Your sign-up waits for approval";
    message(
        state,
        browser,
        StatusCode::OK,
        title,
        AWAITING_APPROVAL,
        back,
    )
}

fn unverified(state: &State, browser: &Browser, return_to: Option<String>) -> PageResult {
    let back = return_to.map(|target| {
        let query = serde_urlencoded::to_string([("return_to", target)])
            .expect("a return path can be URL encoded");
        format!("/login?{query}")
    });
    message(
        state,
        browser,
        StatusCode::OK,
        "Confirm your email first",
        "We sent a new link to the address on your account. Open it, then sign in again.",
        Some((back.as_deref().unwrap_or("/login"), "Back to sign in")),
    )
}
