//! The message pages `/signup` answers with when there is no form to show.

use axum::{extract::State as AxumState, http::StatusCode};

use crate::{
    signup_approval::mode::SignupMode,
    state::State,
    web::{
        browser::Browser,
        pages::{PageResult, message},
    },
};

pub fn signup_closed(state: &State, browser: &Browser) -> PageResult {
    message(
        state,
        browser,
        StatusCode::FORBIDDEN,
        "Sign-up is closed",
        "This grund is invite-only. Ask its admin to invite your address, then open the link in the mail.",
        Some(("/login", "Sign in")),
    )
}

pub fn signup_paused(state: &State, browser: &Browser) -> PageResult {
    message(
        state,
        browser,
        StatusCode::SERVICE_UNAVAILABLE,
        "Sign-up is paused for today",
        "This grund has taken as many sign-ups as it takes in a day. Try again tomorrow.",
        Some(("/login", "Sign in")),
    )
}

pub fn no_owner(state: &State, browser: &Browser) -> PageResult {
    message(
        state,
        browser,
        StatusCode::FORBIDDEN,
        "This grund has no owner yet",
        "Its first account is created with a one-time link made on the machine grund runs on. There, run: docker compose exec grund /grund setup-link",
        Some(("/login", "Sign in")),
    )
}

/// After a sign-up, a bot's honeypot answer, or a known address: the same
/// page for all of them, worded for the sign-up mode.
pub async fn signup_sent(AxumState(state): AxumState<State>, browser: Browser) -> PageResult {
    let (title, text) = match state.config.signup.mode() {
        SignupMode::Approval => (
            "Your sign-up waits for approval",
            "An admin of this grund reviews each sign-up. Once yours is accepted, we email you a link to confirm your address; then sign in.",
        ),
        SignupMode::Open | SignupMode::Closed => (
            "Check your inbox",
            "We sent a link to the address you entered. Open it to confirm your email, then sign in. It works for 24 hours.",
        ),
    };
    message(
        &state,
        &browser,
        StatusCode::OK,
        title,
        text,
        Some(("/login", "Sign in")),
    )
}
