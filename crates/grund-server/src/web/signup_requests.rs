//! `/settings/signup-requests`: the sign-ups waiting for an admin, with
//! accept and reject (grund-docs design/signup-protection.md §8). Only the
//! owners and admins of the operator organisation see it; anyone else gets
//! the not-found page.

use axum::{
    Form,
    extract::{Path, Query, State as AxumState},
    http::{StatusCode, Uri},
};

use grund_store::signup_requests;

use crate::{
    services::{outbox::wake, sessions::Session},
    signup_approval::{
        alert::PAGE,
        gate,
        requests::{Decision, Requests},
    },
    state::State,
    web::{
        browser::Browser,
        pages::{
            CsrfForm, Notice, PageResult, forged, not_found_page, redirect, require_session,
            signed_in_typed,
        },
    },
};

/// A waiting request, as the page shows it.
pub struct RequestRow {
    pub target: String,
    pub name: String,
    pub detail: String,
}

pub struct SignupRequestsPage<'a> {
    pub csrf: &'a str,
    pub requests: &'a [RequestRow],
    pub notice: &'a str,
    pub error: &'a str,
}

fn requests(state: &State) -> Requests {
    Requests::new(state.pool.clone(), &state.config.billing)
}

async fn admin(state: &State, browser: &Browser, uri: &Uri) -> Result<Session, Box<PageResult>> {
    let session = require_session(browser, uri).map_err(|redirect| Box::new(Ok(*redirect)))?;
    match gate::decides(state, session.account_id).await {
        Ok(true) => Ok(session),
        Ok(false) => Err(Box::new(not_found_page(state, browser))),
        Err(error) => Err(Box::new(Err(error.into()))),
    }
}

pub async fn page(
    AxumState(state): AxumState<State>,
    browser: Browser,
    uri: Uri,
    Query(query): Query<Notice>,
) -> PageResult {
    let session = match admin(&state, &browser, &uri).await {
        Ok(session) => session,
        Err(answer) => return *answer,
    };
    let emails = signup_requests::addresses(&state.pool, crate::signup_approval::requests::PAGE)
        .await?;
    let accounts = requests(&state).waiting().await?;
    let mut rows = Vec::with_capacity(emails.len() + accounts.len());
    for request in emails {
        let asked = request.requested_at.format("%-d %b %Y, %H:%M UTC");
        rows.push(RequestRow {
            target: request.request_id.to_string(),
            name: request.email_normalized,
            detail: format!("Email only · asked {asked} · accepting sends no mail"),
        });
    }
    for request in accounts {
        let asked = request.requested_at.format("%-d %b %Y, %H:%M UTC");
        let method = if request.social {
            "social sign-in"
        } else {
            "password"
        };
        rows.push(RequestRow {
            target: request.username.clone(),
            name: request.username,
            detail: format!("{} · {method} account · asked {asked}", request.email),
        });
    }
    let notice = match query.done.as_str() {
        "allowed" => "Accepted. Ask the person to return to sign-up. No email was sent.",
        "dismissed" => "Request rejected. No account was created.",
        "accepted" => "Accepted. A link to confirm the address is on its way.",
        "rejected" => "Rejected. The account is removed and its username is free.",
        _ => "",
    };
    let error = match query.error.as_str() {
        "gone" => "That sign-up is no longer waiting.",
        _ => "",
    };
    let title = "Sign-up requests";
    signed_in_typed(
        &state,
        &browser,
        &session,
        None,
        StatusCode::OK,
        title,
        "settings",
        None,
        None,
        None,
        |_, csrf| {
            let page = SignupRequestsPage {
                csrf,
                requests: &rows,
                notice,
                error,
            };
            crate::templates::compiled::pages::signup_requests::render(&page)
        },
    )
    .await
}

pub async fn decide(
    AxumState(state): AxumState<State>,
    browser: Browser,
    uri: Uri,
    Path((username, action)): Path<(String, String)>,
    Form(form): Form<CsrfForm>,
) -> PageResult {
    let session = match admin(&state, &browser, &uri).await {
        Ok(session) => session,
        Err(answer) => return *answer,
    };
    if !browser.form_is_genuine(&form.csrf) {
        return forged(&state, &browser);
    }
    // A canonical UUID is longer than any valid username. Never put
    // addresses in the path or decide a later request from a stale page.
    if let Ok(id) = uuid::Uuid::parse_str(&username)
        && username.len() == 36
    {
        let (by, done) = match action.as_str() {
            "accept" => (Some(session.account_id), "allowed"),
            "reject" => (None, "dismissed"),
            _ => return not_found_page(&state, &browser),
        };
        if !signup_requests::decide_address(&state.pool, id, by).await? {
            return Ok(redirect(&format!("{PAGE}?error=gone")));
        }
        return Ok(redirect(&format!("{PAGE}?done={done}")));
    }
    let requests = requests(&state);
    let (decision, done) = match action.as_str() {
        "accept" => (
            requests.accept(&username, Some(session.account_id)).await?,
            "accepted",
        ),
        "reject" => (requests.reject(&username).await?, "rejected"),
        _ => return not_found_page(&state, &browser),
    };
    if decision != Decision::Done {
        return Ok(redirect(&format!("{PAGE}?error=gone")));
    }
    wake(&state).await;
    Ok(redirect(&format!("{PAGE}?done={done}")))
}
