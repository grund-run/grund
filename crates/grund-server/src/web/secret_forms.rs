//! The dashboard's forms on `/{org}/settings/secrets`: set a new version,
//! delete a secret. Refusals come back on the page, never with the value.

use axum::{
    Form,
    extract::{Path, State as AxumState},
    http::{StatusCode, Uri},
};
use serde::Deserialize;

use crate::{
    services::org_secrets::{OrgSecretsState, Refusal},
    state::State,
    web::{
        browser::Browser,
        pages::{PageResult, forged, redirect},
        secrets::{SecretsForm, view},
    },
};

#[derive(Deserialize)]
pub struct SetForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    value: String,
}

/// `POST /{org}/settings/secrets`: stores a new version of a secret.
pub async fn set(
    AxumState(state): AxumState<State>,
    browser: Browser,
    uri: Uri,
    Path(slug): Path<String>,
    Form(form): Form<SetForm>,
) -> PageResult {
    if !browser.form_is_genuine(&form.csrf) {
        return forged(&state, &browser);
    }
    let (session, membership) = member_or_return!(&state, &browser, &uri, &slug);
    let outcome = state
        .org_secrets()
        .set(
            session.account_id,
            &membership,
            &form.name,
            form.value.as_bytes(),
        )
        .await?;
    let mut answer = SecretsForm {
        name: form.name,
        ..Default::default()
    };
    let status = match outcome {
        Ok(_) => return Ok(redirect(&format!("/{slug}/settings/secrets?done=set"))),
        Err(Refusal::Invalid {
            field: "name",
            problem,
        }) => {
            answer.name_error = problem.into();
            StatusCode::OK
        }
        Err(Refusal::Invalid { problem, .. }) => {
            answer.value_error = problem.into();
            StatusCode::OK
        }
        Err(_) => {
            answer.form_error = "Only owners and admins set secrets.".into();
            StatusCode::FORBIDDEN
        }
    };
    view(&state, &browser, &session, &membership, status, answer).await
}

#[derive(Deserialize)]
pub struct DeleteForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    name: String,
}

/// `POST /{org}/settings/secrets/delete`.
pub async fn delete(
    AxumState(state): AxumState<State>,
    browser: Browser,
    uri: Uri,
    Path(slug): Path<String>,
    Form(form): Form<DeleteForm>,
) -> PageResult {
    if !browser.form_is_genuine(&form.csrf) {
        return forged(&state, &browser);
    }
    let (session, membership) = member_or_return!(&state, &browser, &uri, &slug);
    let query = match state
        .org_secrets()
        .delete(session.account_id, &membership, &form.name)
        .await?
    {
        Ok(()) => "done=deleted",
        Err(Refusal::InUse) => "error=in-use",
        Err(Refusal::NotFound | Refusal::Invalid { .. }) => "error=gone",
        Err(_) => "error=not-allowed",
    };
    Ok(redirect(&format!("/{slug}/settings/secrets?{query}")))
}
