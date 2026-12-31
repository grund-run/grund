//! `/{org}/settings/secrets`: the organisation's secrets (grund-docs
//! design/org-secrets.md). Every member sees names and versions; owners and
//! admins set and delete them. A value is never shown, here or anywhere.

use axum::{
    extract::{Query, State as AxumState},
    http::StatusCode,
};
use grund_store::organisations::Membership;

use crate::{
    services::{org_secrets::OrgSecretsState, sessions::Session},
    state::State,
    web::{
        browser::Browser,
        orgs::Member,
        pages::{Notice, PageResult},
    },
};

pub struct SecretRow {
    pub name: String,
    pub version: i32,
    pub updated: String,
}

pub struct SecretsPage<'a> {
    pub viewer: &'a super::pages::TypedViewer,
    pub csrf: &'a str,
    pub secrets: Vec<SecretRow>,
    pub notice: &'a str,
    pub error: &'a str,
    pub form_error: String,
    pub name_error: String,
    pub value_error: String,
    pub name: String,
}

#[derive(Default)]
pub(crate) struct SecretsForm<'a> {
    pub notice: &'a str,
    pub error: &'a str,
    pub form_error: String,
    pub name_error: String,
    pub value_error: String,
    pub name: String,
}

/// `GET /{org}/settings/secrets`.
pub async fn secrets_page(
    AxumState(state): AxumState<State>,
    member: Member,
    Query(query): Query<Notice>,
) -> PageResult {
    let notice = match query.done.as_str() {
        "set" => "Secret saved. The next release of a stack that names it pins this version.",
        "deleted" => "Secret deleted, with every version.",
        _ => "",
    };
    let error = match query.error.as_str() {
        "gone" => "There is no secret by that name.",
        "in-use" => "A live release uses that secret, so it was not deleted.",
        "not-allowed" => "Your role does not allow that.",
        _ => "",
    };
    let form = SecretsForm {
        notice,
        error,
        ..Default::default()
    };
    view(
        &state,
        &member.browser,
        &member.session,
        &member.membership,
        StatusCode::OK,
        form,
    )
    .await
}

pub(crate) async fn view(
    state: &State,
    browser: &Browser,
    session: &Session,
    membership: &Membership,
    status: StatusCode,
    form: SecretsForm<'_>,
) -> PageResult {
    let listed = state
        .org_secrets()
        .list(membership)
        .await?
        .unwrap_or_default();
    let secrets: Vec<SecretRow> = listed
        .into_iter()
        .map(|s| SecretRow {
            name: s.name,
            version: s.version,
            updated: format!(
                "set {}{}",
                s.created_at.format("%-d %b %Y"),
                s.created_by
                    .map(|by| format!(" by {by}"))
                    .unwrap_or_default()
            ),
        })
        .collect();
    super::pages::signed_in_typed(
        state,
        browser,
        session,
        Some(membership),
        status,
        "Secrets",
        "org-settings",
        None,
        None,
        None,
        |viewer, csrf| {
            crate::templates::compiled::pages::secrets::render(&SecretsPage {
                viewer,
                csrf,
                secrets,
                notice: form.notice,
                error: form.error,
                form_error: form.form_error,
                name_error: form.name_error,
                value_error: form.value_error,
                name: form.name,
            })
        },
    )
    .await
}
