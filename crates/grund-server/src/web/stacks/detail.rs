use axum::{
    extract::{Path, Query, State as AxumState},
    http::StatusCode,
};
use grund_store::{organisations::Membership, volume_resources::Filter};
use serde::Deserialize;
use uuid::Uuid;

use super::{Action, ActionForm, Errors, managed};
use crate::{
    services::{
        VolumesState,
        sessions::Session,
        stacks::{Error, StackView, StacksState},
    },
    state::State,
    web::{
        apps::manages,
        browser::Browser,
        orgs::Member,
        pages::{PageError, PageResult, not_found_page, signed_in_typed},
        volumes::{VolumeItem, item},
    },
};

pub struct DetailPage<'a> {
    pub slug: &'a str,
    pub stack: &'a StackView,
    pub managed: Option<&'a grund_store::stack_owners::Owner>,
    pub manages: bool,
    pub csrf: &'a str,
    pub action: Action,
    pub form: &'a ActionForm,
    pub errors: &'a Errors,
    pub released: &'a [VolumeItem],
}

#[derive(Default, Deserialize)]
pub struct DetailQuery {
    #[serde(default)]
    pub action: Action,
    #[serde(default)]
    pub service: String,
}

pub async fn detail(
    AxumState(state): AxumState<State>,
    member: Member,
    Path((_, name)): Path<(String, String)>,
    Query(query): Query<DetailQuery>,
) -> PageResult {
    let stack = match state
        .stacks()
        .get(member.membership.organisation_id, &name, None)
        .await
    {
        Ok(stack) => stack,
        Err(Error::NotFound) => return not_found_page(&state, &member.browser),
        Err(error) => return Err(PageError::from(anyhow::anyhow!(error))),
    };
    if !query.service.is_empty()
        && !stack
            .services
            .iter()
            .any(|service| service.name == query.service)
    {
        return not_found_page(&state, &member.browser);
    }
    let form = ActionForm {
        expected_version: stack.version.to_string(),
        key: Uuid::new_v4().to_string(),
        service: query.service,
        ..Default::default()
    };
    render_detail(
        &state,
        &member.browser,
        &member.session,
        &member.membership,
        &stack,
        query.action,
        &form,
        &Errors::new(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn render_detail(
    state: &State,
    browser: &Browser,
    session: &Session,
    membership: &Membership,
    stack: &StackView,
    action: Action,
    form: &ActionForm,
    errors: &Errors,
) -> PageResult {
    let managed = managed::of_stack(state, membership.organisation_id, stack.id).await?;
    let filter = Filter {
        stack_id: Some(stack.id),
        ..Filter::default()
    };
    let released: Vec<_> = state
        .volumes()
        .organisation(membership.organisation_id, filter)
        .await?
        .iter()
        .filter(|volume| volume.lifecycle != "attached")
        .map(|volume| item(volume, &membership.role))
        .collect();
    signed_in_typed(
        state,
        browser,
        session,
        Some(membership),
        if errors.is_empty() {
            StatusCode::OK
        } else {
            StatusCode::UNPROCESSABLE_ENTITY
        },
        &stack.name,
        "stacks",
        None,
        stack.operation.as_ref().map(|_| 3),
        None,
        |_, csrf| {
            crate::templates::compiled::pages::stack_detail::render(&DetailPage {
                slug: &membership.slug,
                stack,
                managed: managed.as_ref(),
                manages: manages(membership),
                csrf,
                action,
                form,
                errors,
                released: &released,
            })
        },
    )
    .await
}
