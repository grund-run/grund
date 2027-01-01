//! `/{org}/volumes`: every volume of the organisation by lifecycle
//! (grund-docs design/volumes.md §7), with the changes no declaration
//! decides: its reclaim policy, freeing a released volume, deleting one
//! nothing claims and undeleting it within its window.

use axum::{
    Form,
    extract::{Path, Query, State as AxumState},
    http::{StatusCode, Uri},
};
use grund_store::volume_resources::Filter;
use serde::Deserialize;

use crate::{
    services::{VolumesState, volumes::VolumesError},
    state::State,
    web::{
        browser::Browser,
        orgs::Member,
        pages::{Notice, PageError, PageResult, forged, redirect, signed_in_typed},
    },
};

mod acts;
mod create;
mod view;

pub use acts::Act;
pub use create::{CreateForm, CreatePanel, create};
pub use view::{GROUPS, VolumeItem, item};

pub struct VolumesPage<'a> {
    pub slug: &'a str,
    pub csrf: &'a str,
    pub volumes: Vec<VolumeItem>,
    pub notice: &'a str,
    pub error: &'a str,
    pub create: Option<&'a CreatePanel>,
}

/// `GET /{org}/volumes`.
pub async fn volumes_page(
    AxumState(state): AxumState<State>,
    member: Member,
    Query(query): Query<Notice>,
) -> PageResult {
    let membership = &member.membership;
    let volumes = state
        .volumes()
        .organisation(membership.organisation_id, Filter::default())
        .await?
        .iter()
        .map(|volume| item(volume, &membership.role))
        .collect();
    let create = create::panel(&state, membership.organisation_id, &membership.role).await?;
    let notice = match query.done.as_str() {
        "changed" => "Volume changed.",
        "created" => "Volume created. A stack claims it by name with existing: true.",
        _ => "",
    };
    signed_in_typed(
        &state,
        &member.browser,
        &member.session,
        Some(membership),
        StatusCode::OK,
        "Volumes",
        "volumes",
        None,
        None,
        None,
        |_, csrf| {
            crate::templates::compiled::pages::volumes::render(&VolumesPage {
                slug: &membership.slug,
                csrf,
                volumes,
                notice,
                error: acts::refusal(&query.error),
                create: create.as_ref(),
            })
        },
    )
    .await
}

#[derive(Deserialize)]
pub struct ChangeForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    volume: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    change: String,
}

/// `POST /{org}/volumes/change`: applies one change to a volume at the
/// version the page showed.
pub async fn change(
    AxumState(state): AxumState<State>,
    browser: Browser,
    uri: Uri,
    Path(slug): Path<String>,
    Form(form): Form<ChangeForm>,
) -> PageResult {
    if !browser.form_is_genuine(&form.csrf) {
        return forged(&state, &browser);
    }
    let (session, membership) = member_or_return!(&state, &browser, &uri, &slug);
    let back = |query: &str| Ok(redirect(&format!("/{slug}/volumes?{query}")));
    let (Some(change), Ok(version)) = (acts::change(&form.change), form.version.parse()) else {
        return back("error=refused");
    };
    if !acts::allowed(change, &membership.role) {
        return back("error=not-allowed");
    }
    let outcome = state
        .volumes()
        .change(
            session.account_id,
            membership.organisation_id,
            &form.volume,
            version,
            change,
        )
        .await;
    back(match outcome {
        Ok(_) => "done=changed",
        Err(VolumesError::NotFound) => "error=gone",
        Err(VolumesError::Conflict) => "error=changed",
        Err(VolumesError::Claimed { .. }) => "error=claimed",
        Err(VolumesError::Internal(error)) => return Err(PageError::from(error)),
        Err(_) => "error=refused",
    })
}
