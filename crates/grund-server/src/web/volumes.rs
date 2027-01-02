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
mod attach;
mod create;
mod scratch;
mod view;

pub use acts::Act;
pub use attach::AttachPanel;
pub use create::{CreateForm, CreatePanel, create};
pub use view::{GROUPS, VolumeItem, item};

pub struct VolumesPage<'a> {
    pub slug: &'a str,
    pub csrf: &'a str,
    pub volumes: Vec<VolumeItem>,
    pub notice: &'a str,
    pub error: &'a str,
    pub create: Option<&'a CreatePanel>,
    pub attach: Option<&'a AttachPanel>,
}

/// `GET /{org}/volumes`.
pub async fn volumes_page(
    AxumState(state): AxumState<State>,
    member: Member,
    Query(query): Query<Notice>,
) -> PageResult {
    let membership = &member.membership;
    let org = membership.organisation_id;
    let mut volumes = state
        .volumes()
        .organisation(org, Filter::default())
        .await?
        .iter()
        .map(|volume| item(volume, &membership.role))
        .collect::<Vec<_>>();
    let copies =
        grund_store::volume_copies::find(&state.pool, org, grund_store::volume_copies::Key::All)
            .await?;
    scratch::annotate(&mut volumes, &copies);
    let attach = attach::panel(&state, org, &membership.role, &volumes).await?;
    let create = create::panel(&state, org, &membership.role).await?;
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
                notice: acts::notice(&query.done),
                error: acts::refusal(&query.error),
                create: create.as_ref(),
                attach: attach.as_ref(),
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
    #[serde(default)]
    service: String,
    #[serde(default)]
    mount: String,
    #[serde(default)]
    path: String,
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
    if matches!(form.change.as_str(), "attach" | "detach") {
        let actor = (session.account_id, membership.organisation_id);
        return back(attach::apply(&state, actor, &membership.role, &form).await?);
    }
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
