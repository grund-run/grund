use buffa::MessageField;
use connectrpc::ConnectError;
use grund_proto::grund::stack::v1 as proto;
use grund_store::stack_owners::Owner;
use uuid::Uuid;

use super::{failed, stack};
use crate::{
    services::{
        stack_release,
        stacks::{Error, StackView},
    },
    state::State,
};

fn managed(owner: Owner) -> proto::StackOwner {
    proto::StackOwner {
        forest_organisation: owner.forest_organisation,
        project: owner.project,
        destination: owner.destination,
        release: owner.release_name,
        commit: owner.commit_sha,
        ..Default::default()
    }
}

pub(super) fn internal(error: anyhow::Error) -> ConnectError {
    failed(Error::Internal(error))
}

pub(super) async fn with_owner(
    state: &State,
    org: Uuid,
    view: StackView,
) -> Result<proto::Stack, ConnectError> {
    let owner = stack_release::owner_of(state, org, view.id)
        .await
        .map_err(internal)?;
    let mut shown = stack(view);
    shown.managed = MessageField::from(owner.map(managed));
    Ok(shown)
}

pub(super) async fn with_owners(
    state: &State,
    org: Uuid,
    views: Vec<StackView>,
) -> Result<Vec<proto::Stack>, ConnectError> {
    let ids: Vec<Uuid> = views.iter().map(|view| view.id).collect();
    let mut owners = stack_release::owners_of(state, org, &ids)
        .await
        .map_err(internal)?;
    let show = |view: StackView| {
        let owner = owners.remove(&view.id);
        let mut shown = stack(view);
        shown.managed = MessageField::from(owner.map(managed));
        shown
    };
    Ok(views.into_iter().map(show).collect())
}
