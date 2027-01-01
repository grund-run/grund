use buffa::MessageField;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use grund_proto::grund::volume::v1::{
    self as proto, GetVolumeRequest, GetVolumeResponse, ListVolumesRequest, ListVolumesResponse,
};
use grund_store::volume_resources::{Filter, OrganisationVolume};

use super::{
    Access, VolumeApi,
    convert::{failed, message},
};
mod attachment;
mod changes;
mod create;

pub(super) use attachment::{attach, detach};
pub(super) use changes::{delete, free, restore, set_reclaim};
pub(super) use create::create;

use crate::{api::principal, services::VolumesState};

const LIFECYCLES: [&str; 4] = ["available", "attached", "released", "deleting"];

pub(super) fn organisation_message(volume: &OrganisationVolume) -> proto::Volume {
    proto::Volume {
        lifecycle: volume.lifecycle.clone(),
        app: volume.app_name.clone().unwrap_or_default(),
        stack: volume.stack_name.clone().unwrap_or_default(),
        service: volume.claim_service.clone().unwrap_or_default(),
        ..message(&volume.row)
    }
}

pub(super) async fn list(
    api: &VolumeApi,
    ctx: &RequestContext,
    request: ListVolumesRequest,
) -> ServiceResult<ListVolumesResponse> {
    let caller = principal(ctx)?;
    let org = api
        .member(&caller, &request.organisation, Access::Read)
        .await?
        .organisation_id;
    let lifecycle = Some(request.lifecycle.as_str()).filter(|l| !l.is_empty());
    if lifecycle.is_some_and(|l| !LIFECYCLES.contains(&l)) {
        return Err(ConnectError::invalid_argument(
            "lifecycle must be available, attached, released or deleting",
        ));
    }
    let stack_id = match request.stack.as_str() {
        "" => None,
        name => Some(
            grund_store::stacks::by_name(&api.state.pool, org, name)
                .await
                .map_err(|e| failed(anyhow::Error::from(e).into()))?
                .ok_or_else(|| ConnectError::not_found("no such stack"))?
                .stack_id,
        ),
    };
    let filter = Filter {
        lifecycle,
        stack_id,
        name: None,
    };
    let volumes = api.state.volumes().organisation(org, filter).await;
    Response::ok(ListVolumesResponse {
        volumes: volumes
            .map_err(failed)?
            .iter()
            .map(organisation_message)
            .collect(),
        ..Default::default()
    })
}

pub(super) async fn get(
    api: &VolumeApi,
    ctx: &RequestContext,
    request: GetVolumeRequest,
) -> ServiceResult<GetVolumeResponse> {
    let caller = principal(ctx)?;
    let member = api
        .member(&caller, &request.organisation, Access::Read)
        .await?;
    let volume = api
        .state
        .volumes()
        .named(member.organisation_id, &request.volume)
        .await
        .map_err(failed)?;
    Response::ok(GetVolumeResponse {
        volume: MessageField::from(organisation_message(&volume)),
        ..Default::default()
    })
}
