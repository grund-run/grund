use buffa::MessageField;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use grund_domain::volume::Reclaim;
use grund_proto::grund::volume::v1::{
    self as proto, DeleteVolumeRequest, DeleteVolumeResponse, FreeVolumeRequest,
    FreeVolumeResponse, RestoreVolumeRequest, RestoreVolumeResponse, SetVolumeReclaimRequest,
    SetVolumeReclaimResponse,
};

use super::{Access, VolumeApi, failed, organisation_message};
use crate::{
    api::principal,
    services::{VolumesState, volumes::resources::Change},
};

async fn change(
    api: &VolumeApi,
    ctx: &RequestContext,
    (organisation, volume, version): (&str, &str, i64),
    change: Change,
    access: Access,
) -> Result<proto::Volume, ConnectError> {
    let caller = principal(ctx)?;
    let member = api.member(&caller, organisation, access).await?;
    let changed = api
        .state
        .volumes()
        .change(
            caller.account_id,
            member.organisation_id,
            volume,
            version,
            change,
        )
        .await
        .map_err(failed)?;
    Ok(organisation_message(&changed))
}

pub(in crate::api::volume) async fn delete(
    api: &VolumeApi,
    ctx: &RequestContext,
    r: DeleteVolumeRequest,
) -> ServiceResult<DeleteVolumeResponse> {
    let target = (
        r.organisation.as_str(),
        r.volume.as_str(),
        r.expected_version,
    );
    let volume = change(api, ctx, target, Change::Delete, Access::Manage).await?;
    Response::ok(DeleteVolumeResponse {
        volume: MessageField::from(volume),
        ..Default::default()
    })
}

pub(in crate::api::volume) async fn restore(
    api: &VolumeApi,
    ctx: &RequestContext,
    r: RestoreVolumeRequest,
) -> ServiceResult<RestoreVolumeResponse> {
    let target = (
        r.organisation.as_str(),
        r.volume.as_str(),
        r.expected_version,
    );
    let volume = change(api, ctx, target, Change::Restore, Access::Owner).await?;
    Response::ok(RestoreVolumeResponse {
        volume: MessageField::from(volume),
        ..Default::default()
    })
}

pub(in crate::api::volume) async fn free(
    api: &VolumeApi,
    ctx: &RequestContext,
    r: FreeVolumeRequest,
) -> ServiceResult<FreeVolumeResponse> {
    let target = (
        r.organisation.as_str(),
        r.volume.as_str(),
        r.expected_version,
    );
    let volume = change(api, ctx, target, Change::Free, Access::Manage).await?;
    Response::ok(FreeVolumeResponse {
        volume: MessageField::from(volume),
        ..Default::default()
    })
}

pub(in crate::api::volume) async fn set_reclaim(
    api: &VolumeApi,
    ctx: &RequestContext,
    r: SetVolumeReclaimRequest,
) -> ServiceResult<SetVolumeReclaimResponse> {
    let reclaim = match r.reclaim.as_str() {
        "retain" => Reclaim::Retain,
        "delete" => Reclaim::Delete,
        _ => {
            return Err(ConnectError::invalid_argument(
                "reclaim must be retain or delete",
            ));
        }
    };
    let target = (
        r.organisation.as_str(),
        r.volume.as_str(),
        r.expected_version,
    );
    let volume = change(api, ctx, target, Change::Reclaim(reclaim), Access::Manage).await?;
    Response::ok(SetVolumeReclaimResponse {
        volume: MessageField::from(volume),
        ..Default::default()
    })
}
