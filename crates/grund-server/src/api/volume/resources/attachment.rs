use buffa::MessageField;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use grund_proto::grund::volume::v1::{
    self as proto, AttachVolumeRequest, AttachVolumeResponse, DetachVolumeRequest,
    DetachVolumeResponse,
};

use super::{Access, VolumeApi, failed, organisation_message};
use crate::{
    api::principal,
    services::{
        VolumesState,
        stacks::StackView,
        volume_attachment::{self, Target},
    },
};

async fn answered(
    api: &VolumeApi,
    org: uuid::Uuid,
    volume: &str,
    stack: StackView,
) -> Result<(proto::Volume, String), ConnectError> {
    let current = api.state.volumes().named(org, volume).await;
    let current = organisation_message(&current.map_err(failed)?);
    Ok((current, stack.operation.unwrap_or_default()))
}

pub(in crate::api::volume) async fn attach(
    api: &VolumeApi,
    ctx: &RequestContext,
    r: AttachVolumeRequest,
) -> ServiceResult<AttachVolumeResponse> {
    let caller = principal(ctx)?;
    let org = api.member(&caller, &r.organisation, Access::Manage).await?;
    let org = org.organisation_id;
    let target = Target {
        stack: &r.stack,
        service: &r.service,
        mount: &r.mount,
        path: Some(r.path.as_str()).filter(|path| !path.is_empty()),
    };
    let actor = (caller.account_id, org);
    let key = &r.idempotency_key;
    let stack = volume_attachment::attach(&api.state, actor, &r.volume, target, key).await;
    let (volume, operation) = answered(api, org, &r.volume, stack.map_err(failed)?).await?;
    Response::ok(AttachVolumeResponse {
        volume: MessageField::from(volume),
        stack_operation: operation,
        ..Default::default()
    })
}

pub(in crate::api::volume) async fn detach(
    api: &VolumeApi,
    ctx: &RequestContext,
    r: DetachVolumeRequest,
) -> ServiceResult<DetachVolumeResponse> {
    let caller = principal(ctx)?;
    let org = api.member(&caller, &r.organisation, Access::Manage).await?;
    let org = org.organisation_id;
    let actor = (caller.account_id, org);
    let key = &r.idempotency_key;
    let stack = volume_attachment::detach(&api.state, actor, &r.volume, key).await;
    let (volume, operation) = answered(api, org, &r.volume, stack.map_err(failed)?).await?;
    Response::ok(DetachVolumeResponse {
        volume: MessageField::from(volume),
        stack_operation: operation,
        ..Default::default()
    })
}
