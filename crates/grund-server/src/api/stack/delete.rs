use buffa::MessageField;
use connectrpc::{RequestContext, Response, ServiceResult};
use grund_proto::grund::stack::v1::{DeleteStackRequest, DeleteStackResponse};

use super::{StackApi, changes, failed, mutation, stack};
use crate::{
    api::principal,
    services::{
        deletion::{Deletion, StackDeletion},
        stacks::StacksState,
    },
};

pub(super) async fn delete_stack(
    api: &StackApi,
    ctx: RequestContext,
    request: DeleteStackRequest,
) -> ServiceResult<DeleteStackResponse> {
    let caller = principal(&ctx)?;
    let org = api.member(&caller, &request.organisation, true).await?;
    changes(&ctx)?;
    mutation(request.expected_version, &request.idempotency_key, false)?;
    let view = api
        .state
        .stacks()
        .delete_with(
            StackDeletion {
                actor: caller.account_id,
                org,
                name: &request.name,
                expected: request.expected_version,
                request_key: &request.idempotency_key,
            },
            request.delete_volumes,
        )
        .await
        .map_err(failed)?;
    Response::ok(DeleteStackResponse {
        stack: MessageField::from(stack(view)),
        ..Default::default()
    })
}
