use buffa::MessageField;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use grund_proto::grund::stack::v1::{
    PruneStacksRequest, PruneStacksResponse, PurgeOrphanRequest, PurgeOrphanResponse,
};

use super::{
    StackApi, changes, failed, managed::with_owner, mutation, release::agree, release::refused,
};
use crate::{
    api::{Principal, principal},
    services::{
        release_scope,
        stack_release::{
            ReleaseOwner,
            prune::{self, Prune},
        },
        stacks::StacksState,
        tokens::TokenCaller,
    },
};

async fn organisation(
    api: &StackApi,
    caller: &Principal,
    requested: &str,
) -> Result<String, ConnectError> {
    let token = match caller.organisation_id {
        Some(id) => grund_store::organisations::slug_of(&api.state.pool, id)
            .await
            .map_err(|error| super::managed::internal(error.into()))?,
        None => None,
    };
    agree(requested, "", token.as_deref())
}

fn admit(ctx: &RequestContext, input: &PruneStacksRequest) -> Result<(), ConnectError> {
    if !release_scope::is_release(ctx.extensions().get::<TokenCaller>()) {
        return changes(ctx);
    }
    if input.all {
        return Err(ConnectError::permission_denied(
            "a release token prunes against its destination's inventory, never all stacks",
        ));
    }
    let owner = input.owner.as_option().cloned().unwrap_or_default();
    let owner = ReleaseOwner {
        forest_organisation: owner.forest_organisation,
        project: owner.project,
        destination: owner.destination,
        ..ReleaseOwner::default()
    };
    owner.validate().map_err(refused)
}

pub(super) async fn prune_stacks(
    api: &StackApi,
    ctx: RequestContext,
    input: PruneStacksRequest,
) -> ServiceResult<PruneStacksResponse> {
    let caller = principal(&ctx)?;
    let org = api
        .member(
            &caller,
            &organisation(api, &caller, &input.organisation).await?,
            true,
        )
        .await?;
    admit(&ctx, &input)?;
    mutation(None, &input.idempotency_key, true)?;
    let owner = input.owner.as_option().cloned().unwrap_or_default();
    let request = Prune {
        actor: caller.account_id,
        org,
        forest_organisation: &owner.forest_organisation,
        project: &owner.project,
        destination: &owner.destination,
        inventory: &input.stacks,
        all: input.all,
        intent: &input.idempotency_key,
    };
    let pruned = prune::prune(&api.state, request).await.map_err(refused)?;
    Response::ok(PruneStacksResponse {
        deleted: pruned.deleted,
        kept: pruned.kept,
        ..Default::default()
    })
}

pub(super) async fn purge_orphan(
    api: &StackApi,
    ctx: RequestContext,
    input: &PurgeOrphanRequest,
) -> ServiceResult<PurgeOrphanResponse> {
    let caller = principal(&ctx)?;
    let org = api.member(&caller, &input.organisation, true).await?;
    changes(&ctx)?;
    let view = api
        .state
        .stacks()
        .purge_orphan(
            caller.account_id,
            org,
            &input.name,
            (!input.service.is_empty()).then_some(input.service.as_str()),
        )
        .await
        .map_err(failed)?;
    Response::ok(PurgeOrphanResponse {
        stack: MessageField::from(with_owner(&api.state, org, view).await?),
        ..Default::default()
    })
}
