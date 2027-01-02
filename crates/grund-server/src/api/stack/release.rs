use super::{
    StackApi, deploy_scope, failed,
    managed::{internal, with_owner},
    mutation, optional,
};
use crate::{
    api::Principal,
    services::{
        release_scope,
        stack_release::{self, Release, ReleaseError, ReleaseOwner},
        stacks::InputSecret,
        tokens::TokenCaller,
    },
    state::State,
};
use buffa::MessageField;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use grund_proto::grund::stack::v1::{self as proto, DeployStackRequest, DeployStackResponse};

#[cfg(test)]
mod tests;

pub(super) fn agree(
    requested: &str,
    artifact: &str,
    token: Option<&str>,
) -> Result<String, ConnectError> {
    let named = [requested, artifact]
        .into_iter()
        .filter(|name| !name.is_empty());
    let mut chosen = token.map(str::to_owned);
    for name in named {
        match chosen.as_deref() {
            Some(own) if own != name => {
                return Err(ConnectError::permission_denied(format!(
                    "the artifact names organisation {name}, but this release belongs to organisation {own}"
                )));
            }
            _ => chosen = Some(name.to_owned()),
        }
    }
    chosen.ok_or_else(|| ConnectError::invalid_argument("organisation is required"))
}

pub(super) fn refused(error: ReleaseError) -> ConnectError {
    match error {
        ReleaseError::Stack(error) => failed(error),
        ReleaseError::Invalid(message) => ConnectError::invalid_argument(message),
        ReleaseError::ForeignOwner(message) => ConnectError::permission_denied(message),
        ReleaseError::NoMachine(message) => ConnectError::failed_precondition(message),
    }
}

fn owner(message: &proto::StackOwner) -> ReleaseOwner {
    ReleaseOwner {
        forest_organisation: message.forest_organisation.clone(),
        project: message.project.clone(),
        destination: message.destination.clone(),
        release: message.release.clone(),
        commit: message.commit.clone(),
        prune: message.prune.unwrap_or(true),
    }
}

async fn organisation(
    state: &State,
    caller: &Principal,
    input: &DeployStackRequest,
    artifact: &str,
) -> Result<String, ConnectError> {
    let token = match caller.organisation_id {
        Some(id) => grund_store::organisations::slug_of(&state.pool, id)
            .await
            .map_err(|error| internal(error.into()))?,
        None => None,
    };
    agree(&input.organisation, artifact, token.as_deref())
}

pub(super) async fn deploy(
    api: &StackApi,
    ctx: &RequestContext,
    caller: &Principal,
    mut input: DeployStackRequest,
) -> ServiceResult<DeployStackResponse> {
    let message = input.owner.take().unwrap_or_default();
    let slug = organisation(&api.state, caller, &input, &message.organisation).await?;
    let org = api.member(caller, &slug, true).await?;
    if deploy_scope(ctx, &input)?.is_some() {
        return Err(ConnectError::permission_denied(
            "a declarative release needs a release or full token",
        ));
    }
    mutation(input.expected_version, &input.idempotency_key, true)?;
    let owner = owner(&message);
    let secrets = input.secrets.into_iter().map(|s| InputSecret {
        service: s.service,
        name: s.name,
        value: s.value,
    });
    let release = Release {
        actor: caller.account_id,
        org,
        slug: &slug,
        owner: &owner,
        intent: &input.idempotency_key,
        expected: input.expected_version,
        yaml: &input.yaml,
        service: optional(&input.service),
        refresh: optional(&input.refresh_template),
        secrets: secrets.collect(),
        confirmed_removals: input.confirmed_removals,
        release_token: release_scope::is_release(ctx.extensions().get::<TokenCaller>()),
    };
    let view = stack_release::release(&api.state, release)
        .await
        .map_err(refused)?;
    Response::ok(DeployStackResponse {
        unchanged: view.unchanged,
        stack: MessageField::from(with_owner(&api.state, org, view).await?),
        ..Default::default()
    })
}
