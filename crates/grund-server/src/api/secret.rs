//! `grund.secret.v1.SecretService`: an organisation's secrets (grund-docs
//! design/org-secrets.md), the same as the dashboard's Secrets settings.
//! Members list; owners and admins set, rename, delete and prune
//! ([`crate::services::org_secrets::authorize`]). A session, or a token of
//! scope full in its own organisation; an app-limited token is refused.
//! No response or log line carries a value.

use crate::{
    api::secret_answers::{answer, member, secret_message},
    services::org_secrets::{KEEP_VERSIONS, OrgSecretsState},
    state::State,
};
use buffa::MessageField;
use connectrpc::{RequestContext, Response, ServiceRequest, ServiceResult};
use grund_proto::grund::secret::v1::{
    DeleteSecretRequest, DeleteSecretResponse, ListSecretsRequest, ListSecretsResponse,
    PruneSecretRequest, PruneSecretResponse, RenameSecretRequest, RenameSecretResponse,
    SecretService, SetSecretRequest, SetSecretResponse,
};

/// The service implementation.
pub struct SecretApi {
    state: State,
}

impl SecretApi {
    pub fn new(state: State) -> Self {
        Self { state }
    }
}

#[allow(refining_impl_trait)]
impl SecretService for SecretApi {
    async fn list_secrets(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListSecretsRequest>,
    ) -> ServiceResult<ListSecretsResponse> {
        let (_, membership) = member(&self.state, &ctx, request.organisation).await?;
        let secrets = answer(self.state.org_secrets().list(&membership).await)?;
        Response::ok(ListSecretsResponse {
            secrets: secrets.into_iter().map(secret_message).collect(),
            ..Default::default()
        })
    }

    async fn set_secret(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetSecretRequest>,
    ) -> ServiceResult<SetSecretResponse> {
        let (actor, membership) = member(&self.state, &ctx, request.organisation).await?;
        let secrets = self.state.org_secrets();
        let set = secrets.set(actor, &membership, request.name, request.value);
        let set = answer(set.await)?;
        Response::ok(SetSecretResponse {
            secret: MessageField::from(secret_message(set)),
            ..Default::default()
        })
    }

    async fn rename_secret(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, RenameSecretRequest>,
    ) -> ServiceResult<RenameSecretResponse> {
        let (actor, membership) = member(&self.state, &ctx, request.organisation).await?;
        let secrets = self.state.org_secrets();
        let renamed = secrets.rename(actor, &membership, request.name, request.new_name);
        answer(renamed.await)?;
        Response::ok(RenameSecretResponse::default())
    }

    async fn delete_secret(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, DeleteSecretRequest>,
    ) -> ServiceResult<DeleteSecretResponse> {
        let (actor, membership) = member(&self.state, &ctx, request.organisation).await?;
        answer(
            self.state
                .org_secrets()
                .delete(actor, &membership, request.name)
                .await,
        )?;
        Response::ok(DeleteSecretResponse::default())
    }

    async fn prune_secret(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, PruneSecretRequest>,
    ) -> ServiceResult<PruneSecretResponse> {
        let (actor, membership) = member(&self.state, &ctx, request.organisation).await?;
        let keep = Some(request.keep)
            .filter(|keep| *keep > 0)
            .unwrap_or(KEEP_VERSIONS);
        let secrets = self.state.org_secrets();
        let pruned = secrets.prune(actor, &membership, request.name, keep);
        let pruned = answer(pruned.await)?;
        Response::ok(PruneSecretResponse {
            pruned: pruned.into_iter().map(|v| v as u32).collect(),
            ..Default::default()
        })
    }
}

#[cfg(test)]
#[path = "secret_unused_tests.rs"]
mod unused;
#[cfg(test)]
pub(crate) use unused::UnusedSecrets;
