use connectrpc::{RequestContext, ServiceRequest, ServiceResult};
use grund_proto::grund::secret::v1::*;

pub(crate) struct UnusedSecrets;

#[allow(refining_impl_trait)]
impl SecretService for UnusedSecrets {
    async fn list_secrets(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, ListSecretsRequest>,
    ) -> ServiceResult<ListSecretsResponse> {
        unreachable!()
    }
    async fn set_secret(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, SetSecretRequest>,
    ) -> ServiceResult<SetSecretResponse> {
        unreachable!()
    }
    async fn rename_secret(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, RenameSecretRequest>,
    ) -> ServiceResult<RenameSecretResponse> {
        unreachable!()
    }
    async fn delete_secret(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, DeleteSecretRequest>,
    ) -> ServiceResult<DeleteSecretResponse> {
        unreachable!()
    }
    async fn prune_secret(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, PruneSecretRequest>,
    ) -> ServiceResult<PruneSecretResponse> {
        unreachable!()
    }
}
