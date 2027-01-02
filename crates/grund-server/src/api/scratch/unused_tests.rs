use connectrpc::{RequestContext, ServiceRequest, ServiceResult};
use grund_proto::grund::volume::v1::*;

pub(crate) struct UnusedScratchCopies;

#[allow(refining_impl_trait)]
impl ScratchCopyService for UnusedScratchCopies {
    async fn restore_scratch_copy(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, RestoreScratchCopyRequest>,
    ) -> ServiceResult<RestoreScratchCopyResponse> {
        unreachable!()
    }
    async fn list_scratch_copies(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, ListScratchCopiesRequest>,
    ) -> ServiceResult<ListScratchCopiesResponse> {
        unreachable!()
    }
    async fn renew_scratch_copy(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, RenewScratchCopyRequest>,
    ) -> ServiceResult<RenewScratchCopyResponse> {
        unreachable!()
    }
    async fn discard_scratch_copy(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, DiscardScratchCopyRequest>,
    ) -> ServiceResult<DiscardScratchCopyResponse> {
        unreachable!()
    }
}
