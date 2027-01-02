//! `grund.volume.v1.ScratchCopyService`: scratch copies of organisation
//! volumes (grund-docs design/volume-scratch-copies.md). Owners and admins,
//! by session or a token of scope full; deploy and release tokens never
//! reach it (`api::AUTHORIZATION`, `services::release_scope`).

use std::time::Duration;

use buffa::{Message, MessageField};
use connectrpc::{ConnectError, RequestContext, Response, ServiceRequest, ServiceResult};
use grund_proto::grund::volume::v1::{
    DiscardScratchCopyRequest, DiscardScratchCopyResponse, ListScratchCopiesRequest,
    ListScratchCopiesResponse, RenewScratchCopyRequest, RenewScratchCopyResponse,
    RestoreScratchCopyRequest, RestoreScratchCopyResponse, ScratchCopy, ScratchCopyService,
};
use grund_store::volume_copies::Copy;

use crate::{
    services::{
        BackupsState,
        backups::scratch::{ScratchError, ScratchRequest},
    },
    state::State,
};

mod answers;
#[cfg(test)]
pub(crate) mod unused_tests;

use answers::{audit_message, copy_message, manager, refused};

/// The service implementation.
pub struct ScratchCopyApi {
    state: State,
}

impl ScratchCopyApi {
    pub fn new(state: State) -> Self {
        Self { state }
    }
}

fn answered<P: buffa::ProtoBox<ScratchCopy>>(
    copy: Result<Copy, ScratchError>,
) -> Result<MessageField<ScratchCopy, P>, ConnectError> {
    Ok(MessageField::from(copy_message(copy.map_err(refused)?)))
}

fn optional(value: &str) -> Option<String> {
    Some(value.to_owned()).filter(|v| !v.is_empty())
}

fn request_of(r: &RestoreScratchCopyRequest) -> ScratchRequest {
    ScratchRequest {
        source: r.volume.clone(),
        snapshot: optional(&r.snapshot_id),
        name: optional(&r.name),
        stack: r.stack.clone(),
        ttl: Duration::from_secs(r.ttl_seconds.into()),
    }
}

#[allow(refining_impl_trait)]
impl ScratchCopyService for ScratchCopyApi {
    async fn restore_scratch_copy(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, RestoreScratchCopyRequest>,
    ) -> ServiceResult<RestoreScratchCopyResponse> {
        let r = request.to_owned_message();
        let caller = manager(&self.state, &ctx, &r.organisation).await?;
        if r.idempotency_key.is_empty() || r.idempotency_key.len() > 128 {
            return Err(ConnectError::invalid_argument(
                "idempotency_key must be 1 to 128 characters",
            ));
        }
        let hash = ring::digest::digest(&ring::digest::SHA256, &r.encode_to_vec());
        let receipt = (r.idempotency_key.as_str(), hash.as_ref());
        let backups = self.state.backups();
        let copy = backups.restore_scratch(caller, request_of(&r), receipt);
        Response::ok(RestoreScratchCopyResponse {
            copy: answered(copy.await)?,
            ..Default::default()
        })
    }

    async fn list_scratch_copies(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListScratchCopiesRequest>,
    ) -> ServiceResult<ListScratchCopiesResponse> {
        let (_, org) = manager(&self.state, &ctx, request.organisation).await?;
        let listed = self.state.backups().scratch_copies(org).await;
        let (copies, audit) = listed.map_err(refused)?;
        Response::ok(ListScratchCopiesResponse {
            copies: copies.into_iter().map(copy_message).collect(),
            audit: audit.into_iter().map(audit_message).collect(),
            ..Default::default()
        })
    }

    async fn renew_scratch_copy(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, RenewScratchCopyRequest>,
    ) -> ServiceResult<RenewScratchCopyResponse> {
        let caller = manager(&self.state, &ctx, request.organisation).await?;
        let ttl = Duration::from_secs(request.ttl_seconds.into());
        let backups = self.state.backups();
        let renewed = backups.renew_scratch(caller, request.volume, ttl).await;
        Response::ok(RenewScratchCopyResponse {
            copy: answered(renewed)?,
            ..Default::default()
        })
    }

    async fn discard_scratch_copy(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, DiscardScratchCopyRequest>,
    ) -> ServiceResult<DiscardScratchCopyResponse> {
        let caller = manager(&self.state, &ctx, request.organisation).await?;
        let backups = self.state.backups();
        let discarded = backups.discard_scratch(caller, request.volume).await;
        Response::ok(DiscardScratchCopyResponse {
            copy: answered(discarded)?,
            ..Default::default()
        })
    }
}
