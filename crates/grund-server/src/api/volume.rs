//! VolumeService: every call resolves organisation membership and an app before
//! touching an app-owned volume. Only owners see deleted apps in their recovery
//! window. Foreign ids are not_found.
use crate::{
    api::{Principal, principal},
    services::{BackupsState, OrganisationsState, VolumesState, volumes::Operation},
    state::State,
};
use buffa::{Message, MessageField, MessageView};
use connectrpc::{ConnectError, RequestContext, Response, ServiceRequest, ServiceResult};
use grund_config::app::spec::VolumeSpec;
use grund_proto::grund::volume::v1::{
    self as proto, AcceptEmptyLostVolumeRequest, AcceptEmptyLostVolumeResponse,
    AttachVolumeRequest, AttachVolumeResponse, CreateVolumeRequest, CreateVolumeResponse,
    DeleteVolumeRequest, DeleteVolumeResponse, DetachVolumeRequest, DetachVolumeResponse,
    ExportBackupKeyRequest, ExportBackupKeyResponse, FreeVolumeRequest, FreeVolumeResponse,
    GetBackupDestinationRequest, GetBackupDestinationResponse, GetVolumeRequest, GetVolumeResponse,
    GetVolumeStatusRequest, GetVolumeStatusResponse, ListRecoveryPointsRequest,
    ListRecoveryPointsResponse, ListVolumesRequest, ListVolumesResponse, PurgeVolumeNowRequest,
    PurgeVolumeNowResponse, RestoreRecoveryPointRequest, RestoreRecoveryPointResponse,
    RestoreVolumeRequest, RestoreVolumeResponse, SetBackupDestinationRequest,
    SetBackupDestinationResponse, SetVolumeReclaimRequest, SetVolumeReclaimResponse, VolumeService,
};
use grund_store::{apps, organisations::Membership};
use ring::digest;
use uuid::Uuid;

mod convert;
mod cursor;
mod resources;

use convert::{backup_failed, destination, failed, message, timestamp};
use cursor::{decode_cursor, encode_cursor};

pub struct VolumeApi {
    state: State,
}
impl VolumeApi {
    pub fn new(state: State) -> Self {
        Self { state }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Manage,
    Owner,
    Purge,
}

impl VolumeApi {
    async fn member(
        &self,
        caller: &Principal,
        slug: &str,
        access: Access,
    ) -> Result<Membership, ConnectError> {
        let membership = self
            .state
            .organisations()
            .membership(slug, caller.account_id)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "volume membership lookup failed");
                ConnectError::internal("membership lookup failed")
            })?
            .filter(|m| caller.reaches(m.organisation_id))
            .ok_or_else(|| ConnectError::not_found("no such organisation"))?;
        if matches!(access, Access::Manage | Access::Purge)
            && !matches!(membership.role.as_str(), "owner" | "admin")
        {
            return Err(ConnectError::permission_denied(
                "only owners and admins change an app's storage",
            ));
        }
        if access == Access::Owner && membership.role != "owner" {
            return Err(ConnectError::permission_denied(
                "only the organisation owner may configure backup credentials or restore deleted volumes, or export the backup key",
            ));
        }
        Ok(membership)
    }
    async fn app(
        &self,
        caller: &Principal,
        slug: &str,
        app: &str,
        access: Access,
    ) -> Result<(Uuid, Uuid), ConnectError> {
        let member = self.member(caller, slug, access).await?;
        let row = apps::app_by_name(&self.state.pool, member.organisation_id, app)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "volume app lookup failed");
                ConnectError::internal("app lookup failed")
            })?;
        if let Some(row) = row {
            return Ok((member.organisation_id, row.app_id));
        }
        if matches!(member.role.as_str(), "owner" | "admin")
            && matches!(access, Access::Read | Access::Purge)
            && let Some(row) =
                apps::app_by_name_for_volume_purge(&self.state.pool, member.organisation_id, app)
                    .await
                    .map_err(|e| {
                        tracing::error!(error = %e, "restorable app lookup failed");
                        ConnectError::internal("app lookup failed")
                    })?
        {
            return Ok((member.organisation_id, row.app_id));
        }
        Err(ConnectError::not_found("no such app"))
    }
}

fn id(id: &str) -> Result<Uuid, ConnectError> {
    Uuid::parse_str(id)
        .map_err(|_| ConnectError::invalid_argument("volume and machine IDs must be UUIDs"))
}
fn key(key: &str) -> Result<(), ConnectError> {
    if key.is_empty() || key.len() > 128 || !key.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(ConnectError::invalid_argument(
            "idempotency_key must be 1-128 printable ASCII characters",
        ));
    }
    Ok(())
}
fn owned<'a, V: MessageView<'a>>(view: &V) -> Result<V::Owned, ConnectError> {
    view.to_owned_message()
        .map_err(|_| ConnectError::invalid_argument("request does not decode"))
}

#[allow(refining_impl_trait)]
impl VolumeService for VolumeApi {
    async fn list_volumes(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListVolumesRequest>,
    ) -> ServiceResult<ListVolumesResponse> {
        if request.app.is_empty() {
            return resources::list(self, &ctx, owned(&*request)?).await;
        }
        let caller = principal(&ctx)?;
        let (org, app) = self
            .app(&caller, request.organisation, request.app, Access::Read)
            .await?;
        let volumes = self.state.volumes().list(org, app).await.map_err(failed)?;
        Response::ok(ListVolumesResponse {
            volumes: volumes.iter().map(message).collect(),
            ..Default::default()
        })
    }
    async fn get_volume(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetVolumeRequest>,
    ) -> ServiceResult<GetVolumeResponse> {
        if request.app.is_empty() {
            return resources::get(self, &ctx, owned(&*request)?).await;
        }
        let caller = principal(&ctx)?;
        let (org, app) = self
            .app(&caller, request.organisation, request.app, Access::Read)
            .await?;
        let row = self
            .state
            .volumes()
            .get(org, app, id(request.volume_id)?)
            .await
            .map_err(failed)?;
        Response::ok(GetVolumeResponse {
            volume: MessageField::from(message(&row)),
            ..Default::default()
        })
    }
    async fn get_volume_status(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetVolumeStatusRequest>,
    ) -> ServiceResult<GetVolumeStatusResponse> {
        let caller = principal(&ctx)?;
        let (org, app) = self
            .app(&caller, request.organisation, request.app, Access::Read)
            .await?;
        let row = self
            .state
            .volumes()
            .get(org, app, id(request.volume_id)?)
            .await
            .map_err(failed)?;
        let mut volume = message(&row);
        if let Some((status, failure)) = self
            .state
            .backups()
            .restore_status(org, app, row.volume_id)
            .await
            .map_err(backup_failed)?
        {
            volume.restore_status = status;
            volume.restore_failure_class = failure.unwrap_or_default();
        }
        Response::ok(GetVolumeStatusResponse {
            volume: MessageField::from(volume),
            ..Default::default()
        })
    }
    async fn create_volume(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, CreateVolumeRequest>,
    ) -> ServiceResult<CreateVolumeResponse> {
        let caller = principal(&ctx)?;
        key(request.idempotency_key)?;
        if request.app.is_empty() {
            return resources::create(self, &ctx, owned(&*request)?).await;
        }
        let request: CreateVolumeRequest = owned(&*request)?;
        let hash = digest::digest(&digest::SHA256, &request.encode_to_vec());
        let (org, app) = self
            .app(&caller, &request.organisation, &request.app, Access::Manage)
            .await?;
        let row = self
            .state
            .volumes()
            .create(
                caller.account_id,
                org,
                app,
                VolumeSpec {
                    name: request.name,
                    path: request.path,
                    source: (!request.source.is_empty()).then_some(request.source),
                    size_gib: (request.size_gib != 0).then_some(request.size_gib),
                    backup: request.backup,
                    ..Default::default()
                },
                &request.idempotency_key,
                hash.as_ref(),
            )
            .await
            .map_err(failed)?;
        Response::ok(CreateVolumeResponse {
            volume: MessageField::from(message(&row)),
            ..Default::default()
        })
    }
    async fn attach_volume(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, AttachVolumeRequest>,
    ) -> ServiceResult<AttachVolumeResponse> {
        let caller = principal(&ctx)?;
        if request.app.is_empty() {
            key(request.idempotency_key)?;
            return resources::attach(self, &ctx, owned(&*request)?).await;
        }
        let (org, app) = self
            .app(&caller, request.organisation, request.app, Access::Manage)
            .await?;
        let row = self
            .state
            .volumes()
            .mutate(
                caller.account_id,
                org,
                app,
                id(request.volume_id)?,
                request.expected_version,
                Operation::Attach(id(request.machine_id)?),
            )
            .await
            .map_err(failed)?;
        Response::ok(AttachVolumeResponse {
            volume: MessageField::from(message(&row)),
            ..Default::default()
        })
    }
    async fn detach_volume(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, DetachVolumeRequest>,
    ) -> ServiceResult<DetachVolumeResponse> {
        let caller = principal(&ctx)?;
        if request.app.is_empty() {
            key(request.idempotency_key)?;
            return resources::detach(self, &ctx, owned(&*request)?).await;
        }
        let (org, app) = self
            .app(&caller, request.organisation, request.app, Access::Manage)
            .await?;
        let row = self
            .state
            .volumes()
            .mutate(
                caller.account_id,
                org,
                app,
                id(request.volume_id)?,
                request.expected_version,
                Operation::Detach,
            )
            .await
            .map_err(failed)?;
        Response::ok(DetachVolumeResponse {
            volume: MessageField::from(message(&row)),
            ..Default::default()
        })
    }
    async fn delete_volume(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, DeleteVolumeRequest>,
    ) -> ServiceResult<DeleteVolumeResponse> {
        if request.app.is_empty() {
            return resources::delete(self, &ctx, owned(&*request)?).await;
        }
        let caller = principal(&ctx)?;
        let (org, app) = self
            .app(&caller, request.organisation, request.app, Access::Manage)
            .await?;
        let row = self
            .state
            .volumes()
            .mutate(
                caller.account_id,
                org,
                app,
                id(request.volume_id)?,
                request.expected_version,
                Operation::Delete,
            )
            .await
            .map_err(failed)?;
        Response::ok(DeleteVolumeResponse {
            volume: MessageField::from(message(&row)),
            ..Default::default()
        })
    }
    async fn restore_volume(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, RestoreVolumeRequest>,
    ) -> ServiceResult<RestoreVolumeResponse> {
        if request.app.is_empty() {
            return resources::restore(self, &ctx, owned(&*request)?).await;
        }
        let caller = principal(&ctx)?;
        let (org, app) = self
            .app(&caller, request.organisation, request.app, Access::Owner)
            .await?;
        let row = self
            .state
            .volumes()
            .restore(
                caller.account_id,
                org,
                app,
                id(request.volume_id)?,
                request.expected_version,
            )
            .await
            .map_err(failed)?;
        Response::ok(RestoreVolumeResponse {
            volume: MessageField::from(message(&row)),
            ..Default::default()
        })
    }
    async fn free_volume(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, FreeVolumeRequest>,
    ) -> ServiceResult<FreeVolumeResponse> {
        resources::free(self, &ctx, owned(&*request)?).await
    }
    async fn set_volume_reclaim(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetVolumeReclaimRequest>,
    ) -> ServiceResult<SetVolumeReclaimResponse> {
        resources::set_reclaim(self, &ctx, owned(&*request)?).await
    }
    async fn accept_empty_lost_volume(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, AcceptEmptyLostVolumeRequest>,
    ) -> ServiceResult<AcceptEmptyLostVolumeResponse> {
        let caller = principal(&ctx)?;
        let (org, app) = self
            .app(&caller, request.organisation, request.app, Access::Owner)
            .await?;
        let row = self
            .state
            .volumes()
            .accept_empty_lost(
                caller.account_id,
                org,
                app,
                id(request.volume_id)?,
                request.expected_version,
                request.confirm_volume_name,
            )
            .await
            .map_err(failed)?;
        Response::ok(AcceptEmptyLostVolumeResponse {
            volume: MessageField::from(message(&row)),
            ..Default::default()
        })
    }
    async fn purge_volume_now(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, PurgeVolumeNowRequest>,
    ) -> ServiceResult<PurgeVolumeNowResponse> {
        let caller = principal(&ctx)?;
        let (org, app) = self
            .app(&caller, request.organisation, request.app, Access::Purge)
            .await?;
        let row = self
            .state
            .volumes()
            .purge_now(
                caller.account_id,
                org,
                app,
                id(request.volume_id)?,
                request.expected_version,
                request.reason.to_owned(),
            )
            .await
            .map_err(failed)?;
        Response::ok(PurgeVolumeNowResponse {
            volume: MessageField::from(message(&row)),
            ..Default::default()
        })
    }
    async fn set_backup_destination(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetBackupDestinationRequest>,
    ) -> ServiceResult<SetBackupDestinationResponse> {
        let caller = principal(&ctx)?;
        key(request.idempotency_key)?;
        let request: SetBackupDestinationRequest = owned(&*request)?;
        let hash = digest::digest(&digest::SHA256, &request.encode_to_vec());
        let (org, app) = self
            .app(&caller, &request.organisation, &request.app, Access::Owner)
            .await?;
        let view = self
            .state
            .backups()
            .setup(
                org,
                app,
                id(&request.volume_id)?,
                request.expected_version,
                &request.endpoint,
                &request.bucket,
                &request.access_key_id,
                &request.secret_access_key,
                &request.session_token,
                &request.idempotency_key,
                hash.as_ref(),
            )
            .await
            .map_err(backup_failed)?;
        Response::ok(SetBackupDestinationResponse {
            destination: MessageField::from(destination(view)),
            ..Default::default()
        })
    }
    async fn get_backup_destination(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetBackupDestinationRequest>,
    ) -> ServiceResult<GetBackupDestinationResponse> {
        let caller = principal(&ctx)?;
        let (org, app) = self
            .app(&caller, request.organisation, request.app, Access::Read)
            .await?;
        let view = self
            .state
            .backups()
            .get(org, app, id(request.volume_id)?)
            .await
            .map_err(backup_failed)?;
        Response::ok(GetBackupDestinationResponse {
            destination: MessageField::from(destination(view)),
            ..Default::default()
        })
    }
    async fn list_recovery_points(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListRecoveryPointsRequest>,
    ) -> ServiceResult<ListRecoveryPointsResponse> {
        let caller = principal(&ctx)?;
        let (org, app) = self
            .app(&caller, request.organisation, request.app, Access::Read)
            .await?;
        let volume = id(request.volume_id)?;
        let after = if request.page_token.is_empty() {
            None
        } else {
            Some(decode_cursor(
                &self.state.secret,
                request.page_token,
                org,
                app,
                volume,
            )?)
        };
        let points = self
            .state
            .backups()
            .list_points(org, app, volume)
            .await
            .map_err(backup_failed)?;
        let start = after.as_ref().map_or(Ok(0), |after| {
            points
                .iter()
                .position(|p| &p.snapshot_id == after)
                .map(|i| i + 1)
                .ok_or_else(|| ConnectError::invalid_argument("expired page token"))
        })?;
        let limit = if request.page_size <= 0 {
            50
        } else {
            request.page_size.min(100) as usize
        };
        let next_page_token = if points.len() > start + limit {
            encode_cursor(
                &self.state.secret,
                org,
                app,
                volume,
                &points[start + limit - 1].snapshot_id,
            )
        } else {
            String::new()
        };
        let points = points
            .into_iter()
            .skip(start)
            .take(limit)
            .map(|p| proto::RecoveryPoint {
                snapshot_id: p.snapshot_id,
                verified_at: timestamp(p.verified_at),
                completed_at: timestamp(p.completed_at),
                ..Default::default()
            })
            .collect();
        Response::ok(ListRecoveryPointsResponse {
            points,
            next_page_token,
            ..Default::default()
        })
    }
    async fn restore_recovery_point(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, RestoreRecoveryPointRequest>,
    ) -> ServiceResult<RestoreRecoveryPointResponse> {
        let caller = principal(&ctx)?;
        key(request.idempotency_key)?;
        if !request.confirm_new_volume {
            return Err(ConnectError::failed_precondition(
                "confirm_new_volume is required; restore only creates a new volume",
            ));
        }
        let request: RestoreRecoveryPointRequest = owned(&*request)?;
        let hash = digest::digest(&digest::SHA256, &request.encode_to_vec());
        let (org, app) = self
            .app(&caller, &request.organisation, &request.app, Access::Owner)
            .await?;
        let new_volume = Uuid::new_v5(&app, request.new_volume_name.as_bytes());
        let attempt = self
            .state
            .backups()
            .request_restore(
                org,
                app,
                id(&request.source_volume_id)?,
                &request.snapshot_id,
                new_volume,
                &request.new_volume_name,
                &request.target_container_path,
                id(&request.target_machine_id)?,
                request.expected_version,
                &request.idempotency_key,
                hash.as_ref(),
            )
            .await
            .map_err(backup_failed)?;
        let status = self
            .state
            .backups()
            .restore_attempt_status(org, app, id(&request.source_volume_id)?, attempt)
            .await
            .map_err(backup_failed)?
            .unwrap_or_else(|| "pending".into());
        Response::ok(RestoreRecoveryPointResponse {
            new_volume_id: new_volume.to_string(),
            attempt_id: attempt.to_string(),
            status,
            ..Default::default()
        })
    }
    async fn export_backup_key(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ExportBackupKeyRequest>,
    ) -> ServiceResult<ExportBackupKeyResponse> {
        let caller = principal(&ctx)?;
        let (org, app) = self
            .app(&caller, request.organisation, request.app, Access::Owner)
            .await?;
        let repository_password = self
            .state
            .backups()
            .export_key(org, app, id(request.volume_id)?)
            .await
            .map_err(backup_failed)?;
        Response::ok(ExportBackupKeyResponse {
            repository_password,
            ..Default::default()
        })
    }
}
