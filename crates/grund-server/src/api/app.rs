//! `grund.app.v1.AppService`: an organisation's apps (grund-docs
//! design/apps.md §3.2). Members get and list; owners and admins change.
//! An organisation the caller is not a member of, an organisation a token
//! is not for, and an app that is not the organisation's, are not_found
//! alike. A token acts as the account that made it, with that account's
//! role (`api::AUTHORIZATION` says which of these procedures it may call).

use buffa::{EnumValue, MessageField, MessageView};
use buffa_types::google::protobuf::Timestamp;
use chrono::{DateTime, Utc};
use connectrpc::{
    ConnectError, ErrorDetail, RequestContext, Response, ServiceRequest, ServiceResult,
};
use grund_config::app::spec::{
    AppSettings, AppSpec, CheckKind, CheckSpec, EnvVar, PortSpec, Protocol, SecretEnv,
    SettingsInput, StopSpec, VolumeSpec,
};
use grund_domain::app::{ExternalRelease, ReleaseSource};
use grund_proto::grund::app::v1::{
    self as proto, AppService, ApplyAppUpdateRequest, ApplyAppUpdateResponse,
    CheckAppUpdateRequest, CheckAppUpdateResponse, ConfigureAppRequest, ConfigureAppResponse,
    CreateAppRequest, CreateAppResponse, DeleteAppRequest, DeleteAppResponse, DeployRequest,
    DeployResponse, ErrorReason, GetAppRequest, GetAppResponse, GetAppUpdateRequest,
    GetAppUpdateResponse, ListAppsRequest, ListAppsResponse, ListReleasesRequest,
    ListReleasesResponse, ListRestorableAppsRequest, ListRestorableAppsResponse,
    PreviewDeployRequest, PreviewDeployResponse, RestoreAppRequest, RestoreAppResponse,
    RollbackRequest, RollbackResponse, ScaleRequest, ScaleResponse, SetSecretRequest,
    SetSecretResponse,
};
use grund_store::{apps::ReleaseRow, organisations::Membership};

use crate::services::deletion::{AppDeletion, Deletion};
use crate::{
    api::{Principal, principal},
    services::{
        OrganisationsState,
        apps::{AppView, AppsError, AppsState, DeployInput},
    },
    state::State,
};

/// The service implementation.
pub struct AppApi {
    state: State,
}

impl AppApi {
    pub fn new(state: State) -> Self {
        Self { state }
    }
}

fn timestamp<P: buffa::ProtoBox<Timestamp>>(at: DateTime<Utc>) -> MessageField<Timestamp, P> {
    Timestamp::from_unix(at.timestamp(), at.timestamp_subsec_nanos() as i32).into()
}

fn refusal(error: ConnectError, reason: &str) -> ConnectError {
    error.with_detail(ErrorDetail::from_message(
        "grund.app.v1.ErrorReason",
        &ErrorReason {
            reason: reason.to_string(),
            ..Default::default()
        },
    ))
}

fn app_refusal(error: ConnectError, cause: &AppsError) -> ConnectError {
    if let AppsError::NameReserved {
        deleted_at,
        purge_after,
        ..
    } = cause
    {
        return error.with_detail(ErrorDetail::from_message(
            "grund.app.v1.ErrorReason",
            &ErrorReason {
                reason: cause.reason().to_string(),
                deleted_at: timestamp(*deleted_at),
                purge_after: timestamp(*purge_after),
                ..Default::default()
            },
        ));
    }
    refusal(error, cause.reason())
}

fn failed(error: AppsError) -> ConnectError {
    let message = error.to_string();
    let base = match &error {
        AppsError::NotFound | AppsError::ReleaseNotFound => ConnectError::not_found(message),
        AppsError::VersionConflict | AppsError::UpdateStale => ConnectError::aborted(message),
        AppsError::ExternalReleaseConflict
        | AppsError::UpdateRequestConflict
        | AppsError::DomainConfiguration(_) => ConnectError::already_exists(message),
        AppsError::NameTaken
        | AppsError::StackOwned { .. }
        | AppsError::NameReserved { .. }
        | AppsError::AppLimit
        | AppsError::DomainRequired
        | AppsError::ExternalOwnerConflict
        | AppsError::UpdateRollout
        | AppsError::UpdateNoBase
        | AppsError::RestartRollout
        | AppsError::RestartNoBase
        | AppsError::UpdateNotOffered
        | AppsError::VolumeConfirmationRequired { .. } => {
            ConnectError::failed_precondition(message)
        }
        AppsError::Spec(_) | AppsError::ImageUnsupported(_) => {
            ConnectError::invalid_argument(message)
        }
        AppsError::ImageUnresolved(_) => ConnectError::failed_precondition(message),
        AppsError::RestartNotAllowed | AppsError::HostedAccessRequired => {
            ConnectError::permission_denied(message)
        }
        AppsError::Volume(error) => match error {
            crate::services::volumes::VolumesError::Internal(cause) => {
                tracing::error!(error = %format!("{cause:#}"), "app volume operation failed");
                ConnectError::internal("grund could not finish that")
            }
            _ => ConnectError::failed_precondition(message),
        },
        AppsError::Internal(cause) => {
            tracing::error!(error = %format!("{cause:#}"), "app API call failed");
            ConnectError::internal("grund could not finish that")
        }
    };
    app_refusal(base, &error)
}

/// The settings a request gives, `None` for each it leaves out.
pub fn settings_input(settings: Option<&proto::AppSettings>) -> SettingsInput {
    let Some(settings) = settings else {
        return SettingsInput::default();
    };
    let rollout = settings.rollout.as_option();
    SettingsInput {
        copies: Some(settings.copies).filter(|c| *c > 0),
        max_surge: rollout.and_then(|r| r.max_surge),
        max_unavailable: rollout.and_then(|r| r.max_unavailable),
        min_ready_seconds: rollout.and_then(|r| r.min_ready_seconds),
        ready_deadline_seconds: rollout.map(|r| r.ready_deadline_seconds).filter(|s| *s > 0),
        drain_seconds: rollout.and_then(|r| r.drain_seconds),
        machines: settings.machines.clone(),
        reschedule_after_seconds: Some(settings.reschedule_after_seconds).filter(|s| *s > 0),
        auto_rollback: settings.auto_rollback,
        ..placement_input(settings.placement.as_option())
    }
}

fn placement_input(placement: Option<&proto::Placement>) -> SettingsInput {
    let Some(placement) = placement else {
        return SettingsInput::default();
    };
    let mut labels: Vec<(String, String)> = placement
        .labels
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    labels.sort();
    SettingsInput {
        labels,
        kind: match placement.kind.as_known() {
            Some(proto::MachineKind::MACHINE_KIND_OWN) => "own".into(),
            Some(proto::MachineKind::MACHINE_KIND_HOSTED) => "hosted".into(),
            _ => String::new(),
        },
        spread_by: placement.spread_by.clone(),
        near: placement.near.clone(),
        apart: placement.apart.clone(),
        ..SettingsInput::default()
    }
}

/// The domain spec a request carries, before validation.
pub fn spec_input(spec: &proto::AppSpec) -> AppSpec {
    AppSpec {
        image: spec.image.clone(),
        command: spec.command.clone(),
        ports: spec
            .ports
            .iter()
            .map(|p| PortSpec {
                name: p.name.clone(),
                port: u16::try_from(p.port).unwrap_or(0),
                protocol: match p.protocol.as_known() {
                    Some(proto::Protocol::PROTOCOL_H2C) => Protocol::H2c,
                    Some(proto::Protocol::PROTOCOL_TCP) => Protocol::Tcp,
                    _ => Protocol::Http,
                },
                public: p.public,
            })
            .collect(),
        memory_mib: spec.resources.as_option().map_or(0, |r| r.memory_mib),
        cpu_millis: spec.resources.as_option().map_or(0, |r| r.cpu_millis),
        env: spec
            .env
            .iter()
            .map(|e| EnvVar {
                name: e.name.clone(),
                value: e.value.clone(),
            })
            .collect(),
        secrets: spec
            .secrets
            .iter()
            .map(|s| SecretEnv {
                env: s.env.clone(),
                secret: s.secret.clone(),
            })
            .collect(),
        check: spec.check.as_option().map(|c| CheckSpec {
            kind: match &c.kind {
                Some(proto::check::Kind::HttpPath(path)) => CheckKind::Http { path: path.clone() },
                Some(proto::check::Kind::Tcp(_)) => CheckKind::Tcp,
                None => CheckKind::Http {
                    path: String::new(),
                },
            },
            port: u16::try_from(c.port).unwrap_or(u16::MAX),
            interval_ms: c.interval_ms,
            timeout_ms: c.timeout_ms,
        }),
        stop: spec.stop.as_option().map_or(
            StopSpec {
                signal: String::new(),
                grace_seconds: 0,
            },
            |s| StopSpec {
                signal: s.signal.clone(),
                grace_seconds: s.grace_seconds,
            },
        ),
        volumes: spec
            .volumes
            .iter()
            .map(|v| VolumeSpec {
                name: v.name.clone(),
                path: v.path.clone(),
                source: (!v.source.is_empty()).then(|| v.source.clone()),
                size_gib: (v.size_gib != 0).then_some(v.size_gib),
                backup: v.backup,
                ..Default::default()
            })
            .collect(),
    }
}

/// The wire form of a spec.
pub fn spec_message(spec: &AppSpec) -> proto::AppSpec {
    proto::AppSpec {
        image: spec.image.clone(),
        command: spec.command.clone(),
        ports: spec
            .ports
            .iter()
            .map(|p| proto::Port {
                name: p.name.clone(),
                port: u32::from(p.port),
                protocol: match p.protocol {
                    Protocol::Http => proto::Protocol::PROTOCOL_HTTP,
                    Protocol::H2c => proto::Protocol::PROTOCOL_H2C,
                    Protocol::Tcp => proto::Protocol::PROTOCOL_TCP,
                }
                .into(),
                public: p.public,
                ..Default::default()
            })
            .collect(),
        resources: MessageField::from(proto::Resources {
            memory_mib: spec.memory_mib,
            cpu_millis: spec.cpu_millis,
            ..Default::default()
        }),
        env: spec
            .env
            .iter()
            .map(|e| proto::EnvVar {
                name: e.name.clone(),
                value: e.value.clone(),
                ..Default::default()
            })
            .collect(),
        secrets: spec
            .secrets
            .iter()
            .map(|s| proto::SecretEnv {
                env: s.env.clone(),
                secret: s.secret.clone(),
                ..Default::default()
            })
            .collect(),
        check: spec
            .check
            .as_ref()
            .map(|c| {
                MessageField::from(proto::Check {
                    kind: Some(match &c.kind {
                        CheckKind::Http { path } => proto::check::Kind::HttpPath(path.clone()),
                        CheckKind::Tcp => proto::check::Kind::Tcp(true),
                    }),
                    port: u32::from(c.port),
                    interval_ms: c.interval_ms,
                    timeout_ms: c.timeout_ms,
                    ..Default::default()
                })
            })
            .unwrap_or_default(),
        stop: MessageField::from(proto::Stop {
            signal: spec.stop.signal.clone(),
            grace_seconds: spec.stop.grace_seconds,
            ..Default::default()
        }),
        volumes: spec
            .volumes
            .iter()
            .map(|v| proto::VolumeSpec {
                name: v.name.clone(),
                path: v.path.clone(),
                source: v.source.clone().unwrap_or_default(),
                size_gib: v.size_gib.unwrap_or_default(),
                backup: v.backup,
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    }
}

fn settings_message(settings: &AppSettings) -> proto::AppSettings {
    proto::AppSettings {
        copies: settings.copies,
        rollout: MessageField::from(proto::Rollout {
            max_surge: Some(settings.rollout.max_surge),
            max_unavailable: Some(settings.rollout.max_unavailable),
            min_ready_seconds: Some(settings.rollout.min_ready_seconds),
            ready_deadline_seconds: settings.rollout.ready_deadline_seconds,
            drain_seconds: Some(settings.rollout.drain_seconds),
            ..Default::default()
        }),
        machines: settings.machines.clone(),
        reschedule_after_seconds: settings.reschedule_after_seconds,
        auto_rollback: Some(settings.auto_rollback),
        placement: MessageField::from(placement_message(&settings.placement)),
        ..Default::default()
    }
}

fn placement_message(rules: &grund_config::app::spec::PlacementRules) -> proto::Placement {
    proto::Placement {
        labels: rules
            .labels
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        kind: match rules.kind {
            Some(grund_config::app::spec::MachineKind::Own) => proto::MachineKind::MACHINE_KIND_OWN,
            Some(grund_config::app::spec::MachineKind::Hosted) => {
                proto::MachineKind::MACHINE_KIND_HOSTED
            }
            None => proto::MachineKind::MACHINE_KIND_UNSPECIFIED,
        }
        .into(),
        spread_by: rules.spread_by.clone().unwrap_or_default(),
        near: rules.near.clone(),
        apart: rules.apart.clone(),
        ..Default::default()
    }
}

fn observed_state(state: Option<&str>) -> EnumValue<proto::ObservedState> {
    match state {
        Some("pulling") => proto::ObservedState::OBSERVED_STATE_PULLING,
        Some("starting") => proto::ObservedState::OBSERVED_STATE_STARTING,
        Some("running") => proto::ObservedState::OBSERVED_STATE_RUNNING,
        Some("exited") => proto::ObservedState::OBSERVED_STATE_EXITED,
        Some("failed") => proto::ObservedState::OBSERVED_STATE_FAILED,
        Some("refused") => proto::ObservedState::OBSERVED_STATE_REFUSED,
        _ => proto::ObservedState::OBSERVED_STATE_UNSPECIFIED,
    }
    .into()
}

fn rollout_message(rollout: &serde_json::Value) -> Option<proto::RolloutStatus> {
    let at = |key: &str| {
        rollout[key]
            .as_str()
            .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
            .map(|t| timestamp(t.with_timezone(&Utc)))
            .unwrap_or_default()
    };
    Some(proto::RolloutStatus {
        rollout_id: rollout["rollout_id"].as_str()?.to_string(),
        from_release: rollout["from"].as_u64().unwrap_or(0) as u32,
        to_release: rollout["to"].as_u64()? as u32,
        state: match rollout["state"].as_str() {
            Some("in_progress") => proto::RolloutState::ROLLOUT_STATE_IN_PROGRESS,
            Some("succeeded") => proto::RolloutState::ROLLOUT_STATE_SUCCEEDED,
            Some("failed") => proto::RolloutState::ROLLOUT_STATE_FAILED,
            Some("superseded") => proto::RolloutState::ROLLOUT_STATE_SUPERSEDED,
            _ => proto::RolloutState::ROLLOUT_STATE_UNSPECIFIED,
        }
        .into(),
        reason: rollout["reason"].as_str().unwrap_or_default().to_string(),
        started_at: at("started_at"),
        ended_at: at("ended_at"),
        ..Default::default()
    })
}

fn public_replica_machine_id(
    machine_id: uuid::Uuid,
    pool: Option<&str>,
    placed_at: DateTime<Utc>,
    leases: &[(uuid::Uuid, uuid::Uuid, DateTime<Utc>)],
) -> String {
    if pool == Some("organisation") {
        return machine_id.to_string();
    }
    leases
        .iter()
        .find(|(_, leased_machine, since)| *leased_machine == machine_id && *since <= placed_at)
        .map(|(public_id, _, _)| public_id.to_string())
        .unwrap_or_default()
}

/// The wire form of an app.
pub fn app_message(
    view: &AppView,
    leases: &[(uuid::Uuid, uuid::Uuid, DateTime<Utc>)],
) -> proto::App {
    let now = Utc::now();
    let row = &view.row;
    proto::App {
        app_id: row.app_id.to_string(),
        name: row.name.clone(),
        settings: MessageField::from(settings_message(&row.settings.0)),
        current_release: row.current_release.unwrap_or(0) as u32,
        rollout: row
            .rollout
            .as_ref()
            .and_then(rollout_message)
            .map(MessageField::from)
            .unwrap_or_default(),
        replicas: view
            .replicas
            .iter()
            .map(|r| proto::Replica {
                replica_id: r.replica_id.to_string(),
                slot: r.slot as u32,
                release: r.release as u32,
                machine_id: public_replica_machine_id(
                    r.machine_id,
                    r.machine_pool.as_deref(),
                    r.placed_at,
                    leases,
                ),
                machine_name: r.machine_name.clone().unwrap_or_default(),
                state: match r.state.as_str() {
                    "draining" => proto::ReplicaState::REPLICA_STATE_DRAINING,
                    _ => proto::ReplicaState::REPLICA_STATE_RUNNING,
                }
                .into(),
                observed: MessageField::from(proto::ReplicaObservation {
                    state: observed_state(r.observed_state.as_deref()),
                    ready: r.ready.unwrap_or(false),
                    ready_since: r.ready_since.map(timestamp).unwrap_or_default(),
                    restarts: r.restarts.unwrap_or(0).max(0) as u32,
                    last_exit_code: r.last_exit_code.unwrap_or(0),
                    reason: r.reason.clone().unwrap_or_default(),
                    observed_at: r.observed_at.map(timestamp).unwrap_or_default(),
                    machine_connected: r
                        .last_seen_at
                        .is_some_and(|seen| now - seen <= chrono::Duration::seconds(30)),
                    ..Default::default()
                }),
                placed_at: timestamp(r.placed_at),
                ..Default::default()
            })
            .collect(),
        waiting: row
            .waiting
            .as_array()
            .map(|waiting| {
                waiting
                    .iter()
                    .map(|w| proto::Waiting {
                        slot: w["slot"].as_u64().unwrap_or(0) as u32,
                        reason: w["reason"].as_str().unwrap_or_default().to_string(),
                        message: w["message"].as_str().unwrap_or_default().to_string(),
                        ..Default::default()
                    })
                    .collect()
            })
            .unwrap_or_default(),
        secrets: view
            .secrets
            .iter()
            .map(|(name, version, at)| proto::SecretInfo {
                name: name.clone(),
                version: *version as u32,
                updated_at: timestamp(*at),
                ..Default::default()
            })
            .collect(),
        created_at: timestamp(row.created_at),
        halted: row.halted,
        version: row.stream_version,
        lost_volumes: row
            .lost_volumes
            .0
            .iter()
            .map(|loss| proto::LostVolume {
                volume_id: loss.volume_id.to_string(),
                name: loss.name.clone(),
                host_name: loss.host_name.clone(),
                lost_at: timestamp(loss.lost_at),
                snapshot_id: loss.snapshot_id.clone().unwrap_or_default(),
                empty_replacement_accepted: loss.empty_replacement_accepted,
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    }
}

/// The wire form of a release.
pub fn release_message(row: &ReleaseRow) -> proto::Release {
    proto::Release {
        number: row.number as u32,
        spec: MessageField::from(spec_message(&row.spec.0)),
        image_digest: row.image_digest.clone(),
        platforms: row.platforms.0.clone(),
        secret_versions: row
            .secret_versions
            .0
            .iter()
            .map(|s| proto::SecretInfo {
                name: s.name.clone(),
                version: s.version,
                ..Default::default()
            })
            .collect(),
        source: match row.source.as_str() {
            "dashboard" => proto::ReleaseSource::RELEASE_SOURCE_DASHBOARD,
            "api" => proto::ReleaseSource::RELEASE_SOURCE_API,
            "file" => proto::ReleaseSource::RELEASE_SOURCE_FILE,
            "rollback" => proto::ReleaseSource::RELEASE_SOURCE_ROLLBACK,
            _ => proto::ReleaseSource::RELEASE_SOURCE_UNSPECIFIED,
        }
        .into(),
        rollback_of: row.rollback_of.unwrap_or(0) as u32,
        created_by: row.created_by_name.clone().unwrap_or_default(),
        created_at: timestamp(row.created_at),
        outcome: match row.outcome.as_deref() {
            Some("rolling_out") => proto::ReleaseOutcome::RELEASE_OUTCOME_ROLLING_OUT,
            Some("live") => proto::ReleaseOutcome::RELEASE_OUTCOME_LIVE,
            Some("replaced") => proto::ReleaseOutcome::RELEASE_OUTCOME_REPLACED,
            Some("failed") => proto::ReleaseOutcome::RELEASE_OUTCOME_FAILED,
            Some("superseded") => proto::ReleaseOutcome::RELEASE_OUTCOME_SUPERSEDED,
            _ => proto::ReleaseOutcome::RELEASE_OUTCOME_UNSPECIFIED,
        }
        .into(),
        reason: row.reason.clone().unwrap_or_default(),
        ended_at: row.ended_at.map(timestamp).unwrap_or_default(),
        ..Default::default()
    }
}

fn update_message(update: crate::services::apps::ImageUpdate) -> proto::AppUpdate {
    use grund_domain::app::updates::{CandidateKind, UpdateState};
    proto::AppUpdate {
        checked_at: update.checked_at.map(timestamp).unwrap_or_default(),
        base_release: update.base_release,
        current_image: update.current_image,
        current_digest: update.current_digest,
        state: match update.state {
            UpdateState::NotChecked => proto::AppUpdateState::APP_UPDATE_STATE_NOT_CHECKED,
            UpdateState::Current => proto::AppUpdateState::APP_UPDATE_STATE_CURRENT,
            UpdateState::Available => proto::AppUpdateState::APP_UPDATE_STATE_AVAILABLE,
            UpdateState::Pinned => proto::AppUpdateState::APP_UPDATE_STATE_PINNED,
            UpdateState::Error => proto::AppUpdateState::APP_UPDATE_STATE_ERROR,
        }
        .into(),
        candidates: update
            .candidates
            .into_iter()
            .map(|candidate| proto::AppUpdateCandidate {
                reference: candidate.reference,
                digest: candidate.digest,
                kind: match candidate.kind {
                    CandidateKind::Tag => {
                        proto::AppUpdateCandidateKind::APP_UPDATE_CANDIDATE_KIND_TAG
                    }
                    CandidateKind::Catalogue => {
                        proto::AppUpdateCandidateKind::APP_UPDATE_CANDIDATE_KIND_CATALOGUE
                    }
                }
                .into(),
                label: candidate.label,
                ..Default::default()
            })
            .collect(),
        reason: update.reason,
        ..Default::default()
    }
}

fn deploy_change(
    changes: &mut Vec<proto::DeployChange>,
    field: &str,
    before: serde_json::Value,
    after: serde_json::Value,
) {
    if before != after {
        changes.push(proto::DeployChange {
            field: field.to_string(),
            before_json: before.to_string(),
            after_json: after.to_string(),
            ..Default::default()
        });
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Manage,
}

impl AppApi {
    async fn member(
        &self,
        caller: &Principal,
        slug: &str,
        needed: Access,
    ) -> Result<Membership, ConnectError> {
        let membership = self
            .state
            .organisations()
            .membership(slug, caller.account_id)
            .await
            .map_err(|e| failed(AppsError::Internal(e)))?
            .filter(|m| caller.reaches(m.organisation_id))
            .ok_or_else(|| ConnectError::not_found("no such organisation"))?;
        if needed == Access::Manage && !matches!(membership.role.as_str(), "owner" | "admin") {
            return Err(ConnectError::permission_denied(
                "only owners and admins change an organisation's apps",
            ));
        }
        Ok(membership)
    }

    async fn machine_aliases(
        &self,
        organisation_id: uuid::Uuid,
    ) -> Result<Vec<(uuid::Uuid, uuid::Uuid, DateTime<Utc>)>, ConnectError> {
        let mut aliases = Vec::new();
        for extension in self.state.extensions.iter() {
            aliases.extend(
                extension
                    .vm_aliases(&self.state, organisation_id)
                    .await
                    .map_err(|error| failed(AppsError::Internal(error)))?,
            );
        }
        Ok(aliases)
    }

    async fn customer_app(
        &self,
        organisation_id: uuid::Uuid,
        view: &AppView,
    ) -> Result<proto::App, ConnectError> {
        let history = if view.replicas.is_empty() {
            Vec::new()
        } else {
            self.machine_aliases(organisation_id).await?
        };
        Ok(app_message(view, &history))
    }
}

fn owned<'a, V: MessageView<'a>>(view: &V) -> Result<V::Owned, ConnectError> {
    view.to_owned_message()
        .map_err(|_| ConnectError::invalid_argument("the request does not decode"))
}

#[allow(refining_impl_trait)]
impl AppService for AppApi {
    async fn get_app_update(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetAppUpdateRequest>,
    ) -> ServiceResult<GetAppUpdateResponse> {
        let caller = principal(&ctx)?;
        let membership = self
            .member(&caller, request.organisation, Access::Read)
            .await?;
        caller.check_app(request.name)?;
        let update = self
            .state
            .apps()
            .get_update(membership.organisation_id, request.name)
            .await
            .map_err(failed)?;
        Response::ok(GetAppUpdateResponse {
            update: MessageField::from(update_message(update)),
            ..Default::default()
        })
    }

    async fn check_app_update(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, CheckAppUpdateRequest>,
    ) -> ServiceResult<CheckAppUpdateResponse> {
        let caller = principal(&ctx)?;
        let membership = self
            .member(&caller, request.organisation, Access::Manage)
            .await?;
        caller.check_app(request.name)?;
        let update = self
            .state
            .apps()
            .check_update(membership.organisation_id, request.name)
            .await
            .map_err(failed)?;
        Response::ok(CheckAppUpdateResponse {
            update: MessageField::from(update_message(update)),
            ..Default::default()
        })
    }

    async fn apply_app_update(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ApplyAppUpdateRequest>,
    ) -> ServiceResult<ApplyAppUpdateResponse> {
        let caller = principal(&ctx)?;
        let request: ApplyAppUpdateRequest = owned(&*request)?;
        let membership = self
            .member(&caller, &request.organisation, Access::Manage)
            .await?;
        caller.check_app(&request.name)?;
        let release = self
            .state
            .apps()
            .apply_update(
                caller.account_id,
                membership.organisation_id,
                &request.name,
                crate::services::apps::ApplyImageUpdate {
                    base_release: request.base_release,
                    base_digest: request.base_digest,
                    target_reference: request.target_reference,
                    target_digest: request.target_digest,
                    request_id: request.idempotency_key,
                    source: ReleaseSource::Api,
                },
            )
            .await
            .map_err(failed)?;
        Response::ok(ApplyAppUpdateResponse {
            release: MessageField::from(release_message(&release)),
            ..Default::default()
        })
    }

    async fn create_app(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, CreateAppRequest>,
    ) -> ServiceResult<CreateAppResponse> {
        let caller = principal(&ctx)?;
        let request: CreateAppRequest = owned(&*request)?;
        let membership = self
            .member(&caller, &request.organisation, Access::Manage)
            .await?;
        caller.check_app(&request.name)?;
        let view = self
            .state
            .apps()
            .create(
                caller.account_id,
                membership.organisation_id,
                &request.name,
                settings_input(request.settings.as_option()),
            )
            .await
            .map_err(failed)?;
        Response::ok(CreateAppResponse {
            app: MessageField::from(self.customer_app(membership.organisation_id, &view).await?),
            ..Default::default()
        })
    }

    async fn get_app(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetAppRequest>,
    ) -> ServiceResult<GetAppResponse> {
        let caller = principal(&ctx)?;
        let membership = self
            .member(&caller, request.organisation, Access::Read)
            .await?;
        caller.check_app(request.name)?;
        let view = self
            .state
            .apps()
            .get(membership.organisation_id, request.name)
            .await
            .map_err(failed)?;
        Response::ok(GetAppResponse {
            app: MessageField::from(self.customer_app(membership.organisation_id, &view).await?),
            ..Default::default()
        })
    }

    async fn list_apps(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListAppsRequest>,
    ) -> ServiceResult<ListAppsResponse> {
        let caller = principal(&ctx)?;
        let membership = self
            .member(&caller, request.organisation, Access::Read)
            .await?;
        let views: Vec<_> = self
            .state
            .apps()
            .list(membership.organisation_id)
            .await
            .map_err(failed)?
            .into_iter()
            .filter(|view| caller.reaches_app(&view.row.name))
            .collect();
        let history = if views.iter().any(|view| !view.replicas.is_empty()) {
            self.machine_aliases(membership.organisation_id).await?
        } else {
            Vec::new()
        };
        let mut stacks = self
            .state
            .apps()
            .stack_owners(membership.organisation_id)
            .await
            .map_err(failed)?;
        Response::ok(ListAppsResponse {
            apps: views
                .iter()
                .map(|view| {
                    let mut app = app_message(view, &history);
                    if let Some(owner) = stacks.remove(&view.row.app_id) {
                        app.stack = owner.name;
                        app.service = owner.service;
                    }
                    app
                })
                .collect(),
            ..Default::default()
        })
    }

    async fn list_restorable_apps(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListRestorableAppsRequest>,
    ) -> ServiceResult<ListRestorableAppsResponse> {
        let caller = principal(&ctx)?;
        let membership = self
            .member(&caller, request.organisation, Access::Read)
            .await?;
        if membership.role != "owner" {
            return Err(ConnectError::permission_denied(
                "only the organisation owner may view deleted apps",
            ));
        }
        let rows: Vec<_> = self
            .state
            .apps()
            .restorable(membership.organisation_id)
            .await
            .map_err(failed)?
            .into_iter()
            .filter(|row| caller.reaches_app(&row.name))
            .collect();
        Response::ok(ListRestorableAppsResponse {
            apps: rows
                .into_iter()
                .map(|row| proto::RestorableApp {
                    name: row.name,
                    purge_after: row.purge_after.map(timestamp).unwrap_or_default(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        })
    }

    async fn preview_deploy(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, PreviewDeployRequest>,
    ) -> ServiceResult<PreviewDeployResponse> {
        let caller = principal(&ctx)?;
        let request: PreviewDeployRequest = owned(&*request)?;
        let membership = self
            .member(&caller, &request.organisation, Access::Manage)
            .await?;
        caller.check_app(&request.name)?;
        let input = match &request.source {
            Some(proto::preview_deploy_request::Source::Spec(spec)) => {
                DeployInput::Spec(spec_input(spec))
            }
            Some(proto::preview_deploy_request::Source::GrundYaml(text)) => {
                DeployInput::File(text.clone())
            }
            None => {
                return Err(refusal(
                    ConnectError::invalid_argument("give a spec or a grund.yaml"),
                    "spec_invalid",
                ));
            }
        };
        let plan = self
            .state
            .apps()
            .plan_deploy(
                caller.account_id,
                membership.organisation_id,
                &request.name,
                input,
                request.create_if_missing,
            )
            .await
            .map_err(failed)?;
        let old = plan.previous.as_ref();
        let desired = &plan.release;
        let mut changes = Vec::new();
        deploy_change(
            &mut changes,
            "image",
            serde_json::json!(old.map(|r| (&r.spec.0.image, &r.image_digest))),
            serde_json::json!((&desired.spec.0.image, &desired.image_digest)),
        );
        deploy_change(
            &mut changes,
            "env",
            serde_json::json!(old.map(|r| &r.spec.0.env)),
            serde_json::json!(&desired.spec.0.env),
        );
        deploy_change(
            &mut changes,
            "secrets",
            serde_json::json!(old.map(|r| &r.secret_versions.0)),
            serde_json::json!(&desired.secret_versions.0),
        );
        deploy_change(
            &mut changes,
            "copies",
            serde_json::json!(plan.old_settings.as_ref().map(|s| s.copies)),
            serde_json::json!(plan.settings.copies),
        );
        deploy_change(
            &mut changes,
            "placement",
            serde_json::json!(plan.old_settings.as_ref().map(|s| &s.placement)),
            serde_json::json!(&plan.settings.placement),
        );
        deploy_change(
            &mut changes,
            "volumes",
            serde_json::json!(old.map(|r| &r.spec.0.volumes)),
            serde_json::json!(&desired.spec.0.volumes),
        );
        deploy_change(
            &mut changes,
            "ports",
            serde_json::json!(old.map(|r| &r.spec.0.ports)),
            serde_json::json!(&desired.spec.0.ports),
        );
        deploy_change(
            &mut changes,
            "check",
            serde_json::json!(old.and_then(|r| r.spec.0.check.as_ref())),
            serde_json::json!(&desired.spec.0.check),
        );
        let mut expected_domains = request.domains;
        expected_domains.sort();
        if expected_domains.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(refusal(
                ConnectError::invalid_argument("duplicate desired domain"),
                "spec_invalid",
            ));
        }
        deploy_change(
            &mut changes,
            "domains",
            serde_json::json!(plan.domains),
            serde_json::json!(expected_domains),
        );
        Response::ok(PreviewDeployResponse {
            creates_app: plan.creates_app,
            expected_version: plan.expected_version,
            release: MessageField::from(release_message(desired)),
            changes,
            ..Default::default()
        })
    }

    async fn deploy(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, DeployRequest>,
    ) -> ServiceResult<DeployResponse> {
        let caller = principal(&ctx)?;
        let request: DeployRequest = owned(&*request)?;
        let membership = self
            .member(&caller, &request.organisation, Access::Manage)
            .await?;
        caller.check_app(&request.name)?;
        let origin = request
            .external_release
            .as_option()
            .map(|external| {
                let valid = |value: &str| {
                    (1..=128).contains(&value.len())
                        && value
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
                };
                if !valid(&external.forest_organisation)
                    || !valid(&external.destination)
                    || !valid(&external.project)
                {
                    return Err(refusal(
                        ConnectError::invalid_argument("invalid external release identity"),
                        "external_release_invalid",
                    ));
                }
                let intent_id = uuid::Uuid::parse_str(&external.intent_id).map_err(|_| {
                    refusal(
                        ConnectError::invalid_argument("invalid external intent_id"),
                        "external_release_invalid",
                    )
                })?;
                let artifact_id = uuid::Uuid::parse_str(&external.artifact_id).map_err(|_| {
                    refusal(
                        ConnectError::invalid_argument("invalid external artifact_id"),
                        "external_release_invalid",
                    )
                })?;
                Ok(ExternalRelease {
                    forest_organisation: external.forest_organisation.clone(),
                    destination: external.destination.clone(),
                    project: external.project.clone(),
                    intent_id,
                    artifact_id,
                    request_digest: [0; 32],
                })
            })
            .transpose()?;
        let input = match &request.source {
            Some(proto::deploy_request::Source::Spec(spec)) => DeployInput::Spec(spec_input(spec)),
            Some(proto::deploy_request::Source::GrundYaml(text)) => DeployInput::File(text.clone()),
            None => {
                return Err(refusal(
                    ConnectError::invalid_argument("give a spec or a grund.yaml"),
                    "spec_invalid",
                ));
            }
        };
        let apps = self.state.apps();
        let release = if request.dry_run {
            if origin.is_some() {
                return Err(refusal(
                    ConnectError::invalid_argument("use PreviewDeploy for an external plan"),
                    "external_release_invalid",
                ));
            }
            apps.preview_deploy(
                caller.account_id,
                membership.organisation_id,
                &request.name,
                input,
                ReleaseSource::Api,
                &request.note,
            )
            .await
        } else if let Some(origin) = origin {
            apps.deploy_external(
                caller.account_id,
                membership.organisation_id,
                &request.name,
                input,
                &request.note,
                origin,
                request.expected_version,
            )
            .await
        } else if let Some(expected) = request.expected_version {
            apps.deploy_expected(
                caller.account_id,
                membership.organisation_id,
                &request.name,
                input,
                ReleaseSource::Api,
                &request.note,
                expected,
            )
            .await
        } else {
            apps.deploy(
                caller.account_id,
                membership.organisation_id,
                &request.name,
                input,
                ReleaseSource::Api,
                &request.note,
            )
            .await
        }
        .map_err(failed)?;
        Response::ok(DeployResponse {
            release: MessageField::from(release_message(&release)),
            ..Default::default()
        })
    }

    async fn list_releases(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListReleasesRequest>,
    ) -> ServiceResult<ListReleasesResponse> {
        let caller = principal(&ctx)?;
        let membership = self
            .member(&caller, request.organisation, Access::Read)
            .await?;
        caller.check_app(request.name)?;
        let releases = self
            .state
            .apps()
            .releases(membership.organisation_id, request.name)
            .await
            .map_err(failed)?;
        Response::ok(ListReleasesResponse {
            releases: releases.iter().map(release_message).collect(),
            ..Default::default()
        })
    }

    async fn rollback(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, RollbackRequest>,
    ) -> ServiceResult<RollbackResponse> {
        let caller = principal(&ctx)?;
        let membership = self
            .member(&caller, request.organisation, Access::Manage)
            .await?;
        caller.check_app(request.name)?;
        let release = self
            .state
            .apps()
            .rollback(
                caller.account_id,
                membership.organisation_id,
                request.name,
                request.release,
            )
            .await
            .map_err(failed)?;
        Response::ok(RollbackResponse {
            release: MessageField::from(release_message(&release)),
            ..Default::default()
        })
    }

    async fn scale(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ScaleRequest>,
    ) -> ServiceResult<ScaleResponse> {
        let caller = principal(&ctx)?;
        let membership = self
            .member(&caller, request.organisation, Access::Manage)
            .await?;
        caller.check_app(request.name)?;
        let view = self
            .state
            .apps()
            .scale(
                caller.account_id,
                membership.organisation_id,
                request.name,
                request.copies,
            )
            .await
            .map_err(failed)?;
        Response::ok(ScaleResponse {
            app: MessageField::from(self.customer_app(membership.organisation_id, &view).await?),
            ..Default::default()
        })
    }

    async fn configure_app(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ConfigureAppRequest>,
    ) -> ServiceResult<ConfigureAppResponse> {
        let caller = principal(&ctx)?;
        let request: ConfigureAppRequest = owned(&*request)?;
        let membership = self
            .member(&caller, &request.organisation, Access::Manage)
            .await?;
        caller.check_app(&request.name)?;
        let view = self
            .state
            .apps()
            .configure(
                caller.account_id,
                membership.organisation_id,
                &request.name,
                settings_input(request.settings.as_option()),
            )
            .await
            .map_err(failed)?;
        Response::ok(ConfigureAppResponse {
            app: MessageField::from(self.customer_app(membership.organisation_id, &view).await?),
            ..Default::default()
        })
    }

    async fn set_secret(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetSecretRequest>,
    ) -> ServiceResult<SetSecretResponse> {
        let caller = principal(&ctx)?;
        let membership = self
            .member(&caller, request.organisation, Access::Manage)
            .await?;
        caller.check_app(request.name)?;
        let (name, version, at) = self
            .state
            .apps()
            .set_secret(
                caller.account_id,
                membership.organisation_id,
                request.name,
                request.secret,
                request.value,
            )
            .await
            .map_err(failed)?;
        Response::ok(SetSecretResponse {
            secret: MessageField::from(proto::SecretInfo {
                name,
                version: version as u32,
                updated_at: timestamp(at),
                ..Default::default()
            }),
            ..Default::default()
        })
    }

    async fn delete_app(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, DeleteAppRequest>,
    ) -> ServiceResult<DeleteAppResponse> {
        let caller = principal(&ctx)?;
        let membership = self
            .member(&caller, request.organisation, Access::Manage)
            .await?;
        caller.check_app(request.name)?;
        let purge_after = self
            .state
            .apps()
            .delete_with(
                AppDeletion {
                    actor: caller.account_id,
                    organisation_id: membership.organisation_id,
                    name: request.name,
                    confirm_volume_count: request.confirm_volume_count,
                },
                request.delete_volumes,
            )
            .await
            .map_err(failed)?;
        Response::ok(DeleteAppResponse {
            purge_after: timestamp(purge_after),
            ..Default::default()
        })
    }
    async fn restore_app(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, RestoreAppRequest>,
    ) -> ServiceResult<RestoreAppResponse> {
        let caller = principal(&ctx)?;
        let membership = self
            .member(&caller, request.organisation, Access::Manage)
            .await?;
        caller.check_app(request.name)?;
        if membership.role != "owner" {
            return Err(ConnectError::permission_denied(
                "only the organisation owner may restore deleted apps",
            ));
        }
        self.state
            .apps()
            .restore(caller.account_id, membership.organisation_id, request.name)
            .await
            .map_err(failed)?;
        Response::ok(RestoreAppResponse::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stack_ownership_refusals_expose_identity_without_changing_the_error_contract() {
        let stack_id = uuid::Uuid::from_u128(42);
        for cause in [
            AppsError::StackOwned { stack_id },
            AppsError::Volume(crate::services::volumes::VolumesError::StackOwned { stack_id }),
        ] {
            let error = failed(cause);
            assert_eq!(error.code, connectrpc::ErrorCode::FailedPrecondition);
            assert!(
                error
                    .message
                    .as_deref()
                    .unwrap()
                    .contains(&stack_id.to_string())
            );
            let expected = ErrorDetail::from_message(
                "grund.app.v1.ErrorReason",
                &ErrorReason {
                    reason: "stack_owned".into(),
                    ..Default::default()
                },
            );
            assert_eq!(error.details.len(), 1);
            assert_eq!(error.details[0].type_url, expected.type_url);
            assert_eq!(error.details[0].value, expected.value);
        }
    }

    #[test]
    fn a_spec_survives_the_wire_both_ways() {
        let spec = AppSpec {
            image: "ghcr.io/acme/shop:1".into(),
            command: vec!["./shop".into()],
            ports: vec![PortSpec {
                name: "http".into(),
                port: 8080,
                protocol: Protocol::H2c,
                public: true,
            }],
            memory_mib: 256,
            cpu_millis: 500,
            env: vec![EnvVar {
                name: "A".into(),
                value: "b".into(),
            }],
            secrets: vec![SecretEnv {
                env: "P".into(),
                secret: "p".into(),
            }],
            check: Some(CheckSpec {
                kind: CheckKind::Tcp,
                port: 8080,
                interval_ms: 2000,
                timeout_ms: 1000,
            }),
            stop: StopSpec::default(),
            volumes: vec![
                VolumeSpec {
                    name: "data".into(),
                    path: "/data".into(),
                    source: None,
                    size_gib: Some(42),
                    backup: false,
                    ..Default::default()
                },
                VolumeSpec {
                    name: "cache".into(),
                    path: "/cache".into(),
                    source: None,
                    size_gib: None,
                    backup: false,
                    ..Default::default()
                },
            ],
        };
        let wire = spec_message(&spec);
        assert_eq!(wire.volumes[0].size_gib, 42);
        assert_eq!(wire.volumes[1].size_gib, 0);
        assert_eq!(spec_input(&wire), spec);
    }

    #[test]
    fn replicas_use_the_lease_visible_at_placement_and_hide_unmapped_management_ids() {
        let physical = uuid::Uuid::now_v7();
        let old_lease = uuid::Uuid::now_v7();
        let new_lease = uuid::Uuid::now_v7();
        let first = Utc::now() - chrono::Duration::minutes(10);
        let second = first + chrono::Duration::minutes(5);
        let placed = first + chrono::Duration::minutes(2);
        let history = vec![(new_lease, physical, second), (old_lease, physical, first)];
        assert_eq!(
            public_replica_machine_id(physical, Some("management"), placed, &history),
            old_lease.to_string()
        );
        assert_eq!(
            public_replica_machine_id(physical, Some("management"), Utc::now(), &history),
            new_lease.to_string()
        );
        assert!(public_replica_machine_id(physical, Some("management"), placed, &[]).is_empty());
        assert_eq!(
            public_replica_machine_id(physical, Some("organisation"), placed, &[]),
            physical.to_string()
        );
    }
}
