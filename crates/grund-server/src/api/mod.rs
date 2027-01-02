//! The Connect API (skills `connect-rpc`, D-18): `grund.account.v1`, served
//! over Connect, gRPC and gRPC-Web from the same routes as the pages.
//!
//! ```text
//!   request ─► authenticate (tower): the dashboard session cookie, before the body is read
//!           ─► ConnectRpcService: limits, deadlines
//!           ─► authorize (interceptor): every procedure needs an entry, or it is denied
//!           └► handler: acts on the caller only
//! ```
//!
//! A caller is the dashboard, same-origin, with its session cookie; the CLI
//! with a session from `grund auth login` (`Authorization: Bearer grund_cli_…`,
//! grund-docs design/cli.md §2), which acts as the person exactly as their
//! dashboard session does; or CI, scripts and agents with a personal access
//! token (`Authorization: Bearer grund_pat_…`, design/auth.md §6). A
//! cookie-authenticated call
//! whose `Origin` or `Sec-Fetch-Site` names another site is refused: a
//! cross-site page cannot make a browser send Connect's content types without
//! a CORS preflight, which grund never grants, and this check does not rely
//! on that alone. A token-authenticated call carries no cookie, so the origin
//! check does not apply to it; a cross-site page cannot set the header
//! without a preflight either. A call that presents an `Authorization`
//! header is judged by the token alone, never by a cookie beside it.
//!
//! A token of scope `deploy` reaches procedures [`AUTHORIZATION`] marks
//! [`Requirement::SessionOrToken`]. Stack handlers preserve organisation and role
//! precedence before requiring a full organisation token for every mutation;
//! deploy tokens can only read stacks, subject to their existing app allowlists.
//! A token of scope `release` reaches only the stack procedures
//! `services::release_scope` lists, whatever this table says (`token_reach`).
//! The app deploy and volume read/create procedures CI needs remain available,
//! but not app deletion, restoration or backup-key export.
//! A token of scope `full` also calls those marked
//! [`Requirement::SessionOrFullToken`]: app deletion and restoration, volume
//! attach/detach/delete/restore, backup configuration and key export, machines,
//! custom domains, members, invitations, registry logins and organisation
//! secrets.
//! Everything else stays
//! session-only: the account and its sessions, creating, renaming and
//! deleting organisations, and tokens. A token acts
//! only on its own organisation; any other is `not_found`, as for a
//! non-member.

pub mod account;
pub mod agent;
mod agent_updates;
pub mod app;
pub mod app_telemetry;
pub mod certificates;
pub mod domain;
pub mod edge;
pub mod enrollment;
pub mod login;
pub mod machine;
pub mod notifications;
pub mod organisation;
pub mod registry;
pub mod relay_access;
pub mod relay_enrollment;
pub mod run;
pub mod scratch;
pub mod secret;
pub mod secret_answers;
pub mod secret_route;
pub mod stack;
pub mod token;
pub mod token_reach;
pub mod volume;

use std::{sync::Arc, time::Duration};

use axum::{
    extract::{Request, State as AxumState},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use connectrpc::{
    ConnectError, ConnectRpcService, DeadlinePolicy, Limits,
    interceptor::{Interceptor, Next as InterceptNext, UnaryRequest, UnaryResponse},
};
use grund_proto::grund::volume::v1::{
    SCRATCH_COPY_SERVICE_SERVICE_NAME, VOLUME_SERVICE_SERVICE_NAME,
};
use grund_proto::grund::{
    account::v1::ACCOUNT_SERVICE_SERVICE_NAME,
    agent::v1::{
        AGENT_SERVICE_SERVICE_NAME, MACHINE_ENROLLMENT_SERVICE_SERVICE_NAME,
        MACHINE_UPDATE_SERVICE_SERVICE_NAME,
    },
    app::v1::APP_SERVICE_SERVICE_NAME,
    certificates::v1::CERTIFICATE_SERVICE_SERVICE_NAME,
    domain::v1::DOMAIN_SERVICE_SERVICE_NAME,
    edge::v1::{EDGE_ENROLLMENT_SERVICE_SERVICE_NAME, EDGE_SERVICE_SERVICE_NAME},
    login::v1::DEVICE_LOGIN_SERVICE_SERVICE_NAME,
    machine::v1::{HOSTED_MACHINE_SERVICE_SERVICE_NAME, MACHINE_SERVICE_SERVICE_NAME},
    notification::v1::NOTIFICATION_SERVICE_SERVICE_NAME,
    organisation::v1::ORGANISATION_SERVICE_SERVICE_NAME,
    registry::v1::REGISTRY_SERVICE_SERVICE_NAME,
    relay::v1::RELAY_ENROLLMENT_SERVICE_SERVICE_NAME,
    run::v1::RUN_SERVICE_SERVICE_NAME,
    secret::v1::SECRET_SERVICE_SERVICE_NAME,
    stack::v1::STACK_SERVICE_SERVICE_NAME,
    token::v1::TOKEN_SERVICE_SERVICE_NAME,
};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::{
    services::{
        agents::AgentsState,
        sessions::SessionsState,
        tokens::{TokenCaller, TokenScope, TokensState},
    },
    state::State,
    web::browser::{CookieJar, cookie, same_origin},
};

/// The largest request the API accepts. Its largest message is a session id.
pub const MAX_REQUEST_BYTES: usize = 16 * 1024;

/// Who a session-authenticated API call is from, stamped by
/// [`authenticate`]. Handlers act on this account only.
#[derive(Debug, Clone, Copy)]
pub struct Caller {
    pub account_id: Uuid,
    pub session_id: Uuid,
}

/// The client address of a call that is not behind the session (machine
/// enrollment), for its rate limit. Stamped by [`stamp_address`].
#[derive(Debug, Clone)]
pub struct ClientAddress(pub String);

/// The configured capacity provider, authenticated with its shared token.
#[derive(Debug, Clone, Copy)]
pub struct CapacityCaller;

/// What a procedure requires of its caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Requirement {
    /// Any signed-in person, acting on their own account: a dashboard
    /// session, or a CLI session from `grund auth login`. A token is refused.
    Session,
    /// A signed-in person, or a personal access token of any scope acting
    /// as the account that made it, within the token's organisation only.
    SessionOrToken,
    /// A signed-in person, or a personal access token of scope `full`
    /// acting as the account that made it, within the token's organisation
    /// only. A `deploy` token is refused with permission_denied.
    SessionOrFullToken,
    /// No credential at all: the handler rate-limits by client address
    /// (the device login of `grund auth login`). Served on routes without the
    /// session and same-origin checks.
    Public,
    /// No session: a one-time token in the request is the credential, checked
    /// by the handler (machine enrollment). Served on routes without the
    /// session and same-origin checks.
    Token,
    /// A registered machine, proven by its key's signature over the request
    /// ([`authenticate_machine`]): the control link.
    Machine,
    /// A TLS terminator on another host, an enrolled relay or edge, or a
    /// registered machine, proven by its own key's signature
    /// ([`authenticate_terminator`]): the certificate service.
    Terminator,
    /// An enrolled `grund edge`, proven by its key's signature
    /// ([`authenticate_edge`]): its route table and usage.
    Edge,
    /// A configured capacity provider, authenticated by GRUND_CAPACITY_TOKEN.
    Capacity,
}

/// Every procedure and what it requires. A procedure missing here is denied,
/// whatever the router serves (`every_procedure_has_an_authorization_entry`).
pub const AUTHORIZATION: &[(&str, Requirement)] = &[
    ("/grund.run.v1.RunService/CreateRun", Requirement::Session),
    ("/grund.run.v1.RunService/GetRun", Requirement::Session),
    ("/grund.run.v1.RunService/ListRuns", Requirement::Session),
    ("/grund.run.v1.RunService/CancelRun", Requirement::Session),
    ("/grund.run.v1.RunService/ListRunLogs", Requirement::Session),
    (
        "/grund.agent.v1.AgentService/GetRunInput",
        Requirement::Machine,
    ),
    (
        "/grund.agent.v1.AppTelemetryService/ExportTelemetry",
        Requirement::Machine,
    ),
    (
        "/grund.app.v1.AppTelemetryService/ListAppLogs",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.app.v1.AppTelemetryService/GetAppMetrics",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.app.v1.AppTelemetryService/GetAppLogVolume",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.stack.v1.StackService/PreviewStack",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.stack.v1.StackService/DeployStack",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.stack.v1.StackService/GetStack",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.stack.v1.StackService/ListStacks",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.stack.v1.StackService/RestartStack",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.stack.v1.StackService/RollbackStack",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.stack.v1.StackService/DeleteStack",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.stack.v1.StackService/RestoreStack",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.stack.v1.StackService/PruneStacks",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.stack.v1.StackService/PurgeOrphan",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.account.v1.AccountService/GetViewer",
        Requirement::Session,
    ),
    (
        "/grund.account.v1.AccountService/ListSessions",
        Requirement::Session,
    ),
    (
        "/grund.account.v1.AccountService/RevokeSession",
        Requirement::Session,
    ),
    (
        "/grund.organisation.v1.OrganisationService/ListOrganisations",
        Requirement::Session,
    ),
    (
        "/grund.organisation.v1.OrganisationService/GetOrganisation",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.organisation.v1.OrganisationService/CreateOrganisation",
        Requirement::Session,
    ),
    (
        "/grund.organisation.v1.OrganisationService/RenameOrganisation",
        Requirement::Session,
    ),
    (
        "/grund.organisation.v1.OrganisationService/DeleteOrganisation",
        Requirement::Session,
    ),
    (
        "/grund.organisation.v1.OrganisationService/ListMembers",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.organisation.v1.OrganisationService/ChangeMemberRole",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.organisation.v1.OrganisationService/RemoveMember",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.organisation.v1.OrganisationService/ListInvitations",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.organisation.v1.OrganisationService/InviteMember",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.organisation.v1.OrganisationService/RevokeInvitation",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.agent.v1.MachineEnrollmentService/EnrollMachine",
        Requirement::Token,
    ),
    (
        "/grund.machine.v1.MachineService/CreateJoinToken",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.machine.v1.MachineService/ListMachines",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.machine.v1.MachineService/GetMachine",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.machine.v1.MachineService/RevokeMachine",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.machine.v1.MachineService/DeclareMachinePorts",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.machine.v1.MachineService/SetMachineLabels",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.machine.v1.MachineService/SetMachineInService",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.machine.v1.MachineService/GetOrganisationKey",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.agent.v1.AgentService/Heartbeat",
        Requirement::Machine,
    ),
    (
        "/grund.agent.v1.AgentService/GetDesiredState",
        Requirement::Machine,
    ),
    (
        "/grund.agent.v1.AgentService/WatchDesiredState",
        Requirement::Machine,
    ),
    (
        "/grund.agent.v1.AgentService/GetReplicaSecrets",
        Requirement::Machine,
    ),
    (
        "/grund.agent.v1.AgentService/GetPullCredential",
        Requirement::Machine,
    ),
    (
        "/grund.agent.v1.AgentService/GetMachineJoinToken",
        Requirement::Machine,
    ),
    (
        "/grund.agent.v1.AgentService/ReportStatus",
        Requirement::Machine,
    ),
    (
        "/grund.agent.v1.AgentService/GetBackupWork",
        Requirement::Machine,
    ),
    (
        "/grund.agent.v1.AgentService/ReportBackupResult",
        Requirement::Machine,
    ),
    (
        "/grund.agent.v1.AgentService/GetMembership",
        Requirement::Machine,
    ),
    (
        "/grund.agent.v1.AgentService/GetLease",
        Requirement::Machine,
    ),
    (
        "/grund.agent.v1.MachineUpdateService/PollUpdate",
        Requirement::Machine,
    ),
    (
        "/grund.agent.v1.MachineUpdateService/BeginUpdate",
        Requirement::Machine,
    ),
    (
        "/grund.agent.v1.MachineUpdateService/ReportUpdate",
        Requirement::Machine,
    ),
    (
        "/grund.relay.v1.RelayEnrollmentService/EnrollRelay",
        Requirement::Token,
    ),
    (
        "/grund.edge.v1.EdgeEnrollmentService/EnrollEdge",
        Requirement::Token,
    ),
    ("/grund.edge.v1.EdgeService/WatchRoutes", Requirement::Edge),
    ("/grund.edge.v1.EdgeService/ReportUsage", Requirement::Edge),
    (
        "/grund.edge.v1.EdgeService/GetDomainCertificate",
        Requirement::Edge,
    ),
    (
        "/grund.edge.v1.EdgeService/GetHttpChallenge",
        Requirement::Edge,
    ),
    (
        "/grund.certificates.v1.CertificateService/RequestCertificate",
        Requirement::Terminator,
    ),
    (
        "/grund.certificates.v1.CertificateService/WatchChallenges",
        Requirement::Terminator,
    ),
    (
        "/grund.certificates.v1.CertificateService/AnswerChallenge",
        Requirement::Terminator,
    ),
    (
        "/grund.certificates.v1.CertificateService/GetCertificate",
        Requirement::Terminator,
    ),
    (
        "/grund.machine.v1.MachineService/RunVm",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.machine.v1.MachineService/StopVm",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.machine.v1.MachineService/ListVms",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.machine.v1.MachineService/UpdateVm",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.machine.v1.MachineService/GetVmUpdate",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.machine.v1.MachineService/CancelVmUpdate",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.app.v1.AppService/CreateApp",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.app.v1.AppService/GetApp",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.app.v1.AppService/GetAppUpdate",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.app.v1.AppService/CheckAppUpdate",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.app.v1.AppService/ApplyAppUpdate",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.app.v1.AppService/ListApps",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.app.v1.AppService/ListRestorableApps",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.app.v1.AppService/Deploy",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.app.v1.AppService/PreviewDeploy",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.app.v1.AppService/ListReleases",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.app.v1.AppService/Rollback",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.app.v1.AppService/Scale",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.app.v1.AppService/ConfigureApp",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.app.v1.AppService/SetSecret",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.app.v1.AppService/DeleteApp",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.app.v1.AppService/RestoreApp",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.volume.v1.VolumeService/ListVolumes",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.volume.v1.VolumeService/GetVolume",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.volume.v1.VolumeService/GetVolumeStatus",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.volume.v1.VolumeService/CreateVolume",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.volume.v1.VolumeService/AttachVolume",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.volume.v1.VolumeService/DetachVolume",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.volume.v1.VolumeService/DeleteVolume",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.volume.v1.VolumeService/RestoreVolume",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.volume.v1.VolumeService/FreeVolume",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.volume.v1.VolumeService/SetVolumeReclaim",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.volume.v1.VolumeService/AcceptEmptyLostVolume",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.volume.v1.VolumeService/PurgeVolumeNow",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.volume.v1.VolumeService/SetBackupDestination",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.volume.v1.VolumeService/GetBackupDestination",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.volume.v1.VolumeService/ListRecoveryPoints",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.volume.v1.VolumeService/RestoreRecoveryPoint",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.volume.v1.VolumeService/ExportBackupKey",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.volume.v1.ScratchCopyService/RestoreScratchCopy",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.volume.v1.ScratchCopyService/ListScratchCopies",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.volume.v1.ScratchCopyService/RenewScratchCopy",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.volume.v1.ScratchCopyService/DiscardScratchCopy",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.domain.v1.DomainService/ListDomains",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.domain.v1.DomainService/GetDomain",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.domain.v1.DomainService/AddDomain",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.domain.v1.DomainService/VerifyDomain",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.domain.v1.DomainService/CheckDomain",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.domain.v1.DomainService/BindDomain",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.domain.v1.DomainService/UnbindDomain",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.domain.v1.DomainService/RemoveDomain",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.domain.v1.DomainService/ConfigureAppDomain",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.domain.v1.DomainService/SetAppSubdomain",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.notification.v1.NotificationService/ListNotifications",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.notification.v1.NotificationService/CountUnread",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.notification.v1.NotificationService/MarkRead",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.notification.v1.NotificationService/MarkAllRead",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.token.v1.TokenService/ListTokens",
        Requirement::Session,
    ),
    (
        "/grund.token.v1.TokenService/CreateToken",
        Requirement::Session,
    ),
    (
        "/grund.token.v1.TokenService/RevokeToken",
        Requirement::Session,
    ),
    (
        "/grund.token.v1.TokenService/GetCurrentToken",
        Requirement::SessionOrToken,
    ),
    (
        "/grund.registry.v1.RegistryService/ListRegistryLogins",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.registry.v1.RegistryService/SetRegistryLogin",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.registry.v1.RegistryService/RemoveRegistryLogin",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.secret.v1.SecretService/ListSecrets",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.secret.v1.SecretService/SetSecret",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.secret.v1.SecretService/RenameSecret",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.secret.v1.SecretService/DeleteSecret",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.secret.v1.SecretService/PruneSecret",
        Requirement::SessionOrFullToken,
    ),
    (
        "/grund.login.v1.DeviceLoginService/StartDeviceLogin",
        Requirement::Public,
    ),
    (
        "/grund.login.v1.DeviceLoginService/PollDeviceLogin",
        Requirement::Public,
    ),
];

/// The API routes, to merge into the page router.
pub fn router(state: State) -> axum::Router {
    let mut extension_services: Vec<_> = state
        .extensions
        .iter()
        .flat_map(|extension| extension.connect_service_names())
        .copied()
        .collect();
    if !extension_services.contains(&HOSTED_MACHINE_SERVICE_SERVICE_NAME) {
        extension_services.push(HOSTED_MACHINE_SERVICE_SERVICE_NAME);
    }
    let service = ConnectRpcService::new(connect_router(state.clone()))
        .with_limits(
            Limits::default()
                .with_max_request_body_size(MAX_REQUEST_BYTES)
                .with_max_message_size(MAX_REQUEST_BYTES),
        )
        .with_deadline_policy(
            DeadlinePolicy::new()
                .with_min(Duration::from_millis(5))
                .with_max(Duration::from_secs(30))
                .with_default_timeout(Duration::from_secs(10)),
        )
        .with_interceptor(Authorize::new(&state));
    axum::Router::new()
        .route_service(
            &format!("/{ACCOUNT_SERVICE_SERVICE_NAME}/{{method}}"),
            service.clone(),
        )
        .route_service(
            &format!("/{ORGANISATION_SERVICE_SERVICE_NAME}/{{method}}"),
            service.clone(),
        )
        .route_service(
            &format!("/{MACHINE_SERVICE_SERVICE_NAME}/{{method}}"),
            service.clone(),
        )
        .route_service(
            &format!("/{APP_SERVICE_SERVICE_NAME}/{{method}}"),
            app_service(state.clone()),
        )
        .route_service(
            "/grund.app.v1.AppTelemetryService/{method}",
            service.clone(),
        )
        .route_service(
            &format!("/{STACK_SERVICE_SERVICE_NAME}/{{method}}"),
            stack_service(state.clone()),
        )
        .route_service(
            &format!("/{RUN_SERVICE_SERVICE_NAME}/{{method}}"),
            run_service(state.clone()),
        )
        .route_service(
            &format!("/{VOLUME_SERVICE_SERVICE_NAME}/{{method}}"),
            volume_service(state.clone()),
        )
        .route_service(
            &format!("/{SCRATCH_COPY_SERVICE_SERVICE_NAME}/{{method}}"),
            volume_service(state.clone()),
        )
        .route_service(
            &format!("/{DOMAIN_SERVICE_SERVICE_NAME}/{{method}}"),
            service.clone(),
        )
        .route_service(
            &format!("/{NOTIFICATION_SERVICE_SERVICE_NAME}/{{method}}"),
            service.clone(),
        )
        .route_service(
            &format!("/{TOKEN_SERVICE_SERVICE_NAME}/{{method}}"),
            service.clone(),
        )
        .route_service(
            &format!("/{REGISTRY_SERVICE_SERVICE_NAME}/{{method}}"),
            registry_service(state.clone()),
        )
        .route_service(
            &format!("/{SECRET_SERVICE_SERVICE_NAME}/{{method}}"),
            secret_route::secret_service(state.clone()),
        )
        .merge(
            extension_services
                .into_iter()
                .fold(axum::Router::new(), |router, name| {
                    router.route_service(&format!("/{name}/{{method}}"), service.clone())
                }),
        )
        .layer(middleware::from_fn_with_state(state.clone(), authenticate))
        .merge(
            axum::Router::new()
                .route_service(
                    &format!("/{MACHINE_ENROLLMENT_SERVICE_SERVICE_NAME}/{{method}}"),
                    service.clone(),
                )
                .route_service(
                    &format!("/{RELAY_ENROLLMENT_SERVICE_SERVICE_NAME}/{{method}}"),
                    service.clone(),
                )
                .route_service(
                    &format!("/{EDGE_ENROLLMENT_SERVICE_SERVICE_NAME}/{{method}}"),
                    service.clone(),
                )
                .route_service(
                    &format!("/{DEVICE_LOGIN_SERVICE_SERVICE_NAME}/{{method}}"),
                    service.clone(),
                )
                .layer(middleware::from_fn_with_state(state.clone(), stamp_address)),
        )
        .merge(
            axum::Router::new()
                .route_service(
                    &format!("/{CERTIFICATE_SERVICE_SERVICE_NAME}/{{method}}"),
                    certificate_service(state.clone()),
                )
                .layer(middleware::from_fn_with_state(
                    state.clone(),
                    authenticate_terminator,
                )),
        )
        .merge(
            axum::Router::new()
                .route_service(
                    &format!("/{EDGE_SERVICE_SERVICE_NAME}/{{method}}"),
                    edge_service(state.clone()),
                )
                .layer(middleware::from_fn_with_state(
                    state.clone(),
                    authenticate_edge,
                )),
        )
        .merge(
            axum::Router::new()
                .route_service(
                    &format!("/{AGENT_SERVICE_SERVICE_NAME}/{{method}}"),
                    service.clone(),
                )
                .route_service(
                    &format!("/{MACHINE_UPDATE_SERVICE_SERVICE_NAME}/{{method}}"),
                    service,
                )
                .route_service(
                    "/grund.agent.v1.AppTelemetryService/{method}",
                    telemetry_service(state.clone()),
                )
                .layer(middleware::from_fn_with_state(
                    state.clone(),
                    authenticate_machine,
                )),
        )
        .merge(relay_access::router(state))
}

fn telemetry_service(state: State) -> ConnectRpcService {
    let authorize = Authorize::new(&state);
    ConnectRpcService::new(
        connectrpc::Router::new()
            .add_service(Arc::new(app_telemetry::AgentTelemetryApi::new(state))),
    )
    .with_limits(
        Limits::default()
            .with_max_request_body_size(384 * 1024)
            .with_max_message_size(384 * 1024)
            .with_element_memory_limit(1_048_576),
    )
    .with_deadline_policy(
        DeadlinePolicy::new()
            .with_min(Duration::from_millis(5))
            .with_max(Duration::from_secs(30))
            .with_default_timeout(Duration::from_secs(10)),
    )
    .with_interceptor(authorize)
}

/// The largest registry request: a password is up to 8 KiB.
pub const MAX_REGISTRY_REQUEST_BYTES: usize = 32 * 1024;

/// The registry service, on a Connect service of its own: a login's
/// password is larger than any other session call's message.
pub fn registry_service(state: State) -> ConnectRpcService {
    let authorize = Authorize::new(&state);
    ConnectRpcService::new(
        connectrpc::Router::new().add_service(Arc::new(registry::RegistryApi::new(state))),
    )
    .with_limits(
        Limits::default()
            .with_max_request_body_size(MAX_REGISTRY_REQUEST_BYTES)
            .with_max_message_size(MAX_REGISTRY_REQUEST_BYTES),
    )
    .with_deadline_policy(
        DeadlinePolicy::new()
            .with_min(Duration::from_millis(5))
            .with_max(Duration::from_secs(30))
            .with_default_timeout(Duration::from_secs(10)),
    )
    .with_interceptor(authorize)
}

/// The largest app request: a deploy with its env and a grund.yaml.
pub const MAX_APP_REQUEST_BYTES: usize = 128 * 1024;

/// The app service, on a Connect service of its own: a deploy carries more
/// than any other session call (a spec's env is up to 32 KiB, a grund.yaml
/// up to 64 KiB). A deploy resolves the image at its registry, so it gets
/// up to 30 s.
pub fn app_service(state: State) -> ConnectRpcService {
    let authorize = Authorize::new(&state);
    ConnectRpcService::new(connectrpc::Router::new().add_service(Arc::new(app::AppApi::new(state))))
        .with_limits(
            Limits::default()
                .with_max_request_body_size(MAX_APP_REQUEST_BYTES)
                .with_max_message_size(MAX_APP_REQUEST_BYTES),
        )
        .with_deadline_policy(
            DeadlinePolicy::new()
                .with_min(Duration::from_millis(5))
                .with_max(Duration::from_secs(30))
                .with_default_timeout(Duration::from_secs(30)),
        )
        .with_interceptor(authorize)
}

/// Worst-case JSON escaping of 1 MiB raw YAML plus the bounded launch-input envelope.
pub const MAX_STACK_REQUEST_BYTES: usize =
    6 * grund_config::stack::MAX_FILE_BYTES + 2 * 1024 * 1024;
/// Bound decoded allocations independently from the wire limit.
pub const MAX_STACK_MEMORY_BYTES: usize = 8 * 1024 * 1024;

pub fn stack_service(state: State) -> ConnectRpcService {
    let authorize = Authorize::new(&state);
    ConnectRpcService::new(
        connectrpc::Router::new().add_service(Arc::new(stack::StackApi::new(state))),
    )
    .with_limits(
        Limits::default()
            .with_max_request_body_size(MAX_STACK_REQUEST_BYTES)
            .with_max_message_size(MAX_STACK_REQUEST_BYTES)
            .with_element_memory_limit(MAX_STACK_MEMORY_BYTES),
    )
    .with_deadline_policy(
        DeadlinePolicy::new()
            .with_min(Duration::from_millis(5))
            .with_max(Duration::from_secs(30))
            .with_default_timeout(Duration::from_secs(30)),
    )
    .with_interceptor(authorize)
}

pub fn run_service(state: State) -> ConnectRpcService {
    let authorize = Authorize::new(&state);
    ConnectRpcService::new(connectrpc::Router::new().add_service(Arc::new(run::RunApi::new(state))))
        .with_limits(
            Limits::default()
                .with_max_request_body_size(256 * 1024)
                .with_max_message_size(256 * 1024)
                .with_element_memory_limit(512 * 1024),
        )
        .with_deadline_policy(
            DeadlinePolicy::new()
                .with_min(Duration::from_millis(5))
                .with_max(Duration::from_secs(30))
                .with_default_timeout(Duration::from_secs(10)),
        )
        .with_interceptor(authorize)
}

pub fn volume_service(state: State) -> ConnectRpcService {
    let authorize = Authorize::new(&state);
    ConnectRpcService::new(
        connectrpc::Router::new()
            .add_service(Arc::new(volume::VolumeApi::new(state.clone())))
            .add_service(Arc::new(scratch::ScratchCopyApi::new(state))),
    )
    .with_limits(
        Limits::default()
            .with_max_request_body_size(MAX_APP_REQUEST_BYTES)
            .with_max_message_size(MAX_APP_REQUEST_BYTES),
    )
    .with_deadline_policy(
        DeadlinePolicy::new()
            .with_min(Duration::from_millis(5))
            .with_max(Duration::from_secs(30))
            .with_default_timeout(Duration::from_secs(30)),
    )
    .with_interceptor(authorize)
}

/// The largest control-link request: a status report of every VM a machine
/// hosts.
pub const MAX_AGENT_REQUEST_BYTES: usize = 256 * 1024;

/// The largest certificate-service request: a 4 KiB CSR and its names.
pub const MAX_TERMINATOR_REQUEST_BYTES: usize = 16 * 1024;

/// The certificate service, on a Connect service of its own: its watch is a
/// server stream that ends by itself after 25 s
/// ([`certificates::WATCH_SPAN`]), so it gets a longer deadline than the
/// rest of the API, enforced on streams too.
pub fn certificate_service(state: State) -> ConnectRpcService {
    let authorize = Authorize::new(&state);
    ConnectRpcService::new(
        connectrpc::Router::new().add_service(Arc::new(certificates::CertificatesApi::new(state))),
    )
    .with_limits(
        Limits::default()
            .with_max_request_body_size(MAX_TERMINATOR_REQUEST_BYTES)
            .with_max_message_size(MAX_TERMINATOR_REQUEST_BYTES),
    )
    .with_deadline_policy(
        DeadlinePolicy::new()
            .with_min(Duration::from_millis(5))
            .with_max(Duration::from_secs(60))
            .with_default_timeout(Duration::from_secs(30))
            .with_enforce_on_streams(true),
    )
    .with_interceptor(authorize)
}

/// The largest edge request: a usage report of up to 1000 addresses.
pub const MAX_EDGE_REQUEST_BYTES: usize = 256 * 1024;

/// The edge service, on a Connect service of its own: WatchRoutes waits up
/// to 10 s, so it gets up to 30 s.
pub fn edge_service(state: State) -> ConnectRpcService {
    let authorize = Authorize::new(&state);
    ConnectRpcService::new(
        connectrpc::Router::new().add_service(Arc::new(edge::EdgeApi::new(state))),
    )
    .with_limits(
        Limits::default()
            .with_max_request_body_size(MAX_EDGE_REQUEST_BYTES)
            .with_max_message_size(MAX_EDGE_REQUEST_BYTES),
    )
    .with_deadline_policy(
        DeadlinePolicy::new()
            .with_min(Duration::from_millis(5))
            .with_max(Duration::from_secs(30))
            .with_default_timeout(Duration::from_secs(30)),
    )
    .with_interceptor(authorize)
}

/// Authenticates an edge-service request by the edge's key
/// (`x-grund-edge`), before any handler runs. A bad or missing signature,
/// an unknown or revoked edge and one whose host left GRUND_EDGES are
/// refused alike.
pub async fn authenticate_edge(
    AxumState(state): AxumState<State>,
    request: Request,
    next: Next,
) -> Response {
    use crate::services::relays::{RelaysState, Role};
    let (mut parts, body) = request.into_parts();
    let header = |name: &str| {
        parts
            .headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string()
    };
    let (edge, signed_at, signature) = (
        header("x-grund-edge"),
        header("x-grund-signed-at"),
        header("x-grund-signature"),
    );
    let Ok(bytes) = axum::body::to_bytes(body, MAX_EDGE_REQUEST_BYTES).await else {
        return refuse(ConnectError::resource_exhausted("the request is too large"));
    };
    let path = parts.uri.path().to_string();
    match state
        .relays()
        .authenticate_as(Role::Edge, &edge, &signed_at, &signature, &path, &bytes)
        .await
    {
        Ok(Some(caller)) => {
            parts.extensions.insert(edge::EdgeCaller(caller));
        }
        Ok(None) => {
            return refuse(ConnectError::unauthenticated(
                "sign the request with the edge's key",
            ));
        }
        Err(error) => {
            tracing::warn!(error = %error, "edge authentication failed");
            return refuse(ConnectError::unavailable(
                "grund is temporarily unavailable",
            ));
        }
    }
    let mut response = next
        .run(Request::from_parts(parts, axum::body::Body::from(bytes)))
        .await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Authenticates a certificate-service request by the terminator's own key
/// before any handler runs: an enrolled relay (`x-grund-relay`), or a
/// registered machine (`x-grund-machine`), each signing the control link's
/// way. A bad or missing signature, an unknown or revoked terminator are
/// refused alike.
pub async fn authenticate_terminator(
    AxumState(state): AxumState<State>,
    request: Request,
    next: Next,
) -> Response {
    use crate::services::{relays::RelaysState, terminators::Terminator};
    let (mut parts, body) = request.into_parts();
    let header = |name: &str| {
        parts
            .headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string()
    };
    let (relay, edge, machine, signed_at, signature) = (
        header("x-grund-relay"),
        header("x-grund-edge"),
        header("x-grund-machine"),
        header("x-grund-signed-at"),
        header("x-grund-signature"),
    );
    let Ok(bytes) = axum::body::to_bytes(body, MAX_TERMINATOR_REQUEST_BYTES).await else {
        return refuse(ConnectError::resource_exhausted("the request is too large"));
    };
    let path = parts.uri.path().to_string();
    let caller = if !relay.is_empty() {
        state
            .relays()
            .authenticate(&relay, &signed_at, &signature, &path, &bytes)
            .await
            .map(|caller| caller.map(Terminator::Relay))
    } else if !edge.is_empty() {
        state
            .relays()
            .authenticate_as(
                crate::services::relays::Role::Edge,
                &edge,
                &signed_at,
                &signature,
                &path,
                &bytes,
            )
            .await
            .map(|caller| caller.map(Terminator::Edge))
    } else {
        state
            .agents()
            .authenticate(&machine, &signed_at, &signature, &path, &bytes)
            .await
            .map(|caller| caller.map(Terminator::Machine))
    };
    let caller = match caller {
        Ok(Some(caller)) => caller,
        Ok(None) => {
            return refuse(ConnectError::unauthenticated(
                "sign the request with the relay's or the machine's key",
            ));
        }
        Err(error) => {
            tracing::warn!(error = %error, "terminator authentication failed");
            return refuse(ConnectError::unavailable(
                "grund is temporarily unavailable",
            ));
        }
    };
    parts.extensions.insert(caller);
    let mut response = next
        .run(Request::from_parts(parts, axum::body::Body::from(bytes)))
        .await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Authenticates a control-link request by the machine key's signature over
/// its path, time and body (grund-docs design/machines.md §7b), before any
/// handler runs. A bad or missing signature, an unknown machine and a revoked
/// one are refused alike.
pub async fn authenticate_machine(
    AxumState(state): AxumState<State>,
    request: Request,
    next: Next,
) -> Response {
    let (mut parts, body) = request.into_parts();
    let header = |name: &str| {
        parts
            .headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string()
    };
    let (machine, signed_at, signature) = (
        header("x-grund-machine"),
        header("x-grund-signed-at"),
        header("x-grund-signature"),
    );
    let maximum = if parts.uri.path() == "/grund.agent.v1.AppTelemetryService/ExportTelemetry" {
        384 * 1024
    } else {
        MAX_AGENT_REQUEST_BYTES
    };
    let Ok(bytes) = axum::body::to_bytes(body, maximum).await else {
        return refuse(ConnectError::resource_exhausted("the request is too large"));
    };
    let caller = match state
        .agents()
        .authenticate(&machine, &signed_at, &signature, parts.uri.path(), &bytes)
        .await
    {
        Ok(Some(caller)) => caller,
        Ok(None) => {
            return refuse(ConnectError::unauthenticated(
                "sign the request with the machine key",
            ));
        }
        Err(error) => {
            tracing::warn!(error = %error, "machine authentication failed");
            return refuse(ConnectError::unavailable(
                "grund is temporarily unavailable",
            ));
        }
    };
    parts.extensions.insert(caller);
    let mut response = next
        .run(Request::from_parts(parts, axum::body::Body::from(bytes)))
        .await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Stamps the client address on a call that is not behind the session, so
/// its handler can rate-limit by it. Machines are not browsers: no cookie,
/// origin or session is looked at here.
pub async fn stamp_address(
    AxumState(state): AxumState<State>,
    mut request: Request,
    next: Next,
) -> Response {
    let peer = request
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|info| info.0.ip().to_string());
    let address = crate::web::trusted_proxy::client_address(
        request.headers(),
        peer.as_deref(),
        state.config.trusted_proxy_hops,
        &state.config.proxies.nets,
    );
    request.extensions_mut().insert(ClientAddress(address));
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The Connect router with every service registered.
pub fn connect_router(state: State) -> connectrpc::Router {
    let router = connectrpc::Router::new()
        .add_service(Arc::new(app_telemetry::AppTelemetryApi::new(state.clone())))
        .add_service(Arc::new(app_telemetry::AgentTelemetryApi::new(
            state.clone(),
        )))
        .add_service(Arc::new(account::AccountApi::new(state.clone())))
        .add_service(Arc::new(organisation::OrganisationApi::new(state.clone())))
        .add_service(Arc::new(notifications::NotificationsApi::new(
            state.clone(),
        )))
        .add_service(Arc::new(domain::DomainApi::new(state.clone())))
        .add_service(Arc::new(machine::MachineApi::new(state.clone())))
        .add_service(Arc::new(enrollment::EnrollmentApi::new(state.clone())))
        .add_service(Arc::new(relay_enrollment::RelayEnrollmentApi::new(
            state.clone(),
        )))
        .add_service(Arc::new(edge::EdgeEnrollmentApi::new(state.clone())))
        .add_service(Arc::new(login::LoginApi::new(state.clone())))
        .add_service(Arc::new(token::TokenApi::new(state.clone())))
        .add_service(Arc::new(agent::AgentApi::new(state.clone())))
        .add_service(Arc::new(agent_updates::MachineUpdateApi::new(
            state.clone(),
        )));
    state.extensions.iter().fold(router, |router, extension| {
        extension.connect_services(router, &state)
    })
}

fn refuse(error: ConnectError) -> Response {
    let mut response = (error.http_status(), error.to_json()).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

/// Authenticates before the body is read: the session cookie must name a live
/// session, and a cookie-authenticated call must come from this origin.
pub async fn authenticate(
    AxumState(state): AxumState<State>,
    mut request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    if let Some(authorization) = headers.get(header::AUTHORIZATION) {
        let token = authorization
            .to_str()
            .ok()
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or_default()
            .trim()
            .to_string();
        if state.extensions.iter().any(|extension| {
            extension.authorization().iter().any(|(path, requirement)| {
                *path == request.uri().path() && *requirement == Requirement::Capacity
            })
        }) {
            let valid = state
                .config
                .capacity
                .capacity_token
                .as_deref()
                .is_some_and(|expected| bool::from(token.as_bytes().ct_eq(expected.as_bytes())));
            if !valid {
                return refuse(ConnectError::unauthenticated(
                    "the capacity provider token is not configured or was refused",
                ));
            }
            request.extensions_mut().insert(CapacityCaller);
            return finish(next.run(request).await);
        }
        if token.starts_with(crate::services::sessions::CLI_PREFIX) {
            let session = match state.sessions().authenticate_cli(&token).await {
                Ok(Some(session)) => session,
                Ok(None) => {
                    return refuse(ConnectError::unauthenticated(
                        "the session is unknown, revoked or expired; run grund auth login",
                    ));
                }
                Err(error) => {
                    tracing::warn!(error = %error, "session lookup failed for an API call");
                    return refuse(ConnectError::unavailable(
                        "grund is temporarily unavailable",
                    ));
                }
            };
            request.extensions_mut().insert(Caller {
                account_id: session.account_id,
                session_id: session.session_id,
            });
            return finish(next.run(request).await);
        }
        let caller = match state.tokens().authenticate(&token).await {
            Ok(Some(caller)) => caller,
            Ok(None) => {
                return refuse(ConnectError::unauthenticated(
                    "the token is unknown, revoked or expired",
                ));
            }
            Err(error) => {
                tracing::warn!(error = %error, "token lookup failed for an API call");
                return refuse(ConnectError::unavailable(
                    "grund is temporarily unavailable",
                ));
            }
        };
        request.extensions_mut().insert(caller);
        return finish(next.run(request).await);
    }
    let origin = state.config.public_origin();
    if !same_origin(headers, &origin) {
        return refuse(ConnectError::permission_denied(
            "cross-origin calls are not allowed",
        ));
    }
    let jar = CookieJar::for_origin(&origin);
    let Some(token) = cookie(headers, jar.session_name()).filter(|t| t.len() == 43) else {
        return refuse(ConnectError::unauthenticated("sign in first"));
    };
    let session = match state.sessions().authenticate(&token).await {
        Ok(Some(session)) => session,
        Ok(None) => return refuse(ConnectError::unauthenticated("sign in first")),
        Err(error) => {
            tracing::warn!(error = %error, "session lookup failed for an API call");
            return refuse(ConnectError::unavailable(
                "grund is temporarily unavailable",
            ));
        }
    };
    request.extensions_mut().insert(Caller {
        account_id: session.account_id,
        session_id: session.session_id,
    });
    finish(next.run(request).await)
}

fn finish(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if response.status() == StatusCode::NOT_FOUND
        && response.headers().get(header::CONTENT_TYPE).is_none()
    {
        return refuse(ConnectError::unimplemented("no such procedure"));
    }
    response
}

/// Authorizes each call against [`AUTHORIZATION`], denying by default:
/// unary calls and streams alike, since connectrpc's default for a stream
/// is to let it through.
pub struct Authorize(crate::extension::Extensions);

impl Authorize {
    pub fn new(state: &State) -> Self {
        Self(state.extensions.clone())
    }
}

/// Whether the caller stamped on `ctx` meets the public contract.
pub fn authorized(ctx: &connectrpc::RequestContext) -> Result<(), ConnectError> {
    authorized_with_extensions(ctx, &[])
}

/// Checks public and extension procedures, denying unlisted procedures.
pub fn authorized_with_extensions(
    ctx: &connectrpc::RequestContext,
    extensions: &[Arc<dyn crate::extension::Extension>],
) -> Result<(), ConnectError> {
    let path = ctx.path().unwrap_or_default();
    let requirement = AUTHORIZATION
        .iter()
        .copied()
        .chain(
            extensions
                .iter()
                .flat_map(|extension| extension.authorization().iter().copied()),
        )
        .find(|(procedure, _)| *procedure == path)
        .map(|(_, requirement)| requirement);
    let extensions = ctx.extensions();
    token_reach::admits(path, extensions.get::<TokenCaller>())?;
    match requirement {
        Some(Requirement::Session) if extensions.get::<Caller>().is_some() => Ok(()),
        Some(Requirement::Session) if extensions.get::<TokenCaller>().is_some() => {
            Err(ConnectError::permission_denied(
                "an API token cannot call this; sign in with the dashboard or grund auth login",
            ))
        }
        Some(Requirement::Session) => Err(ConnectError::unauthenticated("sign in first")),
        Some(Requirement::SessionOrToken)
            if extensions.get::<Caller>().is_some()
                || extensions.get::<TokenCaller>().is_some() =>
        {
            Ok(())
        }
        Some(Requirement::SessionOrToken) => Err(ConnectError::unauthenticated("sign in first")),
        Some(Requirement::SessionOrFullToken) if extensions.get::<Caller>().is_some() => Ok(()),
        Some(Requirement::SessionOrFullToken) => match extensions.get::<TokenCaller>() {
            Some(token) if token.scope == TokenScope::Full => Ok(()),
            Some(_) => Err(ConnectError::permission_denied(
                "a deploy token cannot call this; make a token of scope full, or sign in",
            )),
            None => Err(ConnectError::unauthenticated("sign in first")),
        },
        Some(Requirement::Token | Requirement::Public) => Ok(()),
        Some(Requirement::Capacity) if extensions.get::<CapacityCaller>().is_some() => Ok(()),
        Some(Requirement::Capacity) => Err(ConnectError::unauthenticated(
            "the capacity provider token is required",
        )),
        Some(Requirement::Machine)
            if extensions
                .get::<crate::services::agents::MachineCaller>()
                .is_some() =>
        {
            Ok(())
        }
        Some(Requirement::Machine) => Err(ConnectError::unauthenticated(
            "sign the request with the machine key",
        )),
        Some(Requirement::Terminator)
            if extensions
                .get::<crate::services::terminators::Terminator>()
                .is_some() =>
        {
            Ok(())
        }
        Some(Requirement::Terminator) => Err(ConnectError::unauthenticated(
            "sign the request with the relay's or the machine's key",
        )),
        Some(Requirement::Edge) if extensions.get::<edge::EdgeCaller>().is_some() => Ok(()),
        Some(Requirement::Edge) => Err(ConnectError::unauthenticated(
            "sign the request with the edge's key",
        )),
        None => Err(ConnectError::permission_denied(
            "this procedure is not open to callers",
        )),
    }
}

#[connectrpc::async_trait]
impl Interceptor for Authorize {
    async fn intercept_unary(
        &self,
        request: UnaryRequest,
        next: InterceptNext<'_>,
    ) -> Result<UnaryResponse, ConnectError> {
        let response = async {
            authorized_with_extensions(&request.ctx, &self.0)?;
            next.run(request).await
        }
        .await;
        crate::telemetry::connect_code(&response);
        response
    }

    async fn intercept_streaming(
        &self,
        request: connectrpc::interceptor::StreamRequest,
        inbound: connectrpc::interceptor::PayloadStream,
        next: connectrpc::interceptor::NextStream<'_>,
    ) -> Result<connectrpc::interceptor::StreamResponse, ConnectError> {
        let response = async {
            authorized_with_extensions(&request.ctx, &self.0)?;
            next.run(request, inbound).await
        }
        .await;
        crate::telemetry::connect_code(&response);
        response
    }
}

/// The session caller [`authenticate`] stamped on the request.
pub fn caller(ctx: &connectrpc::RequestContext) -> Result<Caller, ConnectError> {
    ctx.extensions()
        .get::<Caller>()
        .copied()
        .ok_or_else(|| ConnectError::unauthenticated("sign in first"))
}

/// Who a call for a [`Requirement::SessionOrToken`] procedure acts as: an
/// account, and for a token the one organisation it may act on.
#[derive(Debug, Clone)]
pub struct Principal {
    pub account_id: Uuid,
    /// `Some` for a token: every other organisation is `not_found` to it.
    pub organisation_id: Option<Uuid>,
    /// `None` is a session or an unrestricted legacy token.
    pub apps: Option<std::sync::Arc<[String]>>,
}

impl From<Caller> for Principal {
    fn from(caller: Caller) -> Self {
        Principal {
            account_id: caller.account_id,
            organisation_id: None,
            apps: None,
        }
    }
}

impl Principal {
    /// Whether this principal may act on `organisation_id` at all, before
    /// its account's role there is asked.
    pub fn reaches(&self, organisation_id: Uuid) -> bool {
        self.organisation_id
            .is_none_or(|own| own == organisation_id)
    }

    /// A foreign app looks exactly like a missing app to a bounded token.
    pub fn check_app(&self, name: &str) -> Result<(), ConnectError> {
        if !self.reaches_app(name) {
            return Err(ConnectError::not_found("no such app"));
        }
        Ok(())
    }

    /// Whether a bound token can see the named app.
    pub fn reaches_app(&self, name: &str) -> bool {
        self.apps
            .as_ref()
            .is_none_or(|apps| apps.binary_search_by(|app| app.as_str().cmp(name)).is_ok())
    }
}

/// The session or token caller [`authenticate`] stamped on the request.
pub fn principal(ctx: &connectrpc::RequestContext) -> Result<Principal, ConnectError> {
    let extensions = ctx.extensions();
    if let Some(caller) = extensions.get::<Caller>() {
        return Ok(Principal {
            account_id: caller.account_id,
            organisation_id: None,
            apps: None,
        });
    }
    extensions
        .get::<TokenCaller>()
        .map(|token| Principal {
            account_id: token.account_id,
            organisation_id: Some(token.organisation_id),
            apps: token.apps.clone(),
        })
        .ok_or_else(|| ConnectError::unauthenticated("sign in first"))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use connectrpc::{RequestContext, ServiceRequest, ServiceResult};
    use grund_proto::grund::account::v1::{
        AccountService, GetViewerRequest, GetViewerResponse, ListSessionsRequest,
        ListSessionsResponse, RevokeSessionRequest, RevokeSessionResponse,
    };
    use grund_proto::grund::notification::v1 as notify;

    use grund_proto::grund::stack::v1 as stack_proto;
    use grund_proto::grund::{
        agent::v1 as agent, app::v1 as app_proto, certificates::v1 as certificates_proto,
        machine::v1 as machine, organisation::v1 as org, volume::v1 as volume_proto,
    };

    use super::*;

    struct Unused;

    #[allow(refining_impl_trait)]
    impl AccountService for Unused {
        async fn get_viewer(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, GetViewerRequest>,
        ) -> ServiceResult<GetViewerResponse> {
            unreachable!()
        }
        async fn list_sessions(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, ListSessionsRequest>,
        ) -> ServiceResult<ListSessionsResponse> {
            unreachable!()
        }
        async fn revoke_session(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, RevokeSessionRequest>,
        ) -> ServiceResult<RevokeSessionResponse> {
            unreachable!()
        }
    }

    struct UnusedOrganisations;

    #[allow(refining_impl_trait)]
    impl org::OrganisationService for UnusedOrganisations {
        async fn list_organisations(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, org::ListOrganisationsRequest>,
        ) -> ServiceResult<org::ListOrganisationsResponse> {
            unreachable!()
        }
        async fn get_organisation(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, org::GetOrganisationRequest>,
        ) -> ServiceResult<org::GetOrganisationResponse> {
            unreachable!()
        }
        async fn create_organisation(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, org::CreateOrganisationRequest>,
        ) -> ServiceResult<org::CreateOrganisationResponse> {
            unreachable!()
        }
        async fn rename_organisation(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, org::RenameOrganisationRequest>,
        ) -> ServiceResult<org::RenameOrganisationResponse> {
            unreachable!()
        }
        async fn delete_organisation(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, org::DeleteOrganisationRequest>,
        ) -> ServiceResult<org::DeleteOrganisationResponse> {
            unreachable!()
        }
        async fn list_members(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, org::ListMembersRequest>,
        ) -> ServiceResult<org::ListMembersResponse> {
            unreachable!()
        }
        async fn change_member_role(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, org::ChangeMemberRoleRequest>,
        ) -> ServiceResult<org::ChangeMemberRoleResponse> {
            unreachable!()
        }
        async fn remove_member(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, org::RemoveMemberRequest>,
        ) -> ServiceResult<org::RemoveMemberResponse> {
            unreachable!()
        }
        async fn list_invitations(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, org::ListInvitationsRequest>,
        ) -> ServiceResult<org::ListInvitationsResponse> {
            unreachable!()
        }
        async fn invite_member(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, org::InviteMemberRequest>,
        ) -> ServiceResult<org::InviteMemberResponse> {
            unreachable!()
        }
        async fn revoke_invitation(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, org::RevokeInvitationRequest>,
        ) -> ServiceResult<org::RevokeInvitationResponse> {
            unreachable!()
        }
    }

    struct UnusedMachines;

    #[allow(refining_impl_trait)]
    impl machine::MachineService for UnusedMachines {
        async fn create_join_token(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, machine::CreateJoinTokenRequest>,
        ) -> ServiceResult<machine::CreateJoinTokenResponse> {
            unreachable!()
        }
        async fn list_machines(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, machine::ListMachinesRequest>,
        ) -> ServiceResult<machine::ListMachinesResponse> {
            unreachable!()
        }
        async fn get_machine(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, machine::GetMachineRequest>,
        ) -> ServiceResult<machine::GetMachineResponse> {
            unreachable!()
        }
        async fn revoke_machine(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, machine::RevokeMachineRequest>,
        ) -> ServiceResult<machine::RevokeMachineResponse> {
            unreachable!()
        }
        async fn declare_machine_ports(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, machine::DeclareMachinePortsRequest>,
        ) -> ServiceResult<machine::DeclareMachinePortsResponse> {
            unreachable!()
        }
        async fn set_machine_labels(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, machine::SetMachineLabelsRequest>,
        ) -> ServiceResult<machine::SetMachineLabelsResponse> {
            unreachable!()
        }
        async fn set_machine_in_service(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, machine::SetMachineInServiceRequest>,
        ) -> ServiceResult<machine::SetMachineInServiceResponse> {
            unreachable!()
        }
        async fn get_organisation_key(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, machine::GetOrganisationKeyRequest>,
        ) -> ServiceResult<machine::GetOrganisationKeyResponse> {
            unreachable!()
        }
        async fn run_vm(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, machine::RunVmRequest>,
        ) -> ServiceResult<machine::RunVmResponse> {
            unreachable!()
        }
        async fn stop_vm(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, machine::StopVmRequest>,
        ) -> ServiceResult<machine::StopVmResponse> {
            unreachable!()
        }
        async fn update_vm(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, machine::UpdateVmRequest>,
        ) -> ServiceResult<machine::UpdateVmResponse> {
            unreachable!()
        }
        async fn get_vm_update(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, machine::GetVmUpdateRequest>,
        ) -> ServiceResult<machine::GetVmUpdateResponse> {
            unreachable!()
        }
        async fn cancel_vm_update(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, machine::CancelVmUpdateRequest>,
        ) -> ServiceResult<machine::CancelVmUpdateResponse> {
            unreachable!()
        }
        async fn list_vms(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, machine::ListVmsRequest>,
        ) -> ServiceResult<machine::ListVmsResponse> {
            unreachable!()
        }
    }

    struct UnusedMachineUpdates;

    #[allow(refining_impl_trait)]
    impl agent::MachineUpdateService for UnusedMachineUpdates {
        async fn poll_update(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, agent::PollUpdateRequest>,
        ) -> ServiceResult<agent::PollUpdateResponse> {
            unreachable!()
        }

        async fn begin_update(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, agent::BeginUpdateRequest>,
        ) -> ServiceResult<agent::BeginUpdateResponse> {
            unreachable!()
        }

        async fn report_update(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, agent::ReportUpdateRequest>,
        ) -> ServiceResult<agent::ReportUpdateResponse> {
            unreachable!()
        }
    }

    struct UnusedAgent;

    #[allow(refining_impl_trait)]
    impl agent::AgentService for UnusedAgent {
        async fn heartbeat(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, agent::HeartbeatRequest>,
        ) -> ServiceResult<agent::HeartbeatResponse> {
            unreachable!()
        }
        async fn get_desired_state(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, agent::GetDesiredStateRequest>,
        ) -> ServiceResult<agent::GetDesiredStateResponse> {
            unreachable!()
        }
        async fn watch_desired_state(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, agent::WatchDesiredStateRequest>,
        ) -> ServiceResult<agent::WatchDesiredStateResponse> {
            unreachable!()
        }
        async fn get_replica_secrets(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, agent::GetReplicaSecretsRequest>,
        ) -> ServiceResult<agent::GetReplicaSecretsResponse> {
            unreachable!()
        }
        async fn get_run_input(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, agent::GetRunInputRequest>,
        ) -> ServiceResult<agent::GetRunInputResponse> {
            unreachable!()
        }
        async fn get_pull_credential(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, agent::GetPullCredentialRequest>,
        ) -> ServiceResult<agent::GetPullCredentialResponse> {
            unreachable!()
        }
        async fn get_machine_join_token(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, agent::GetMachineJoinTokenRequest>,
        ) -> ServiceResult<agent::GetMachineJoinTokenResponse> {
            unreachable!()
        }
        async fn get_backup_work(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, agent::GetBackupWorkRequest>,
        ) -> ServiceResult<agent::GetBackupWorkResponse> {
            unreachable!()
        }
        async fn report_backup_result(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, agent::ReportBackupResultRequest>,
        ) -> ServiceResult<agent::ReportBackupResultResponse> {
            unreachable!()
        }
        async fn report_status(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, agent::ReportStatusRequest>,
        ) -> ServiceResult<agent::ReportStatusResponse> {
            unreachable!()
        }
        async fn get_membership(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, agent::GetMembershipRequest>,
        ) -> ServiceResult<agent::GetMembershipResponse> {
            unreachable!()
        }
        async fn get_lease(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, agent::GetLeaseRequest>,
        ) -> ServiceResult<agent::GetLeaseResponse> {
            unreachable!()
        }
    }

    struct UnusedApps;

    #[allow(refining_impl_trait)]
    impl app_proto::AppService for UnusedApps {
        async fn create_app(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, app_proto::CreateAppRequest>,
        ) -> ServiceResult<app_proto::CreateAppResponse> {
            unreachable!()
        }
        async fn get_app(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, app_proto::GetAppRequest>,
        ) -> ServiceResult<app_proto::GetAppResponse> {
            unreachable!()
        }
        async fn get_app_update(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, app_proto::GetAppUpdateRequest>,
        ) -> ServiceResult<app_proto::GetAppUpdateResponse> {
            unreachable!()
        }
        async fn check_app_update(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, app_proto::CheckAppUpdateRequest>,
        ) -> ServiceResult<app_proto::CheckAppUpdateResponse> {
            unreachable!()
        }
        async fn apply_app_update(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, app_proto::ApplyAppUpdateRequest>,
        ) -> ServiceResult<app_proto::ApplyAppUpdateResponse> {
            unreachable!()
        }
        async fn list_apps(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, app_proto::ListAppsRequest>,
        ) -> ServiceResult<app_proto::ListAppsResponse> {
            unreachable!()
        }
        async fn list_restorable_apps(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, app_proto::ListRestorableAppsRequest>,
        ) -> ServiceResult<app_proto::ListRestorableAppsResponse> {
            unreachable!()
        }
        async fn deploy(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, app_proto::DeployRequest>,
        ) -> ServiceResult<app_proto::DeployResponse> {
            unreachable!()
        }
        async fn preview_deploy(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, app_proto::PreviewDeployRequest>,
        ) -> ServiceResult<app_proto::PreviewDeployResponse> {
            unreachable!()
        }
        async fn list_releases(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, app_proto::ListReleasesRequest>,
        ) -> ServiceResult<app_proto::ListReleasesResponse> {
            unreachable!()
        }
        async fn rollback(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, app_proto::RollbackRequest>,
        ) -> ServiceResult<app_proto::RollbackResponse> {
            unreachable!()
        }
        async fn scale(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, app_proto::ScaleRequest>,
        ) -> ServiceResult<app_proto::ScaleResponse> {
            unreachable!()
        }
        async fn configure_app(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, app_proto::ConfigureAppRequest>,
        ) -> ServiceResult<app_proto::ConfigureAppResponse> {
            unreachable!()
        }
        async fn set_secret(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, app_proto::SetSecretRequest>,
        ) -> ServiceResult<app_proto::SetSecretResponse> {
            unreachable!()
        }
        async fn delete_app(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, app_proto::DeleteAppRequest>,
        ) -> ServiceResult<app_proto::DeleteAppResponse> {
            unreachable!()
        }
        async fn restore_app(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, app_proto::RestoreAppRequest>,
        ) -> ServiceResult<app_proto::RestoreAppResponse> {
            unreachable!()
        }
    }

    struct UnusedVolumes;
    macro_rules! unused_volume_method {
        ($method:ident, $request:ident, $response:ident) => {
            async fn $method(
                &self,
                _: RequestContext,
                _: ServiceRequest<'_, volume_proto::$request>,
            ) -> ServiceResult<volume_proto::$response> {
                unreachable!()
            }
        };
    }
    #[allow(refining_impl_trait)]
    impl volume_proto::VolumeService for UnusedVolumes {
        unused_volume_method!(list_volumes, ListVolumesRequest, ListVolumesResponse);
        unused_volume_method!(get_volume, GetVolumeRequest, GetVolumeResponse);
        unused_volume_method!(
            get_volume_status,
            GetVolumeStatusRequest,
            GetVolumeStatusResponse
        );
        unused_volume_method!(create_volume, CreateVolumeRequest, CreateVolumeResponse);
        unused_volume_method!(attach_volume, AttachVolumeRequest, AttachVolumeResponse);
        unused_volume_method!(detach_volume, DetachVolumeRequest, DetachVolumeResponse);
        unused_volume_method!(delete_volume, DeleteVolumeRequest, DeleteVolumeResponse);
        unused_volume_method!(free_volume, FreeVolumeRequest, FreeVolumeResponse);
        unused_volume_method!(
            set_volume_reclaim,
            SetVolumeReclaimRequest,
            SetVolumeReclaimResponse
        );
        unused_volume_method!(restore_volume, RestoreVolumeRequest, RestoreVolumeResponse);
        unused_volume_method!(
            accept_empty_lost_volume,
            AcceptEmptyLostVolumeRequest,
            AcceptEmptyLostVolumeResponse
        );
        unused_volume_method!(
            purge_volume_now,
            PurgeVolumeNowRequest,
            PurgeVolumeNowResponse
        );
        unused_volume_method!(
            set_backup_destination,
            SetBackupDestinationRequest,
            SetBackupDestinationResponse
        );
        unused_volume_method!(
            get_backup_destination,
            GetBackupDestinationRequest,
            GetBackupDestinationResponse
        );
        unused_volume_method!(
            list_recovery_points,
            ListRecoveryPointsRequest,
            ListRecoveryPointsResponse
        );
        unused_volume_method!(
            restore_recovery_point,
            RestoreRecoveryPointRequest,
            RestoreRecoveryPointResponse
        );
        unused_volume_method!(
            export_backup_key,
            ExportBackupKeyRequest,
            ExportBackupKeyResponse
        );
    }

    struct UnusedEnrollment;

    #[allow(refining_impl_trait)]
    impl agent::MachineEnrollmentService for UnusedEnrollment {
        async fn enroll_machine(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, agent::EnrollMachineRequest>,
        ) -> ServiceResult<agent::EnrollMachineResponse> {
            unreachable!()
        }
    }

    struct UnusedRelayEnrollment;

    #[allow(refining_impl_trait)]
    impl grund_proto::grund::relay::v1::RelayEnrollmentService for UnusedRelayEnrollment {
        async fn enroll_relay(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::relay::v1::EnrollRelayRequest>,
        ) -> ServiceResult<grund_proto::grund::relay::v1::EnrollRelayResponse> {
            unreachable!()
        }
    }

    struct UnusedEdges;
    struct UnusedEdgeEnrollment;

    #[allow(refining_impl_trait)]
    impl grund_proto::grund::edge::v1::EdgeEnrollmentService for UnusedEdgeEnrollment {
        async fn enroll_edge(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::edge::v1::EnrollEdgeRequest>,
        ) -> ServiceResult<grund_proto::grund::edge::v1::EnrollEdgeResponse> {
            unreachable!()
        }
    }

    #[allow(refining_impl_trait)]
    impl grund_proto::grund::edge::v1::EdgeService for UnusedEdges {
        async fn watch_routes(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::edge::v1::WatchRoutesRequest>,
        ) -> ServiceResult<grund_proto::grund::edge::v1::WatchRoutesResponse> {
            unreachable!()
        }
        async fn report_usage(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::edge::v1::ReportUsageRequest>,
        ) -> ServiceResult<grund_proto::grund::edge::v1::ReportUsageResponse> {
            unreachable!()
        }
        async fn get_domain_certificate(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::edge::v1::GetDomainCertificateRequest>,
        ) -> ServiceResult<grund_proto::grund::edge::v1::GetDomainCertificateResponse> {
            unreachable!()
        }
        async fn get_http_challenge(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::edge::v1::GetHttpChallengeRequest>,
        ) -> ServiceResult<grund_proto::grund::edge::v1::GetHttpChallengeResponse> {
            unreachable!()
        }
    }

    struct UnusedDomains;

    #[allow(refining_impl_trait)]
    impl grund_proto::grund::domain::v1::DomainService for UnusedDomains {
        async fn list_domains(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::domain::v1::ListDomainsRequest>,
        ) -> ServiceResult<grund_proto::grund::domain::v1::ListDomainsResponse> {
            unreachable!()
        }
        async fn get_domain(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::domain::v1::GetDomainRequest>,
        ) -> ServiceResult<grund_proto::grund::domain::v1::GetDomainResponse> {
            unreachable!()
        }
        async fn add_domain(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::domain::v1::AddDomainRequest>,
        ) -> ServiceResult<grund_proto::grund::domain::v1::AddDomainResponse> {
            unreachable!()
        }
        async fn verify_domain(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::domain::v1::VerifyDomainRequest>,
        ) -> ServiceResult<grund_proto::grund::domain::v1::VerifyDomainResponse> {
            unreachable!()
        }
        async fn check_domain(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::domain::v1::CheckDomainRequest>,
        ) -> ServiceResult<grund_proto::grund::domain::v1::CheckDomainResponse> {
            unreachable!()
        }
        async fn bind_domain(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::domain::v1::BindDomainRequest>,
        ) -> ServiceResult<grund_proto::grund::domain::v1::BindDomainResponse> {
            unreachable!()
        }
        async fn unbind_domain(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::domain::v1::UnbindDomainRequest>,
        ) -> ServiceResult<grund_proto::grund::domain::v1::UnbindDomainResponse> {
            unreachable!()
        }
        async fn remove_domain(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::domain::v1::RemoveDomainRequest>,
        ) -> ServiceResult<grund_proto::grund::domain::v1::RemoveDomainResponse> {
            unreachable!()
        }
        async fn configure_app_domain(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::domain::v1::ConfigureAppDomainRequest>,
        ) -> ServiceResult<grund_proto::grund::domain::v1::ConfigureAppDomainResponse> {
            unreachable!()
        }
        async fn set_app_subdomain(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::domain::v1::SetAppSubdomainRequest>,
        ) -> ServiceResult<grund_proto::grund::domain::v1::SetAppSubdomainResponse> {
            unreachable!()
        }
    }

    struct UnusedNotifications;

    #[allow(refining_impl_trait)]
    impl notify::NotificationService for UnusedNotifications {
        async fn list_notifications(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, notify::ListNotificationsRequest>,
        ) -> ServiceResult<notify::ListNotificationsResponse> {
            unreachable!()
        }
        async fn count_unread(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, notify::CountUnreadRequest>,
        ) -> ServiceResult<notify::CountUnreadResponse> {
            unreachable!()
        }
        async fn mark_read(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, notify::MarkReadRequest>,
        ) -> ServiceResult<notify::MarkReadResponse> {
            unreachable!()
        }
        async fn mark_all_read(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, notify::MarkAllReadRequest>,
        ) -> ServiceResult<notify::MarkAllReadResponse> {
            unreachable!()
        }
    }

    struct UnusedTokens;

    #[allow(refining_impl_trait)]
    impl grund_proto::grund::token::v1::TokenService for UnusedTokens {
        async fn list_tokens(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::token::v1::ListTokensRequest>,
        ) -> ServiceResult<grund_proto::grund::token::v1::ListTokensResponse> {
            unreachable!()
        }
        async fn create_token(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::token::v1::CreateTokenRequest>,
        ) -> ServiceResult<grund_proto::grund::token::v1::CreateTokenResponse> {
            unreachable!()
        }
        async fn revoke_token(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::token::v1::RevokeTokenRequest>,
        ) -> ServiceResult<grund_proto::grund::token::v1::RevokeTokenResponse> {
            unreachable!()
        }
        async fn get_current_token(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::token::v1::GetCurrentTokenRequest>,
        ) -> ServiceResult<grund_proto::grund::token::v1::GetCurrentTokenResponse> {
            unreachable!()
        }
    }

    struct UnusedRegistries;

    #[allow(refining_impl_trait)]
    impl grund_proto::grund::registry::v1::RegistryService for UnusedRegistries {
        async fn list_registry_logins(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::registry::v1::ListRegistryLoginsRequest>,
        ) -> ServiceResult<grund_proto::grund::registry::v1::ListRegistryLoginsResponse> {
            unreachable!()
        }
        async fn set_registry_login(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::registry::v1::SetRegistryLoginRequest>,
        ) -> ServiceResult<grund_proto::grund::registry::v1::SetRegistryLoginResponse> {
            unreachable!()
        }
        async fn remove_registry_login(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::registry::v1::RemoveRegistryLoginRequest>,
        ) -> ServiceResult<grund_proto::grund::registry::v1::RemoveRegistryLoginResponse> {
            unreachable!()
        }
    }

    struct UnusedLogins;

    #[allow(refining_impl_trait)]
    impl grund_proto::grund::login::v1::DeviceLoginService for UnusedLogins {
        async fn start_device_login(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::login::v1::StartDeviceLoginRequest>,
        ) -> ServiceResult<grund_proto::grund::login::v1::StartDeviceLoginResponse> {
            unreachable!()
        }
        async fn poll_device_login(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::login::v1::PollDeviceLoginRequest>,
        ) -> ServiceResult<grund_proto::grund::login::v1::PollDeviceLoginResponse> {
            unreachable!()
        }
    }

    struct UnusedCertificates;

    #[allow(refining_impl_trait)]
    impl certificates_proto::CertificateService for UnusedCertificates {
        async fn request_certificate(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, certificates_proto::RequestCertificateRequest>,
        ) -> ServiceResult<certificates_proto::RequestCertificateResponse> {
            unreachable!()
        }
        async fn watch_challenges(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, certificates_proto::WatchChallengesRequest>,
        ) -> ServiceResult<connectrpc::ServiceStream<certificates_proto::WatchChallengesResponse>>
        {
            unreachable!()
        }
        async fn answer_challenge(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, certificates_proto::AnswerChallengeRequest>,
        ) -> ServiceResult<certificates_proto::AnswerChallengeResponse> {
            unreachable!()
        }
        async fn get_certificate(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, certificates_proto::GetCertificateRequest>,
        ) -> ServiceResult<certificates_proto::GetCertificateResponse> {
            unreachable!()
        }
    }

    struct UnusedStacks;
    #[allow(refining_impl_trait)]
    impl stack_proto::StackService for UnusedStacks {
        async fn preview_stack(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, stack_proto::PreviewStackRequest>,
        ) -> ServiceResult<stack_proto::PreviewStackResponse> {
            unreachable!()
        }
        async fn deploy_stack(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, stack_proto::DeployStackRequest>,
        ) -> ServiceResult<stack_proto::DeployStackResponse> {
            unreachable!()
        }
        async fn get_stack(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, stack_proto::GetStackRequest>,
        ) -> ServiceResult<stack_proto::GetStackResponse> {
            unreachable!()
        }
        async fn list_stacks(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, stack_proto::ListStacksRequest>,
        ) -> ServiceResult<stack_proto::ListStacksResponse> {
            unreachable!()
        }
        async fn restart_stack(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, stack_proto::RestartStackRequest>,
        ) -> ServiceResult<stack_proto::RestartStackResponse> {
            unreachable!()
        }
        async fn rollback_stack(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, stack_proto::RollbackStackRequest>,
        ) -> ServiceResult<stack_proto::RollbackStackResponse> {
            unreachable!()
        }
        async fn delete_stack(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, stack_proto::DeleteStackRequest>,
        ) -> ServiceResult<stack_proto::DeleteStackResponse> {
            unreachable!()
        }
        async fn restore_stack(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, stack_proto::RestoreStackRequest>,
        ) -> ServiceResult<stack_proto::RestoreStackResponse> {
            unreachable!()
        }
        async fn prune_stacks(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, stack_proto::PruneStacksRequest>,
        ) -> ServiceResult<stack_proto::PruneStacksResponse> {
            unreachable!()
        }
        async fn purge_orphan(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, stack_proto::PurgeOrphanRequest>,
        ) -> ServiceResult<stack_proto::PurgeOrphanResponse> {
            unreachable!()
        }
    }

    fn context(path: &str, callers: &[&str]) -> RequestContext {
        let mut extensions = http::Extensions::new();
        for caller in callers {
            match *caller {
                "session" => {
                    extensions.insert(Caller {
                        account_id: Uuid::now_v7(),
                        session_id: Uuid::now_v7(),
                    });
                }
                "machine" => {
                    extensions.insert(crate::services::agents::MachineCaller {
                        machine_id: Uuid::now_v7(),
                        organisation_id: None,
                        endpoint_key_prefix: [b'0'; 12],
                        registration_key: "0".repeat(64),
                        signed_at: chrono::Utc::now(),
                    });
                }
                "token" | "full_token" => {
                    extensions.insert(TokenCaller {
                        account_id: Uuid::now_v7(),
                        token_id: Uuid::now_v7(),
                        organisation_id: Uuid::now_v7(),
                        scope: if *caller == "token" {
                            TokenScope::Deploy
                        } else {
                            TokenScope::Full
                        },
                        apps: None,
                    });
                }
                "edge" => {
                    extensions.insert(edge::EdgeCaller(crate::services::relays::RelayCaller {
                        relay_id: Uuid::now_v7(),
                        host: "edge-1.example.com".into(),
                    }));
                }
                _ => {
                    extensions.insert(crate::services::terminators::Terminator::Relay(
                        crate::services::relays::RelayCaller {
                            relay_id: Uuid::now_v7(),
                            host: "relay.example.com".into(),
                        },
                    ));
                }
            }
        }
        RequestContext::new(http::HeaderMap::new())
            .with_path(path)
            .with_extensions(extensions)
    }

    #[test]
    fn a_procedure_missing_from_the_table_is_refused_whoever_calls() {
        let everyone = ["session", "machine", "relay"];
        for path in [
            "/grund.certificates.v1.CertificateService/DeleteCertificate",
            "/grund.relay.v1.RelayService/Anything",
            "",
        ] {
            let error = authorized(&context(path, &everyone)).unwrap_err();
            assert_eq!(
                error.code,
                connectrpc::ErrorCode::PermissionDenied,
                "{path}"
            );
        }
    }

    #[test]
    fn a_token_reaches_app_and_volume_procedures_it_needs_and_its_own_description_only() {
        let for_tokens: BTreeSet<&str> = AUTHORIZATION
            .iter()
            .filter(|(_, r)| *r == Requirement::SessionOrToken)
            .map(|(p, _)| *p)
            .collect();
        let expected: BTreeSet<&str> = [
            "CreateApp",
            "GetApp",
            "GetAppUpdate",
            "CheckAppUpdate",
            "ApplyAppUpdate",
            "ListApps",
            "Deploy",
            "PreviewDeploy",
            "ListReleases",
            "Rollback",
            "Scale",
            "ConfigureApp",
            "SetSecret",
        ]
        .into_iter()
        .map(|m| format!("/grund.app.v1.AppService/{m}").leak() as &str)
        .chain(
            [
                "PreviewStack",
                "DeployStack",
                "GetStack",
                "ListStacks",
                "RestartStack",
                "RollbackStack",
                "DeleteStack",
                "RestoreStack",
                "PruneStacks",
                "PurgeOrphan",
            ]
            .into_iter()
            .map(|m| format!("/grund.stack.v1.StackService/{m}").leak() as &str),
        )
        .chain([
            "/grund.app.v1.AppTelemetryService/ListAppLogs",
            "/grund.app.v1.AppTelemetryService/GetAppMetrics",
            "/grund.app.v1.AppTelemetryService/GetAppLogVolume",
            "/grund.token.v1.TokenService/GetCurrentToken",
            "/grund.domain.v1.DomainService/GetDomain",
            "/grund.domain.v1.DomainService/ListDomains",
            "/grund.volume.v1.VolumeService/CreateVolume",
            "/grund.volume.v1.VolumeService/GetBackupDestination",
            "/grund.volume.v1.VolumeService/GetVolume",
            "/grund.volume.v1.VolumeService/GetVolumeStatus",
            "/grund.volume.v1.VolumeService/ListRecoveryPoints",
            "/grund.volume.v1.VolumeService/ListVolumes",
        ])
        .collect();
        assert_eq!(for_tokens, expected);
        for path in &for_tokens {
            authorized(&context(path, &["token"])).unwrap();
            authorized(&context(path, &["session"])).unwrap();
            let error = authorized(&context(path, &[])).unwrap_err();
            assert_eq!(error.code, connectrpc::ErrorCode::Unauthenticated, "{path}");
        }
    }

    #[test]
    fn app_scoped_tokens_reach_stack_reads_for_resource_authorization() {
        for method in ["PreviewStack", "GetStack", "ListStacks"] {
            let path = format!("/grund.stack.v1.StackService/{method}");
            let mut extensions = http::Extensions::new();
            extensions.insert(TokenCaller {
                account_id: Uuid::now_v7(),
                token_id: Uuid::now_v7(),
                organisation_id: Uuid::now_v7(),
                scope: TokenScope::Deploy,
                apps: Some(Arc::from(vec!["web".to_string()])),
            });
            let ctx = RequestContext::new(http::HeaderMap::new())
                .with_path(&path)
                .with_extensions(extensions);
            authorized(&ctx).unwrap();
        }
    }

    #[test]
    fn a_token_is_refused_every_session_only_procedure() {
        let session_only: Vec<&str> = AUTHORIZATION
            .iter()
            .filter(|(_, r)| *r == Requirement::Session)
            .map(|(p, _)| *p)
            .collect();
        for required in [
            "/grund.account.v1.AccountService/GetViewer",
            "/grund.account.v1.AccountService/RevokeSession",
            "/grund.organisation.v1.OrganisationService/CreateOrganisation",
            "/grund.organisation.v1.OrganisationService/RenameOrganisation",
            "/grund.organisation.v1.OrganisationService/DeleteOrganisation",
            "/grund.token.v1.TokenService/CreateToken",
            "/grund.token.v1.TokenService/RevokeToken",
        ] {
            assert!(session_only.contains(&required), "{required}");
        }
        for path in session_only {
            for token in ["token", "full_token"] {
                let error = authorized(&context(path, &[token])).unwrap_err();
                assert_eq!(
                    error.code,
                    connectrpc::ErrorCode::PermissionDenied,
                    "{path} {token}"
                );
            }
            authorized(&context(path, &["session"])).unwrap();
        }
        for (path, requirement) in AUTHORIZATION {
            if matches!(
                requirement,
                Requirement::Machine | Requirement::Terminator | Requirement::Edge
            ) {
                let error = authorized(&context(path, &["token"])).unwrap_err();
                assert_eq!(error.code, connectrpc::ErrorCode::Unauthenticated, "{path}");
            }
        }
    }

    #[test]
    fn a_full_token_reaches_the_organisation_procedures_and_a_deploy_token_does_not() {
        let for_full: BTreeSet<&str> = AUTHORIZATION
            .iter()
            .filter(|(_, r)| *r == Requirement::SessionOrFullToken)
            .map(|(p, _)| *p)
            .collect();
        for required in [
            "/grund.app.v1.AppService/DeleteApp",
            "/grund.app.v1.AppService/ListRestorableApps",
            "/grund.app.v1.AppService/RestoreApp",
            "/grund.volume.v1.VolumeService/RestoreVolume",
            "/grund.volume.v1.VolumeService/PurgeVolumeNow",
            "/grund.organisation.v1.OrganisationService/InviteMember",
            "/grund.organisation.v1.OrganisationService/ListMembers",
            "/grund.machine.v1.MachineService/CreateJoinToken",
            "/grund.machine.v1.MachineService/SetMachineInService",
            "/grund.machine.v1.MachineService/UpdateVm",
            "/grund.machine.v1.MachineService/GetVmUpdate",
            "/grund.machine.v1.MachineService/CancelVmUpdate",
            "/grund.domain.v1.DomainService/BindDomain",
            "/grund.domain.v1.DomainService/CheckDomain",
            "/grund.domain.v1.DomainService/ConfigureAppDomain",
            "/grund.domain.v1.DomainService/SetAppSubdomain",
            "/grund.registry.v1.RegistryService/SetRegistryLogin",
            "/grund.secret.v1.SecretService/SetSecret",
        ] {
            assert!(for_full.contains(required), "{required}");
        }
        for path in &for_full {
            assert!(
                !path.contains("TokenService") && !path.contains("AccountService"),
                "{path}"
            );
            authorized(&context(path, &["full_token"])).unwrap();
            authorized(&context(path, &["session"])).unwrap();
            let error = authorized(&context(path, &["token"])).unwrap_err();
            assert_eq!(
                error.code,
                connectrpc::ErrorCode::PermissionDenied,
                "{path}"
            );
            let error = authorized(&context(path, &[])).unwrap_err();
            assert_eq!(error.code, connectrpc::ErrorCode::Unauthenticated, "{path}");
        }
    }

    #[test]
    fn the_device_login_takes_no_credential_and_nothing_else_is_public() {
        let public: Vec<&str> = AUTHORIZATION
            .iter()
            .filter(|(_, r)| *r == Requirement::Public)
            .map(|(p, _)| *p)
            .collect();
        assert_eq!(
            public,
            [
                "/grund.login.v1.DeviceLoginService/StartDeviceLogin",
                "/grund.login.v1.DeviceLoginService/PollDeviceLogin",
            ]
        );
        for path in public {
            authorized(&context(path, &[])).unwrap();
        }
    }

    #[test]
    fn a_principal_reaches_only_its_tokens_organisation() {
        let own = Uuid::now_v7();
        let token = Principal {
            account_id: Uuid::now_v7(),
            organisation_id: Some(own),
            apps: None,
        };
        assert!(token.reaches(own));
        assert!(!token.reaches(Uuid::now_v7()));
        let session = Principal {
            account_id: Uuid::now_v7(),
            organisation_id: None,
            apps: None,
        };
        assert!(session.reaches(Uuid::now_v7()));
    }

    #[test]
    fn the_certificate_service_admits_only_a_terminator() {
        for procedure in [
            "RequestCertificate",
            "WatchChallenges",
            "AnswerChallenge",
            "GetCertificate",
        ] {
            let path = format!("/grund.certificates.v1.CertificateService/{procedure}");
            for callers in [&[][..], &["session"], &["machine"], &["session", "machine"]] {
                let error = authorized(&context(&path, callers)).unwrap_err();
                assert_eq!(
                    error.code,
                    connectrpc::ErrorCode::Unauthenticated,
                    "{path} {callers:?}"
                );
            }
            authorized(&context(&path, &["relay"])).unwrap();
        }
    }

    #[test]
    fn the_edge_service_admits_only_an_edge() {
        for procedure in ["WatchRoutes", "ReportUsage"] {
            let path = format!("/grund.edge.v1.EdgeService/{procedure}");
            for callers in [&[][..], &["session"], &["machine"], &["relay"]] {
                let error = authorized(&context(&path, callers)).unwrap_err();
                assert_eq!(
                    error.code,
                    connectrpc::ErrorCode::Unauthenticated,
                    "{path} {callers:?}"
                );
            }
            authorized(&context(&path, &["edge"])).unwrap();
        }
    }
    #[test]
    fn every_run_method_denies_owner_issued_pats_and_machine_credentials() {
        for method in [
            "CreateRun",
            "GetRun",
            "ListRuns",
            "CancelRun",
            "ListRunLogs",
        ] {
            let path = format!("/grund.run.v1.RunService/{method}");
            authorized(&context(&path, &["session"])).unwrap();
            for credential in ["token", "full_token", "machine"] {
                assert!(
                    authorized(&context(&path, &[credential])).is_err(),
                    "{method} {credential}"
                );
            }
            assert!(authorized(&context(&path, &[])).is_err());
        }
    }

    struct UnusedRuns;
    #[allow(refining_impl_trait)]
    impl grund_proto::grund::run::v1::RunService for UnusedRuns {
        async fn create_run(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::run::v1::CreateRunRequest>,
        ) -> ServiceResult<grund_proto::grund::run::v1::CreateRunResponse> {
            unreachable!()
        }
        async fn get_run(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::run::v1::GetRunRequest>,
        ) -> ServiceResult<grund_proto::grund::run::v1::GetRunResponse> {
            unreachable!()
        }
        async fn list_runs(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::run::v1::ListRunsRequest>,
        ) -> ServiceResult<grund_proto::grund::run::v1::ListRunsResponse> {
            unreachable!()
        }
        async fn cancel_run(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::run::v1::CancelRunRequest>,
        ) -> ServiceResult<grund_proto::grund::run::v1::CancelRunResponse> {
            unreachable!()
        }
        async fn list_run_logs(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::run::v1::ListRunLogsRequest>,
        ) -> ServiceResult<grund_proto::grund::run::v1::ListRunLogsResponse> {
            unreachable!()
        }
    }

    struct UnusedAgentTelemetry;
    struct UnusedAppTelemetry;
    #[allow(refining_impl_trait)]
    impl grund_proto::grund::agent::v1::AppTelemetryService for UnusedAgentTelemetry {
        async fn export_telemetry(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::agent::v1::ExportTelemetryRequest>,
        ) -> ServiceResult<grund_proto::grund::agent::v1::ExportTelemetryResponse> {
            unreachable!()
        }
    }
    #[allow(refining_impl_trait)]
    impl grund_proto::grund::app::v1::AppTelemetryService for UnusedAppTelemetry {
        async fn list_app_logs(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::app::v1::ListAppLogsRequest>,
        ) -> ServiceResult<grund_proto::grund::app::v1::ListAppLogsResponse> {
            unreachable!()
        }
        async fn get_app_metrics(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::app::v1::GetAppMetricsRequest>,
        ) -> ServiceResult<grund_proto::grund::app::v1::GetAppMetricsResponse> {
            unreachable!()
        }
        async fn get_app_log_volume(
            &self,
            _: RequestContext,
            _: ServiceRequest<'_, grund_proto::grund::app::v1::GetAppLogVolumeRequest>,
        ) -> ServiceResult<grund_proto::grund::app::v1::GetAppLogVolumeResponse> {
            unreachable!()
        }
    }

    #[test]
    fn every_procedure_has_an_authorization_entry() {
        let router = connectrpc::Router::new()
            .add_service(Arc::new(UnusedAgentTelemetry))
            .add_service(Arc::new(UnusedAppTelemetry))
            .add_service(Arc::new(Unused))
            .add_service(Arc::new(UnusedOrganisations))
            .add_service(Arc::new(UnusedMachines))
            .add_service(Arc::new(UnusedEnrollment))
            .add_service(Arc::new(UnusedRelayEnrollment))
            .add_service(Arc::new(UnusedEdges))
            .add_service(Arc::new(UnusedEdgeEnrollment))
            .add_service(Arc::new(UnusedCertificates))
            .add_service(Arc::new(UnusedAgent))
            .add_service(Arc::new(UnusedMachineUpdates))
            .add_service(Arc::new(UnusedApps))
            .add_service(Arc::new(UnusedStacks))
            .add_service(Arc::new(UnusedRuns))
            .add_service(Arc::new(UnusedVolumes))
            .add_service(Arc::new(super::scratch::unused_tests::UnusedScratchCopies))
            .add_service(Arc::new(UnusedDomains))
            .add_service(Arc::new(UnusedNotifications))
            .add_service(Arc::new(UnusedTokens))
            .add_service(Arc::new(UnusedRegistries))
            .add_service(Arc::new(super::secret::UnusedSecrets))
            .add_service(Arc::new(UnusedLogins));
        let served: BTreeSet<String> = router
            .methods()
            .map(|m| format!("/{}", m.trim_start_matches('/')))
            .collect();
        let authorized: BTreeSet<String> =
            AUTHORIZATION.iter().map(|(p, _)| p.to_string()).collect();
        assert_eq!(
            served, authorized,
            "every served procedure needs exactly one AUTHORIZATION entry"
        );
    }
}
