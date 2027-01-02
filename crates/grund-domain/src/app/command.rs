//! What can be asked of an app, and why it may be refused.

use chrono::{DateTime, Utc};
use grund_config::app::spec::{AppName, AppSettings, AppSpec};
use uuid::Uuid;

use super::{ExternalRelease, ReleaseRequest, ReleaseSource, SecretVersion};

/// What can be asked of an app. Authorization is the service's, before.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum AppCommand {
    Create {
        actor: Uuid,
        organisation_id: Uuid,
        name: AppName,
        settings: AppSettings,
        at: DateTime<Utc>,
    },
    AssignStack {
        stack_id: Uuid,
        at: DateTime<Utc>,
    },
    /// Replaces the settings; the same settings again change nothing.
    Configure {
        actor: Uuid,
        settings: AppSettings,
        at: DateTime<Utc>,
    },
    /// Makes the next release, numbered by the aggregate, and rolls it out,
    /// superseding a rollout in progress.
    Release {
        actor: Uuid,
        spec: AppSpec,
        image_digest: String,
        platforms: Vec<String>,
        exposed_ports: Option<Vec<u16>>,
        secret_versions: Vec<SecretVersion>,
        source: ReleaseSource,
        external_release: Option<ExternalRelease>,
        request: Option<ReleaseRequest>,
        rollback_of: Option<u32>,
        note: String,
        rollout_id: Uuid,
        at: DateTime<Utc>,
    },
    /// Copies the current pinned release without superseding another rollout.
    Restart {
        actor: Uuid,
        expected_release: u32,
        secret_versions: Vec<SecretVersion>,
        rollout_id: Uuid,
        at: DateTime<Utc>,
    },
    /// Resumes the current execution without creating a release or replacing replicas.
    ResumeCurrent {
        expected_release: u32,
        at: DateTime<Utc>,
    },
    Delete {
        actor: Uuid,
        at: DateTime<Utc>,
        purge_after: DateTime<Utc>,
    },
    Restore {
        actor: Uuid,
        at: DateTime<Utc>,
    },
    Purge {
        at: DateTime<Utc>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AppError {
    #[error("the app already exists")]
    AlreadyExists,
    #[error("no such app")]
    NotFound,
    #[error("no such release")]
    ReleaseNotFound,
    #[error("an app has at most 100000 releases")]
    TooManyReleases,
    #[error("this app belongs to another external project")]
    ExternalOwnerConflict,
    #[error("the update request key was already used for a different request")]
    RequestConflict,
    #[error("wait for the active rollout before restarting the app")]
    RestartRollout,
    #[error("the app needs a running release before it can restart")]
    RestartNoBase,
    #[error("the running release changed before the restart")]
    RestartStale,
    #[error("this app belongs to stack {stack_id}")]
    StackOwned { stack_id: Uuid },
}
