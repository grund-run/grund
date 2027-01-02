//! Releases: immutable, numbered snapshots of what every copy runs.

use chrono::{DateTime, Utc};
use grund_config::app::spec::AppSpec;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Where a release came from, for the release list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseSource {
    Dashboard,
    Api,
    File,
    Rollback,
}

impl ReleaseSource {
    pub fn as_str(self) -> &'static str {
        match self {
            ReleaseSource::Dashboard => "dashboard",
            ReleaseSource::Api => "api",
            ReleaseSource::File => "file",
            ReleaseSource::Rollback => "rollback",
        }
    }
}

/// The version of a secret a release was made with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretVersion {
    pub name: String,
    pub version: u32,
    /// Where the value is kept. Absent in releases made before there was
    /// more than one place.
    #[serde(default, skip_serializing_if = "SecretSource::is_app")]
    pub source: SecretSource,
}

/// Where a pinned secret's value is kept.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretSource {
    /// The backing app's own secret store.
    #[default]
    App,
    /// The organisation's: a stack service whose app has no secret of that
    /// name takes the organisation's.
    Organisation,
}

impl SecretSource {
    pub fn is_app(&self) -> bool {
        *self == SecretSource::App
    }
}
/// The durable origin of one externally requested release. The request
/// fingerprint contains no credentials or raw artifact contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalRelease {
    pub forest_organisation: String,
    pub destination: String,
    pub project: String,
    pub intent_id: uuid::Uuid,
    pub artifact_id: uuid::Uuid,
    pub request_digest: [u8; 32],
}

/// Retained identity of an explicit image-update request, independent of Forest ownership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseRequest {
    pub id: String,
    pub fingerprint: [u8; 32],
}

/// An immutable, numbered snapshot of what every copy runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    pub number: u32,
    pub spec: AppSpec,
    /// `sha256:…`: what runs.
    pub image_digest: String,
    /// The architectures the image has a variant for; empty when the
    /// registry did not say (a single-platform manifest), in which case any
    /// machine may try.
    pub platforms: Vec<String>,
    /// Ports declared by the image's chosen runnable variant; absent on older releases.
    #[serde(default)]
    pub exposed_ports: Option<Vec<u16>>,
    pub secret_versions: Vec<SecretVersion>,
    pub source: ReleaseSource,
    pub rollback_of: Option<u32>,
    pub note: String,
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_release: Option<ExternalRelease>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<ReleaseRequest>,
}

/// What an image-update request made, kept after its release leaves the
/// state (see `retention`), so repeating the request stays idempotent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestedRelease {
    pub fingerprint: [u8; 32],
    pub release: u32,
}
