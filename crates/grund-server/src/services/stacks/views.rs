//! The stack service's answers: stacks, their services and owned data.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A stable service response never includes a resolved credential.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceView {
    pub name: String,
    pub app_id: Uuid,
    pub app_name: String,
    pub image: String,
    pub status: String,
    pub ready: u32,
    pub copies: u32,
    /// The desired child execution release, not proof of a running copy.
    pub release: u32,
    /// Fresh observations include old copies still running during replacement.
    #[serde(default)]
    pub observed_running_releases: Vec<u32>,
    pub exclusive: bool,
    pub template: Option<String>,
    #[serde(default)]
    pub volume_intents: Vec<VolumeIntent>,
}

/// Storage intent contains no fabricated volume identity or observation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeIntent {
    pub name: String,
    pub path: String,
    pub kind: String,
    pub size_gib: Option<u64>,
    pub backup_requested: bool,
    pub backup_policy: String,
}

/// Organisation-scoped owned data, including volumes of removed services.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeView {
    pub service: String,
    pub app_id: Uuid,
    pub app_name: String,
    pub volume_id: Uuid,
    pub storage: VolumeIntent,
    pub status: String,
    pub retained: bool,
    pub purge_after: Option<DateTime<Utc>>,
}

/// The actual stack operation and service states, not a predicted success.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackView {
    pub id: Uuid,
    pub name: String,
    pub status: String,
    pub version: i64,
    pub revision: u32,
    pub machine_id: Option<Uuid>,
    pub address: Option<String>,
    pub services: Vec<ServiceView>,
    pub operation: Option<String>,
    pub failure: Option<String>,
    pub yaml: String,
    #[serde(default)]
    pub volumes: Vec<VolumeView>,
    /// The deploy matched the desired revision of a settled stack, so it
    /// recorded nothing: no revision, no operation.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unchanged: bool,
}
