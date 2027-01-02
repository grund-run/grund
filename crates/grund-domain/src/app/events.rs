//! The facts of an app's stream.

use chrono::{DateTime, Utc};
use grund_config::app::spec::{AppName, AppSettings};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{DrainReason, PlaceReason, Release};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, mire::EventData)]
#[serde(tag = "type", rename_all = "snake_case")]
#[mire(entity = "grund-app")]
#[allow(clippy::large_enum_variant)]
pub enum AppEvent {
    Created {
        organisation_id: Uuid,
        name: AppName,
        settings: AppSettings,
        created_by: Uuid,
        created_at: DateTime<Utc>,
    },
    StackOwnershipAssigned {
        stack_id: Uuid,
        at: DateTime<Utc>,
    },
    /// The settings in force, all of them.
    Configured {
        settings: AppSettings,
        configured_by: Uuid,
        configured_at: DateTime<Utc>,
    },
    ReleaseCreated {
        release: Release,
    },
    RolloutStarted {
        rollout_id: Uuid,
        from: Option<u32>,
        to: u32,
        started_at: DateTime<Utc>,
        #[serde(default)]
        serial: bool,
    },
    ReplicaPlaced {
        replica_id: Uuid,
        slot: u32,
        release: u32,
        machine_id: Uuid,
        placement: u64,
        reason: PlaceReason,
        placed_at: DateTime<Utc>,
    },
    ReplicaDraining {
        replica_id: Uuid,
        reason: DrainReason,
        draining_at: DateTime<Utc>,
    },
    ReplicaRemoved {
        replica_id: Uuid,
        removed_at: DateTime<Utc>,
    },
    /// Its machine was unreachable past the app's `reschedule_after`, or
    /// left the organisation; it is gone, and its slot is placed again.
    ReplicaLost {
        replica_id: Uuid,
        machine_id: Uuid,
        lost_at: DateTime<Utc>,
    },
    RolloutSucceeded {
        rollout_id: Uuid,
        succeeded_at: DateTime<Utc>,
    },
    /// `reason` is in words for the customer. `rolled_back`: the app goes
    /// back to its current release; otherwise it is halted as it is.
    RolloutFailed {
        rollout_id: Uuid,
        reason: String,
        rolled_back: bool,
        failed_at: DateTime<Utc>,
    },
    RolloutSuperseded {
        rollout_id: Uuid,
        by: u32,
        superseded_at: DateTime<Utc>,
    },
    CurrentReleaseSet {
        release: u32,
        set_at: DateTime<Utc>,
    },
    CurrentReleaseResumed {
        release: u32,
        resumed_at: DateTime<Utc>,
    },
    Deleted {
        deleted_by: Uuid,
        deleted_at: DateTime<Utc>,
        #[serde(default)]
        purge_after: Option<DateTime<Utc>>,
    },
    Restored {
        restored_by: Uuid,
        restored_at: DateTime<Utc>,
    },
    Purged {
        purged_at: DateTime<Utc>,
    },
    HostedVolumeLost {
        volume_id: Uuid,
        name: String,
        host_name: String,
        lost_at: DateTime<Utc>,
        snapshot_id: Option<String>,
    },
    HostedVolumeEmptyAccepted {
        volume_id: Uuid,
        actor: Uuid,
        accepted_at: DateTime<Utc>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostedVolumeLoss {
    pub volume_id: Uuid,
    pub name: String,
    pub host_name: String,
    pub lost_at: DateTime<Utc>,
    pub snapshot_id: Option<String>,
    #[serde(default)]
    pub empty_replacement_accepted: bool,
}
