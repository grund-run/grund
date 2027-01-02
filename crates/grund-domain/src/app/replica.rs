//! Replicas grund placed, and the rollout that replaces them.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Why a replica was placed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaceReason {
    /// The app has fewer copies than it should, outside a rollout.
    Scale,
    /// A rollout's new copy for a slot.
    Rollout,
    /// The replica it replaces was lost with its machine.
    ReplaceLost,
    /// The app's copies were crowded on one machine while another was free.
    Spread,
    /// Its predecessor's machine was taken out of service, or no longer
    /// matches the app's placement (apps.md §5.7).
    Move,
}

/// Why a replica leaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DrainReason {
    /// A newer copy in its slot is ready.
    Replaced,
    /// No room beside it for its successor, so it goes first.
    NoRoom,
    ScaledDown,
    /// The app has no release to run (its first release failed).
    NoRelease,
    /// Its management machine's lease ended; a hosted writer needs a detach receipt.
    LeaseEnded,
    Deleted,
}

/// Whether a placed replica should run or is leaving.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicaState {
    Running,
    Draining,
}

impl ReplicaState {
    pub fn as_str(self) -> &'static str {
        match self {
            ReplicaState::Running => "running",
            ReplicaState::Draining => "draining",
        }
    }
}

/// A replica grund placed and has not removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Replica {
    pub replica_id: Uuid,
    pub slot: u32,
    pub release: u32,
    pub machine_id: Uuid,
    /// Numbered per app, never reused.
    pub placement: u64,
    pub state: ReplicaState,
    pub placed_at: DateTime<Utc>,
    pub draining_since: Option<DateTime<Utc>>,
}

/// A rollout in progress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rollout {
    pub rollout_id: Uuid,
    pub from: Option<u32>,
    pub to: u32,
    pub started_at: DateTime<Utc>,
    /// An explicit restart replaces one slot at a time, including its drain.
    #[serde(default)]
    pub serial: bool,
}
