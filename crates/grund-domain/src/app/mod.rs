//! The app aggregate (`grund-app`, grund-docs design/apps.md §10.1): an
//! app, its releases, where its copies run and how a release replaces
//! another. One stream per app, so every decision about its replicas (a
//! rollout step, a scale-down, a replacement) is made under one lock.
//!
//! Observations (a replica became ready, a machine stopped answering) are
//! not events; what grund decides because of them is ([`reconcile`]).

pub mod command;
pub mod events;
mod fold;
mod fold_replicas;
mod handle;
pub mod placement;
pub mod reconcile;
pub mod release;
pub mod replica;
pub mod retention;
pub mod templates;
pub mod updates;

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use grund_config::app::spec::{AppName, AppSettings};

pub use command::{AppCommand, AppError};
pub use events::{AppEvent, HostedVolumeLoss};
pub use release::{
    ExternalRelease, Release, ReleaseRequest, ReleaseSource, RequestedRelease, SecretSource,
    SecretVersion,
};
pub use replica::{DrainReason, PlaceReason, Replica, ReplicaState, Rollout};

pub const APP_CATEGORY: &str = "grund-app";

/// What `apply` builds; also the snapshot.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(from = "retention::Stored")]
pub struct App {
    pub exists: bool,
    pub deleted: bool,
    pub purge_after: Option<DateTime<Utc>>,
    pub organisation_id: Uuid,
    pub name: Option<AppName>,
    pub external_owner: Option<(String, String, String)>,
    pub stack_owner: Option<Uuid>,
    pub settings: AppSettings,
    /// Only the releases decisions read (see `retention`), oldest first;
    /// every release stays in its `ReleaseCreated` fact and in the
    /// `grund_releases` read model.
    pub releases: Vec<Release>,
    /// Every image-update request's release, by request id.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub update_requests: BTreeMap<String, RequestedRelease>,
    pub current_release: Option<u32>,
    pub rollout: Option<Rollout>,
    /// A release failed with automatic rollback off: nothing changes until
    /// the next release or the current execution is resumed.
    pub halted: bool,
    pub replicas: Vec<Replica>,
    pub next_placement: u64,
    pub last_spread_move: Option<DateTime<Utc>>,
    pub lost_volumes: Vec<HostedVolumeLoss>,
}

impl App {
    /// The release every copy should run: the one rolling out, else the
    /// current one. `None` before any release went live and while none
    /// rolls out, and while halted.
    pub fn target(&self) -> Option<u32> {
        if self.halted || self.deleted {
            return None;
        }
        self.rollout.as_ref().map(|r| r.to).or(self.current_release)
    }

    /// A release the state still keeps; an older one is in the store.
    pub fn release(&self, number: u32) -> Option<&Release> {
        self.releases.iter().find(|r| r.number == number)
    }

    pub fn latest_release(&self) -> Option<&Release> {
        self.releases.last()
    }

    /// Whether release `number` was ever made. Releases are numbered from 1
    /// without gaps and never removed, so this holds for dropped ones too.
    pub fn has_released(&self, number: u32) -> bool {
        number >= 1 && self.latest_release().is_some_and(|r| number <= r.number)
    }

    pub fn replica(&self, replica_id: Uuid) -> Option<&Replica> {
        self.replicas.iter().find(|r| r.replica_id == replica_id)
    }
}

impl mire::Snapshot for App {
    const SNAPSHOT_VERSION: i32 = 7;
    const SNAPSHOT_FREQUENCY: u64 = 100;
}

#[cfg(test)]
mod request_tests;
#[cfg(test)]
mod tests;
