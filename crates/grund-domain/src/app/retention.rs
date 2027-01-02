//! Which releases an app keeps in its state. Events keep every release and
//! the `grund_releases` read model lists every one; the state keeps only the
//! ones a decision reads, so it stays bounded however often an app is
//! released (grund-docs design/read-models.md, "Release retention").
//!
//! Kept are the latest release and the one before it, the current release
//! and the one before it, the rollout's two, every release a replica runs,
//! and the newest release binding each secret variable. So "the next
//! number", "what runs" and "did any release bind this variable" answer the
//! same over the kept releases as over all of them. Whether a release was
//! ever made is its number (`App::has_released`), and which release each
//! image-update request made is `App::update_requests`, which every release
//! with a request adds to.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use grund_config::app::spec::{AppName, AppSettings};
use uuid::Uuid;

use super::{App, HostedVolumeLoss, Release, Replica, RequestedRelease, Rollout};

/// Drops every release no decision reads. Idempotent, so a state folded
/// from events and one decoded from an older, unbounded snapshot agree.
pub fn retain(app: &mut App) {
    let kept = kept(app);
    app.releases
        .retain(|release| kept.contains(&release.number));
}

fn kept(app: &App) -> BTreeSet<u32> {
    let latest = app.latest_release().map(|r| r.number);
    let rollout = app.rollout.iter().flat_map(|r| [r.from, Some(r.to)]);
    let mut kept: BTreeSet<u32> = [latest, app.current_release]
        .into_iter()
        .flatten()
        .flat_map(|n| [n, n.saturating_sub(1)])
        .chain(rollout.flatten())
        .chain(app.replicas.iter().map(|replica| replica.release))
        .collect();
    let mut bound = BTreeSet::new();
    for release in app.releases.iter().rev() {
        let before = bound.len();
        bound.extend(
            release
                .spec
                .secrets
                .iter()
                .map(|secret| secret.env.as_str()),
        );
        if bound.len() > before {
            kept.insert(release.number);
        }
    }
    kept
}

pub(super) fn remember_request(index: &mut BTreeMap<String, RequestedRelease>, release: &Release) {
    if let Some(request) = &release.request {
        index.entry(request.id.clone()).or_insert(RequestedRelease {
            fingerprint: request.fingerprint,
            release: release.number,
        });
    }
}

#[derive(serde::Deserialize)]
pub(super) struct Stored {
    exists: bool,
    deleted: bool,
    purge_after: Option<DateTime<Utc>>,
    organisation_id: Uuid,
    name: Option<AppName>,
    #[serde(default)]
    external_owner: Option<(String, String, String)>,
    #[serde(default)]
    stack_owner: Option<Uuid>,
    settings: AppSettings,
    releases: Vec<Release>,
    #[serde(default)]
    update_requests: BTreeMap<String, RequestedRelease>,
    current_release: Option<u32>,
    rollout: Option<Rollout>,
    halted: bool,
    replicas: Vec<Replica>,
    next_placement: u64,
    last_spread_move: Option<DateTime<Utc>>,
    #[serde(default)]
    lost_volumes: Vec<HostedVolumeLoss>,
}

impl From<Stored> for App {
    fn from(stored: Stored) -> Self {
        let mut update_requests = stored.update_requests;
        for release in &stored.releases {
            remember_request(&mut update_requests, release);
        }
        let mut app = App {
            exists: stored.exists,
            deleted: stored.deleted,
            purge_after: stored.purge_after,
            organisation_id: stored.organisation_id,
            name: stored.name,
            external_owner: stored.external_owner,
            stack_owner: stored.stack_owner,
            settings: stored.settings,
            releases: stored.releases,
            update_requests,
            current_release: stored.current_release,
            rollout: stored.rollout,
            halted: stored.halted,
            replicas: stored.replicas,
            next_placement: stored.next_placement,
            last_spread_move: stored.last_spread_move,
            lost_volumes: stored.lost_volumes,
        };
        retain(&mut app);
        app
    }
}

#[cfg(test)]
#[path = "retention_tests.rs"]
mod tests;
