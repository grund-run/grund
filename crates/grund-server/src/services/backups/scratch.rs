//! Scratch copies (grund-docs design/volume-scratch-copies.md): a verified
//! point of any organisation volume, restored on the source's machine into
//! a new volume that only one new scratch stack may claim, until its lease
//! expires. The source, its volumes and its backups are never changed.

use std::time::Duration;

use chrono::Utc;
use grund_domain::volume::{Lease, VolumeCommand};
use grund_store::{
    backup::restore::{self, RestoreAttempt},
    volume_copies::{self, Copy, audit},
    work::Work,
};
use uuid::Uuid;

use super::Backups;

mod checks;
mod cleanup;
mod error;
mod expiry;
mod lease;
mod machine;
mod plan;

pub use checks::{DEFAULT_TTL, MAX_TTL, MIN_TTL};
pub use error::ScratchError;
use plan::Plan;

/// A scratch copy of the volume named `source`.
#[derive(Debug, Clone)]
pub struct ScratchRequest {
    pub source: String,
    /// The point; the newest verified one when `None`.
    pub snapshot: Option<String>,
    /// The copy's name; `<source>-copy-<6 hex>` when `None`.
    pub name: Option<String>,
    /// The new stack that may claim the copy, deleted when it expires.
    pub stack: String,
    /// How long the copy lives; [`DEFAULT_TTL`] when zero.
    pub ttl: Duration,
}

impl From<super::BackupError> for ScratchError {
    fn from(error: super::BackupError) -> Self {
        Self::Internal(anyhow::anyhow!(error))
    }
}

impl Backups {
    /// Requests the copy `r` for `actor`. A repeated `key` with the same
    /// request answers with the same copy.
    pub async fn restore_scratch(
        &self,
        (actor, org): (Uuid, Uuid),
        r: ScratchRequest,
        receipt: (&str, &[u8]),
    ) -> Result<Copy, ScratchError> {
        let ttl = checks::ttl(r.ttl)?;
        checks::stack_name(&r.stack)?;
        let id = Uuid::now_v7();
        let name = checks::copy_name(r.name.clone(), &r.source, id)?;
        let mut work = Work::begin(&self.state.events, id, &actor.to_string()).await?;
        plan::lock(&mut work, org).await?;
        if let Some(earlier) = plan::replay(&mut work, org, receipt, id).await? {
            return Ok(earlier);
        }
        let Plan {
            source,
            snapshot,
            machine,
        } = plan::plan(&mut work, org, &r, &name).await?;
        let at = Utc::now();
        let lease = Lease {
            source_volume_id: source.volume_id,
            snapshot_id: snapshot.clone(),
            stack: r.stack,
            expires_at: at + ttl,
            actor,
        };
        for command in commands((org, id), &name, (source.path.clone(), machine), lease) {
            work.volume(id, command).await?;
        }
        let attempt = RestoreAttempt {
            organisation_id: org,
            app_id: source.app_id,
            source_volume_id: source.volume_id,
            attempt_id: Uuid::now_v7(),
            machine_id: machine,
            placement_generation: source.stream_version,
            destination_volume_id: id,
            snapshot_id: &snapshot,
        };
        restore::insert(&mut **work.sql(), &attempt).await?;
        let copy = volume_copies::one(&mut **work.sql(), org, volume_copies::Key::Volume(id))
            .await?
            .ok_or_else(|| ScratchError::Internal(anyhow::anyhow!("the copy was not projected")))?;
        audit::record(
            &mut **work.sql(),
            (Some(actor), "restore"),
            &copy,
            copy.expires_at,
        )
        .await?;
        self.publish_restore(work, machine).await?;
        Ok(copy)
    }
}

fn commands(
    (org, id): (Uuid, Uuid),
    name: &str,
    (path, machine): (String, Uuid),
    lease: Lease,
) -> Vec<VolumeCommand> {
    let at = Utc::now();
    vec![
        VolumeCommand::Request {
            organisation_id: org,
            app_id: id,
            name: name.to_owned(),
            path,
            source: None,
            backup: false,
            size_gib: None,
            at,
        },
        VolumeCommand::Name {
            name: name.to_owned(),
            at,
        },
        VolumeCommand::ReserveRestore {
            machine_id: machine,
            at,
        },
        VolumeCommand::Lease { lease, at },
    ]
}

#[cfg(test)]
mod tests;
