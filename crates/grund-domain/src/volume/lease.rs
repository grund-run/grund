//! A scratch copy's lease (grund-docs design/volume-scratch-copies.md): a
//! volume restored from another volume's recovery point, for one scratch
//! stack, until it expires. Renewing moves only the expiry; the source, the
//! point and the stack never change. Expiry itself is the ordinary deletion.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{Volume, VolumeError, VolumeEvent, claim::ensure_usable};

#[cfg(test)]
mod tests;

/// What a scratch copy is a copy of, who may claim it and until when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub source_volume_id: Uuid,
    pub snapshot_id: String,
    /// The one stack that may claim the copy; it is deleted with it.
    pub stack: String,
    pub expires_at: DateTime<Utc>,
    /// The account that set this expiry.
    pub actor: Uuid,
}

impl Lease {
    fn same_copy(&self, other: &Lease) -> bool {
        self.source_volume_id == other.source_volume_id
            && self.snapshot_id == other.snapshot_id
            && self.stack == other.stack
    }
}

pub(super) fn lease(
    volume: &Volume,
    lease: Lease,
    at: DateTime<Utc>,
) -> Result<Vec<VolumeEvent>, VolumeError> {
    ensure_usable(volume)?;
    if lease.expires_at < at {
        return Err(VolumeError::LeaseExpired);
    }
    match &volume.lease {
        Some(current) if !current.same_copy(&lease) => Err(VolumeError::LeaseChanged),
        Some(current) if *current == lease => Ok(vec![]),
        _ => Ok(vec![VolumeEvent::Leased {
            lease,
            leased_at: at,
        }]),
    }
}
