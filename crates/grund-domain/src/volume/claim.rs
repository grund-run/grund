//! A volume as an organisation resource (grund-docs design/volumes.md): an
//! org-unique name, a reclaim policy and at most one claim, by the service
//! app that mounts it. Physical placement and backend receipts stay in the
//! parent module; a claim says who may mount the volume, not where it is.

use super::naming::valid_name;
use super::{
    Claim, Lifecycle, Reclaim, Unclaim, Volume, VolumeError, VolumeEvent, VolumeStatus as S,
};
use chrono::{DateTime, Utc};

#[cfg(test)]
mod tests;

impl Volume {
    /// Where the volume is in its customer-facing lifecycle.
    pub fn lifecycle(&self) -> Lifecycle {
        match self.status {
            Some(S::Deleted) => Lifecycle::Deleted,
            Some(S::PendingDeletion | S::Deleting) => Lifecycle::Deleting,
            _ if self.app_id.is_some() => Lifecycle::Attached,
            _ if self.last_claim.is_some() => Lifecycle::Released,
            _ => Lifecycle::Available,
        }
    }

    /// The current claim, rebuilt from the app, mount and stack fields.
    pub fn claim(&self) -> Option<Claim> {
        self.app_id.map(|app_id| Claim {
            app_id,
            stack_id: self.stack_id,
            service: self.service.clone(),
            mount: self.name.clone(),
            path: self.path.clone(),
        })
    }

    pub(super) fn apply_claim(&mut self, event: &VolumeEvent) {
        match event {
            VolumeEvent::Named { name, .. } => self.volume_name = Some(name.clone()),
            VolumeEvent::ReclaimSet { reclaim, .. } => self.reclaim = *reclaim,
            VolumeEvent::Claimed { claim, .. } => {
                self.app_id = Some(claim.app_id);
                self.stack_id = claim.stack_id;
                self.service = claim.service.clone();
                self.name = claim.mount.clone();
                self.path = claim.path.clone();
            }
            VolumeEvent::Unclaimed { .. } => {
                self.last_claim = self.claim();
                self.app_id = None;
                self.stack_id = None;
                self.service = None;
                if self.status == Some(S::Attached) && self.size_gib.is_none() {
                    self.status = Some(S::Available);
                }
            }
            VolumeEvent::Freed { .. } => self.last_claim = None,
            _ => {}
        }
    }
}

type Decision = Result<Vec<VolumeEvent>, VolumeError>;

fn ensure_usable(volume: &Volume) -> Result<(), VolumeError> {
    if volume.lost_host_id.is_some() {
        return Err(VolumeError::Lost);
    }
    match volume.status {
        None => Err(VolumeError::NotFound),
        Some(S::PendingDeletion | S::Deleting | S::Deleted) => Err(VolumeError::Deleting),
        _ => Ok(()),
    }
}

pub(super) fn name(volume: &Volume, name: String, at: DateTime<Utc>) -> Decision {
    if !valid_name(&name) {
        return Err(VolumeError::InvalidName);
    }
    match &volume.volume_name {
        Some(existing) if *existing == name => Ok(vec![]),
        Some(_) => Err(VolumeError::Renamed),
        None => Ok(vec![VolumeEvent::Named { name, named_at: at }]),
    }
}

pub(super) fn set_reclaim(volume: &Volume, reclaim: Reclaim, at: DateTime<Utc>) -> Decision {
    ensure_usable(volume)?;
    if volume.reclaim == reclaim {
        return Ok(vec![]);
    }
    Ok(vec![VolumeEvent::ReclaimSet {
        reclaim,
        set_at: at,
    }])
}

pub(super) fn claim(volume: &Volume, claim: Claim, at: DateTime<Utc>) -> Decision {
    ensure_usable(volume)?;
    if volume.size_gib.is_some()
        && volume
            .custody_app_id
            .is_some_and(|custody| custody != claim.app_id)
    {
        return Err(VolumeError::HostedCustody);
    }
    match volume.claim() {
        Some(current) if current == claim => Ok(vec![]),
        Some(current) if current.app_id != claim.app_id => Err(VolumeError::Claimed),
        _ => Ok(vec![VolumeEvent::Claimed {
            claim,
            claimed_at: at,
        }]),
    }
}

pub(super) fn unclaim(volume: &Volume, reason: Unclaim, at: DateTime<Utc>) -> Vec<VolumeEvent> {
    if volume.app_id.is_none() || volume.status == Some(S::Deleted) {
        return vec![];
    }
    vec![VolumeEvent::Unclaimed {
        reason,
        unclaimed_at: at,
    }]
}

pub(super) fn free(volume: &Volume, at: DateTime<Utc>) -> Decision {
    ensure_usable(volume)?;
    if volume.app_id.is_some() {
        return Err(VolumeError::Claimed);
    }
    if volume.last_claim.is_none() {
        return Ok(vec![]);
    }
    Ok(vec![VolumeEvent::Freed { freed_at: at }])
}
