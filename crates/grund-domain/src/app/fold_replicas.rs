use super::{App, AppEvent, HostedVolumeLoss, PlaceReason, Replica, ReplicaState};

impl App {
    pub(super) fn apply_replica(&mut self, event: &AppEvent) {
        match event {
            AppEvent::ReplicaPlaced {
                replica_id,
                slot,
                release,
                machine_id,
                placement,
                reason,
                placed_at,
            } => {
                self.replicas.push(Replica {
                    replica_id: *replica_id,
                    slot: *slot,
                    release: *release,
                    machine_id: *machine_id,
                    placement: *placement,
                    state: ReplicaState::Running,
                    placed_at: *placed_at,
                    draining_since: None,
                });
                self.next_placement = self.next_placement.max(placement + 1);
                if *reason == PlaceReason::Spread {
                    self.last_spread_move = Some(*placed_at);
                }
            }
            AppEvent::ReplicaDraining {
                replica_id,
                draining_at,
                ..
            } => {
                if let Some(replica) = self
                    .replicas
                    .iter_mut()
                    .find(|r| r.replica_id == *replica_id)
                {
                    replica.state = ReplicaState::Draining;
                    replica.draining_since = Some(*draining_at);
                }
            }
            AppEvent::ReplicaRemoved { replica_id, .. }
            | AppEvent::ReplicaLost { replica_id, .. } => {
                self.replicas.retain(|r| r.replica_id != *replica_id);
            }
            _ => {}
        }
    }

    pub(super) fn apply_volume(&mut self, event: &AppEvent) {
        match event {
            AppEvent::HostedVolumeLost {
                volume_id,
                name,
                host_name,
                lost_at,
                snapshot_id,
            } => {
                if !self
                    .lost_volumes
                    .iter()
                    .any(|loss| loss.volume_id == *volume_id)
                {
                    self.lost_volumes.push(HostedVolumeLoss {
                        volume_id: *volume_id,
                        name: name.clone(),
                        host_name: host_name.clone(),
                        lost_at: *lost_at,
                        snapshot_id: snapshot_id.clone(),
                        empty_replacement_accepted: false,
                    });
                }
            }
            AppEvent::HostedVolumeEmptyAccepted { volume_id, .. } => {
                let accepted = self
                    .lost_volumes
                    .iter_mut()
                    .find(|loss| loss.volume_id == *volume_id);
                if let Some(loss) = accepted {
                    loss.empty_replacement_accepted = true;
                }
            }
            _ => {}
        }
    }
}
