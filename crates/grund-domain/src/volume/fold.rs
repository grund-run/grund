use super::{Volume, VolumeEvent, VolumeStatus};

impl Volume {
    pub(super) fn apply_requested(&mut self, event: &VolumeEvent) {
        let VolumeEvent::Requested {
            organisation_id,
            app_id,
            name,
            path,
            source,
            backup,
            size_gib,
            requested_at,
        } = event
        else {
            return;
        };
        self.organisation_id = Some(*organisation_id);
        self.app_id = Some(*app_id);
        self.custody_app_id.get_or_insert(*app_id);
        self.name = name.clone();
        self.path = path.clone();
        self.source = source.clone();
        self.backup = *backup;
        self.size_gib = *size_gib;
        self.requested_at = Some(*requested_at);
        self.status = Some(VolumeStatus::Requested);
    }
}
