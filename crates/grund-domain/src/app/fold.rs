use super::{APP_CATEGORY, App, AppEvent, Release, Rollout, retention};

impl mire::Aggregate for App {
    type Event = AppEvent;

    fn stream_category() -> &'static str {
        APP_CATEGORY
    }

    fn apply(&mut self, event: &AppEvent) {
        self.apply_lifecycle(event);
        self.apply_release(event);
        self.apply_replica(event);
        self.apply_volume(event);
        retention::retain(self);
    }
}

impl App {
    fn apply_lifecycle(&mut self, event: &AppEvent) {
        match event {
            AppEvent::Created {
                organisation_id,
                name,
                settings,
                ..
            } => {
                self.exists = true;
                self.organisation_id = *organisation_id;
                self.name = Some(name.clone());
                self.settings = settings.clone();
            }
            AppEvent::StackOwnershipAssigned { stack_id, .. } => {
                self.stack_owner = Some(*stack_id);
            }
            AppEvent::Configured { settings, .. } => self.settings = settings.clone(),
            AppEvent::Deleted { purge_after, .. } => {
                self.deleted = true;
                self.purge_after = *purge_after;
                self.rollout = None;
            }
            AppEvent::Restored { .. } => {
                self.deleted = false;
                self.purge_after = None;
                self.halted = false;
            }
            AppEvent::Purged { .. } => self.purge_after = None,
            _ => {}
        }
    }

    fn apply_release(&mut self, event: &AppEvent) {
        match event {
            AppEvent::ReleaseCreated { release } => self.record(release),
            AppEvent::RolloutStarted {
                rollout_id,
                from,
                to,
                started_at,
                serial,
            } => {
                self.rollout = Some(Rollout {
                    rollout_id: *rollout_id,
                    from: *from,
                    to: *to,
                    started_at: *started_at,
                    serial: *serial,
                });
            }
            AppEvent::RolloutSucceeded { .. } | AppEvent::RolloutSuperseded { .. } => {
                self.rollout = None;
            }
            AppEvent::RolloutFailed { rolled_back, .. } => {
                self.rollout = None;
                self.halted = !rolled_back;
            }
            AppEvent::CurrentReleaseSet { release, .. } => self.current_release = Some(*release),
            AppEvent::CurrentReleaseResumed { .. } => {
                self.halted = false;
                self.rollout = None;
            }
            _ => {}
        }
    }

    fn record(&mut self, release: &Release) {
        if let Some(origin) = &release.external_release {
            self.external_owner.get_or_insert_with(|| {
                (
                    origin.forest_organisation.clone(),
                    origin.destination.clone(),
                    origin.project.clone(),
                )
            });
        }
        retention::remember_request(&mut self.update_requests, release);
        self.releases.push(release.clone());
        self.halted = false;
    }
}
